#!/bin/sh
# Lock down the state directory, then run aac-broker as uid 65532.
# The container may start as root for that setup. The broker process is not
# root, and its capability sets are cleared.
#
# AAC_BROKER_SOCKET_GID, when set, is the reverse proxy's numeric group id.
# The socket directory is setgid to that group, so the socket the broker
# creates belongs to the proxy and mode 0660 does not let anyone else connect.
#
# AAC_BROKER_SEAL_KEY_FILE, when set, is the path inside the container of the
# unseal key for sealed credential files (<name>.sealed). It is copied into
# the private tmpfs as seal_key, so the key can come from its own mount (a
# compose secret) instead of the credentials mount.
set -eu
cd /

app=/usr/local/bin/aac-broker
uid=$(id -u aac-broker)
gid=$(id -g aac-broker)

drop() {
	umask 0077
	if [ "$(id -u)" -eq 0 ]; then
		exec setpriv \
			--reuid="$uid" \
			--regid="$gid" \
			--clear-groups \
			--inh-caps=-all \
			--bounding-set=-all \
			--no-new-privs \
			-- "$app" "$@"
	fi
	exec "$app" "$@"
}

# `stat -f -c %T` is the filesystem type. A missing path uses its parent,
# so a directory we are about to create on a tmpfs counts.
is_tmpfs() {
	target=$1
	if [ ! -e "$target" ]; then
		target=$(dirname -- "$target")
	fi
	[ "$(stat -f -c %T -- "$target" 2>/dev/null || true)" = tmpfs ]
}

# Install one credential into the private tmpfs, mode 0400, owned by the
# broker. The source is read, never changed.
copy_in() {
	install -T -m 0400 -o "$uid" -g "$gid" -- "$1" "$privdir/$2"
}

# Remove every entry, including dotfiles. Does not change the shell's own
# positional parameters.
empty_dir() {
	for entry in "$1"/* "$1"/.[!.]* "$1"/..?*; do
		[ -e "$entry" ] || [ -L "$entry" ] || continue
		rm -rf -- "$entry"
	done
}

case ${1:-} in
audit-verify)
	export STATE_DIRECTORY="${STATE_DIRECTORY:-/var/lib/aac-broker}"
	drop "$@"
	;;
init-identity|healthcheck|--version|seal-key|seal-pub|seal|reseal)
	drop "$@"
	;;
esac

: "${STATE_DIRECTORY:=/var/lib/aac-broker}"
: "${CREDENTIALS_DIRECTORY:=/credentials}"
: "${AAC_BROKER_SOCKET:=/run/aac-broker/web.sock}"
export STATE_DIRECTORY CREDENTIALS_DIRECTORY AAC_BROKER_SOCKET
state=$STATE_DIRECTORY
cred=$CREDENTIALS_DIRECTORY
sock=$AAC_BROKER_SOCKET
case $sock in
/*) ;;
*)
	printf 'aac-broker: AAC_BROKER_SOCKET must be an absolute path\n' >&2
	exit 1
	;;
esac
sockdir=$(dirname -- "$sock")

if [ "$state" = "$sockdir" ] || [ "$state" = "$cred" ] || [ "$sockdir" = "$cred" ]; then
	printf 'aac-broker: credentials, state and the socket directory must be different paths\n' >&2
	exit 1
fi

seal_key_src=${AAC_BROKER_SEAL_KEY_FILE:-}
if [ -n "$seal_key_src" ]; then
	case $seal_key_src in
	/*) ;;
	*)
		printf 'aac-broker: AAC_BROKER_SEAL_KEY_FILE must be an absolute path\n' >&2
		exit 1
		;;
	esac
	if [ -e "$cred/seal_key" ] || [ -L "$cred/seal_key" ]; then
		printf 'aac-broker: AAC_BROKER_SEAL_KEY_FILE is set and the credentials mount has a seal_key too; keep one\n' >&2
		exit 1
	fi
fi

if [ "$(id -u)" -ne 0 ]; then
	if [ -n "$seal_key_src" ]; then
		printf 'aac-broker: AAC_BROKER_SEAL_KEY_FILE needs the entrypoint to start as root to copy the key\n' >&2
		exit 1
	fi
	drop "$@"
fi

if [ -L "$state" ] || [ -L "$sockdir" ]; then
	printf 'aac-broker: refusing to set up a directory that is a symlink\n' >&2
	exit 1
fi

mkdir -p -- "$state" "$sockdir"
# Credentials are never touched. A bind mount of secrets keeps the host's
# ownership; chown here would change those files on the host.
chown -R -- "$uid:$gid" "$state"
chmod 0700 "$state"

sock_group=$gid
sock_dir_mode=0750
if [ -n "${AAC_BROKER_SOCKET_GID:-}" ]; then
	case $AAC_BROKER_SOCKET_GID in
	*[!0-9]*)
		printf 'aac-broker: AAC_BROKER_SOCKET_GID must be a numeric group id\n' >&2
		exit 1
		;;
	esac
	sock_group=$AAC_BROKER_SOCKET_GID
	# Owner can create the socket. Group can traverse to a known name and
	# cannot list the directory. The socket itself is mode 0660.
	sock_dir_mode=2710
fi
chown -- "$uid:$sock_group" "$sockdir"
chmod "$sock_dir_mode" "$sockdir"

# Copy only when the destination is a tmpfs. Copying onto any other
# filesystem would put the token on disk. Otherwise the broker reads the
# credential mount as given, and that mount has to be readable by uid 65532.
# The source mount is never modified.
privdir=/run/aac-broker-private
copied=0
if [ "$cred" != "$privdir" ] && is_tmpfs "$privdir"; then
	mkdir -p -- "$privdir"
	if is_tmpfs "$privdir"; then
		chown -- "$uid:$gid" "$privdir"
		chmod 0700 "$privdir"
		empty_dir "$privdir"
		# Each file may be sealed instead (<name>.sealed). Both are copied
		# when both exist, and the broker refuses to start, so a stale plain
		# copy is not used by mistake. A required file with neither fails here.
		for name in items.json identity psks.json; do
			if [ -e "$cred/$name.sealed" ]; then
				copy_in "$cred/$name.sealed" "$name.sealed"
			fi
			if [ -e "$cred/$name" ] || [ ! -e "$cred/$name.sealed" ]; then
				copy_in "$cred/$name" "$name"
			fi
		done
		# A private tmpfs copy must not mask a public metrics token on the mount.
		if [ -n "${AAC_BROKER_METRICS_BIND:-}" ]; then
			for name in metrics_token metrics_token.sealed; do
				if [ -e "$cred/$name" ] || [ -L "$cred/$name" ]; then
					mode=$(stat -c %a -- "$cred/$name")
					if [ -L "$cred/$name" ] || [ ! -f "$cred/$name" ] || [ "$((0$mode & 077))" -ne 0 ]; then
						printf 'aac-broker: %s must be a private regular file\n' "$name" >&2
						exit 1
					fi
					copy_in "$cred/$name" "$name"
				fi
			done
		fi
		# Optional audit credentials. Refuse unsafe inputs rather than
		# silently switching the collector to unauthenticated requests.
		for name in audit_otlp_headers audit_otlp_headers.sealed; do
			if [ -L "$cred/$name" ] || { [ -e "$cred/$name" ] && [ ! -f "$cred/$name" ]; }; then
				printf 'aac-broker: refusing unsafe audit credential\n' >&2
				exit 1
			fi
			if [ -f "$cred/$name" ]; then
				copy_in "$cred/$name" "$name"
			fi
		done
		# Only copy listed notifier credentials. Copy both forms if present,
		# so the broker refuses conflicting files rather than using a stale one.
		notifiers=$(printf '%s' "${AAC_BROKER_NOTIFIERS:-ntfy}" | tr -d '[:space:]')
		for notifier in ntfy slack gotify pushover matrix signal email webhook; do
			case ",$notifiers," in
			*,"$notifier",*) ;;
			*) continue ;;
			esac
			case $notifier in
			ntfy) file=ntfy_token ;;
			slack) file=slack_webhook_url ;;
			*) file=$notifier.json ;;
			esac
			for name in "$file" "$file.sealed"; do
				if [ -L "$cred/$name" ] || { [ -e "$cred/$name" ] && [ ! -f "$cred/$name" ]; }; then
					printf 'aac-broker: expected a regular file for %s\n' "$name" >&2
					exit 1
				fi
				if [ -f "$cred/$name" ]; then
					case $file in
					*.json)
						mode=$(stat -c %a -- "$cred/$name")
						if [ "$((0$mode & 077))" -ne 0 ]; then
							printf 'aac-broker: %s must be private\n' "$name" >&2
							exit 1
						fi
						;;
					esac
					copy_in "$cred/$name" "$name"
				fi
			done
		done
		. /usr/local/bin/reader-credentials.sh
		copy_reader_credentials
		# Optional. Present only when central boopie releases named secrets.
		for name in identity_psks.json identity_psks.json.sealed bws_token bws_token.sealed; do
			if [ -f "$cred/$name" ] && [ ! -L "$cred/$name" ]; then
				copy_in "$cred/$name" "$name"
			fi
		done
		if [ -n "$seal_key_src" ]; then
			copy_in "$seal_key_src" seal_key
		elif [ -f "$cred/seal_key" ] && [ ! -L "$cred/seal_key" ]; then
			copy_in "$cred/seal_key" seal_key
		fi
		CREDENTIALS_DIRECTORY=$privdir
		export CREDENTIALS_DIRECTORY
		copied=1
	fi
fi
if [ -n "$seal_key_src" ] && [ "$copied" -ne 1 ]; then
	printf 'aac-broker: AAC_BROKER_SEAL_KEY_FILE needs a tmpfs at %s to copy the key into\n' "$privdir" >&2
	exit 1
fi

drop "$@"
