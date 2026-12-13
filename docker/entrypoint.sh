#!/bin/sh
# Lock down the state directory, then run aac-broker as uid 65532.
# The container may start as root for that setup. The broker process is not
# root, and its capability sets are cleared.
#
# AAC_BROKER_SOCKET_GID, when set, is the reverse proxy's numeric group id.
# The socket directory is setgid to that group, so the socket the broker
# creates belongs to the proxy and mode 0660 does not let anyone else connect.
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

case ${1:-} in
init-identity|healthcheck|--version)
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

if [ "$(id -u)" -ne 0 ]; then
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

# Copy credentials to a private directory the app user owns. The source mount
# is left alone, so a root-owned 0400 file on the host is not chowned, and the
# broker (which is not root) can still read the copy. The directory is a
# tmpfs in the example compose file; if it cannot be created, the broker reads
# the mount directly and that mount has to be readable by uid 65532.
privdir=/run/aac-broker-private
if [ "$cred" != "$privdir" ] && mkdir -p -- "$privdir" 2>/dev/null && [ -w "$privdir" ]; then
	chmod 0700 "$privdir"
	chown -- "$uid:$gid" "$privdir"
	for name in items.json ntfy_token identity psks.json; do
		cp -- "$cred/$name" "$privdir/$name"
		chown -- "$uid:$gid" "$privdir/$name"
		chmod 0400 "$privdir/$name"
	done
	CREDENTIALS_DIRECTORY=$privdir
	export CREDENTIALS_DIRECTORY
fi

drop "$@"
