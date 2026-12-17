#!/bin/sh
# Create secrets/ for compose. Existing files are left alone.
# Run from anywhere; paths are relative to the repository root.
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$root"
dest=$root/secrets

mkdir -p "$dest"
chmod 700 "$dest"

if [ ! -s "$dest/identity" ]; then
	tmp_id=$(mktemp)
	tmp_fp=$(mktemp)
	trap 'rm -f "$tmp_id" "$tmp_fp"' EXIT
	if [ -x "$root/target/release/aac-broker" ]; then
		"$root/target/release/aac-broker" init-identity > "$tmp_id" 2> "$tmp_fp"
	elif [ -x "$root/target/debug/aac-broker" ]; then
		"$root/target/debug/aac-broker" init-identity > "$tmp_id" 2> "$tmp_fp"
	elif command -v docker >/dev/null 2>&1; then
		# Do not pass -t: a terminal on stdout makes init-identity refuse to
		# print the key. --log-driver none keeps that key out of Docker's log.
		docker build -t aac-broker "$root"
		docker run --rm --log-driver none -i aac-broker init-identity > "$tmp_id" 2> "$tmp_fp"
	else
		echo "aac-broker: build first (cargo build --release --locked, or docker build -t aac-broker .)" >&2
		exit 1
	fi
	if [ "$(grep -cve '^$' "$tmp_id")" -ne 1 ] || ! grep -Eq '^[0-9a-f]+$' "$tmp_id"; then
		echo "aac-broker: init-identity did not write a single hex line" >&2
		exit 1
	fi
	if ! grep -E '^[0-9a-f]{64}$' "$tmp_fp" > "$dest/fingerprint"; then
		echo "aac-broker: init-identity did not write a fingerprint" >&2
		exit 1
	fi
	chmod 600 "$dest/fingerprint"
	mv "$tmp_id" "$dest/identity"
	chmod 600 "$dest/identity"
	trap - EXIT
	rm -f "$tmp_fp"
	echo "wrote secrets/identity"
	echo "fingerprint $(tr -d ' \n' < "$dest/fingerprint")"
fi

if [ ! -s "$dest/fingerprint" ]; then
	echo "aac-broker: secrets/fingerprint is missing; it is the stderr of: aac-broker init-identity" >&2
	exit 1
fi

if [ ! -s "$dest/psks.json" ]; then
	psk=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
	printf '%s\n' "{\"laptop\": \"$psk\"}" > "$dest/psks.json"
	fp=$(tr -d ' \n' < "$dest/fingerprint")
	printf '%s\n' "${psk}_${fp}" > "$dest/laptop.token"
	chmod 600 "$dest/psks.json" "$dest/laptop.token"
	echo "wrote secrets/psks.json and secrets/laptop.token"
	echo "copy secrets/laptop.token to that requester only, mode 600, as the pair token"
fi

if [ ! -s "$dest/postgres_password" ]; then
	od -An -N24 -tx1 /dev/urandom | tr -d ' \n' > "$dest/postgres_password"
	printf '\n' >> "$dest/postgres_password"
	chmod 400 "$dest/postgres_password"
	echo "wrote secrets/postgres_password (mode 0400); it is not printed"
fi

missing=0
if [ ! -s "$dest/items.json" ]; then
	echo "write secrets/items.json with the one item the broker may release:" >&2
	echo '  {"<item-id>": {"label": "example item", "fields": {"password": "<secret>"}}}' >&2
	missing=1
fi
# The notifiers come from the environment, else from .env, else ntfy.
notifiers=${AAC_BROKER_NOTIFIERS:-}
if [ -z "$notifiers" ] && [ -f "$root/.env" ]; then
	notifiers=$(sed -n 's/^AAC_BROKER_NOTIFIERS=//p' "$root/.env" | tail -n 1 | tr -d '"'"'"' \r')
fi
notifiers=${notifiers:-ntfy},
seen=,
while [ -n "$notifiers" ]; do
	notifier=$(printf '%s' "${notifiers%%,*}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
	notifiers=${notifiers#*,}
	case $notifier in
	ntfy) file=ntfy_token ;;
	slack) file=slack_webhook_url ;;
	gotify|pushover|matrix|signal|email|webhook) file=$notifier.json ;;
	*) echo "AAC_BROKER_NOTIFIERS: empty or unknown notifier" >&2; exit 2 ;;
	esac
	case $seen in
	*,"$notifier",*) echo "AAC_BROKER_NOTIFIERS: duplicate notifier" >&2; exit 2 ;;
	esac
	seen=$seen$notifier,
	if [ -L "$dest/$file" ] || [ -L "$dest/$file.sealed" ] || { [ -e "$dest/$file" ] && [ -e "$dest/$file.sealed" ]; }; then
		echo "keep just one regular file: secrets/$file or secrets/$file.sealed" >&2
		missing=1
	elif [ -f "$dest/$file" ] && [ -s "$dest/$file" ]; then
		chmod 600 "$dest/$file"
	elif [ -f "$dest/$file.sealed" ] && [ -s "$dest/$file.sealed" ]; then
		chmod 600 "$dest/$file.sealed"
	else
		echo "write secrets/$file as one line, mode 600 (see Notifiers)" >&2
		missing=1
	fi
done
for f in identity fingerprint psks.json laptop.token items.json; do
	if [ -f "$dest/$f" ]; then
		chmod 600 "$dest/$f"
	fi
done
if [ -f "$dest/postgres_password" ]; then
	chmod 400 "$dest/postgres_password"
fi
if [ "$missing" -ne 0 ]; then
	exit 2
fi
echo "secrets/ is ready"
