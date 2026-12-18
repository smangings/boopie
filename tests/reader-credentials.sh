#!/bin/sh
# Test the same copy function used by the root entrypoint without needing
# Docker or privileges. All values are synthetic.
set -eu
. ./docker/reader-credentials.sh
umask 077
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
cred=$root/source
privdir=$root/private
mkdir "$cred" "$privdir"
copy_in() { install -T -m 0400 -- "$1" "$privdir/$2"; }
unset BOOPIE_SECRET_STORES_FILE
for name in store-token-test store-token-test.sealed store-age-example.sealed store-value-api store-unrelated store-token-.sealed store-age-bad.sealed.sealed 'store-value-no spaces'; do
	printf 'example\n' > "$cred/$name"
done
copy_reader_credentials
[ -z "$(ls -A "$privdir")" ]
BOOPIE_SECRET_STORES_FILE=/config/readers.json
copy_reader_credentials
[ "$(ls -A "$privdir" | wc -l)" -eq 4 ]
for name in store-token-test store-token-test.sealed store-age-example.sealed store-value-api; do
	cmp "$cred/$name" "$privdir/$name"
	[ "$(stat -c %a "$privdir/$name")" = 400 ]
done
for bad in link hardlink mode; do
	case $bad in
	link) ln -s "$cred/store-unrelated" "$cred/store-value-invalid" ;;
	hardlink) ln "$cred/store-unrelated" "$cred/store-value-invalid" ;;
	mode) touch "$cred/store-value-invalid"; chmod 0644 "$cred/store-value-invalid" ;;
	esac
	if copy_reader_credentials 2>/dev/null; then exit 1; fi
	[ ! -e "$privdir/store-value-invalid" ]
	rm "$cred/store-value-invalid"
done
