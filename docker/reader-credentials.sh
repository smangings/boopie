# Sourced by the broker entrypoint after it has verified the private tmpfs.
# The read-only source mount is controlled by the operator. Never copy an
# arbitrary path from reader JSON or an unrecognized store-* file.
copy_reader_credentials() (
	[ -n "${BOOPIE_SECRET_STORES_FILE:-}" ] || exit 0
	export LC_ALL=C
	for src in "$cred"/store-token-?* "$cred"/store-age-?* "$cred"/store-value-?*; do
		[ -e "$src" ] || [ -L "$src" ] || continue
		name=${src##*/}
		base=${name%.sealed}
		case $base in
		store-token-|store-age-|store-value-|*.sealed|*[!A-Za-z0-9._-]*) continue ;;
		esac
		[ "${#base}" -le 64 ] || continue
		# As with notifier files, a private copy must not hide unsafe input.
		case $(stat -c '%a:%h' -- "$src") in
		400:1|600:1) ;;
		*) printf 'aac-broker: reader credentials must be private single-link files\n' >&2; exit 1 ;;
		esac
		if [ -L "$src" ] || [ ! -f "$src" ]; then
			printf 'aac-broker: refusing unsafe reader credential\n' >&2
			exit 1
		fi
		# Preserve both forms if present so the broker can reject ambiguity.
		copy_in "$src" "$name"
	done
)
