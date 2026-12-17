#!/bin/sh
# Install boopie and aac-broker from a signed release.
#
#   curl -fsSL https://raw.githubusercontent.com/smangings/boopie/main/install.sh | sh
#
# Verify the Ed25519 signature over SHA256SUMS, then each binary's digest,
# optional provenance and reported version before replacing any file.
#
# Variables, all optional:
#   BOOPIE_VERSION            pin a release such as 0.2.0, allowing downgrade
#   BOOPIE_INSTALL_DIR        default /usr/local/bin as root, else ~/.local/bin
#   BOOPIE_BINARIES           default "boopie aac-broker"
#   BOOPIE_RELEASE_URL        default https://github.com/smangings/boopie/releases
#   BOOPIE_RELEASE_KEY_FILE   a PEM public key to trust instead of the one below
#   BOOPIE_VERIFY_ATTESTATION 1 to also check build provenance with gh
#
# Needs: Linux (glibc) or macOS on x86_64 or aarch64, curl, and OpenSSL 3
# (on macOS, a Homebrew openssl@3 first on PATH: the system one is LibreSSL).
set -eu

# The release key. scripts/release-keygen writes it here and in
# release/public-key.pem; a test checks that the two match.
release_key='
'

default_releases=https://github.com/smangings/boopie/releases

die() {
	printf 'install.sh: %s\n' "$*" >&2
	exit 1
}

need() {
	command -v "$1" >/dev/null 2>&1 || die "$1 is required"
}

case $(uname -s) in
Linux)
	os=unknown-linux-gnu
	for loader in /lib/ld-musl-*; do
		[ -e "$loader" ] && die "release binaries need glibc; this system uses musl"
	done
	;;
Darwin) os=apple-darwin ;;
*) die "releases are published for Linux and macOS only" ;;
esac
case $(uname -m) in
x86_64 | amd64) target=x86_64-$os ;;
aarch64 | arm64) target=aarch64-$os ;;
*) die "releases are published for x86_64 and aarch64 only" ;;
esac

need curl
need openssl
need awk
case $(openssl version 2>/dev/null) in
"OpenSSL "[3-9]* | "OpenSSL "[1-9][0-9]*) ;;
*) die "OpenSSL 3 or newer is required to check the Ed25519 signature" ;;
esac

base=${BOOPIE_RELEASE_URL:-$default_releases}
while :; do
	case $base in
	*/) base=${base%/} ;;
	*) break ;;
	esac
done
case $base in
https://?*) proto='=https' ;;
http://127.0.0.1[:/]* | http://localhost[:/]* | "http://[::1]"[:/]*) proto='=http,https' ;;
*) die "BOOPIE_RELEASE_URL must be https://, or http:// to a loopback address" ;;
esac
case $base in
*@* | *\?* | *\#*) die "BOOPIE_RELEASE_URL must not have a user name, query or fragment" ;;
esac

# Compare release SemVer (no build metadata). Use digit counts then byte
# order, not awk floating point, even for long numeric prerelease fields.
compare_versions() {
	printf '%s\n%s\n' "$1" "$2" | LC_ALL=C awk '
	function parse(s, parts,    dash, n, i) {
		if (s !~ /^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$/) exit 1
		dash = index(s, "-")
		if (dash) s = substr(s, 1, dash-1) "." substr(s, dash+1)
		n = split(s, parts, /\./)
		for (i=1; i<=n; i++) if (parts[i] ~ /^0[0-9]+$/) exit 1
		return n
	}
	function compare(a,b,    an,bn) {
		an = (a ~ /^[0-9]+$/); bn = (b ~ /^[0-9]+$/)
		if (an != bn) return an ? -1 : 1
		if (an && length(a) != length(b)) return length(a) < length(b) ? -1 : 1
		if ("x" a == "x" b) return 0
		return "x" a < "x" b ? -1 : 1
	}
	NR == 1 { na = parse($0, left) }
	NR == 2 {
		nb = parse($0, right)
		for (i=1; i<=na && i<=nb; i++) {
			c = compare(left[i], right[i]); if (c) break
		}
		if (!c && na != nb) {
			c = (na < nb) ? -1 : 1
			if (na == 3 || nb == 3) c = -c
		}
		print c
	}
	END { if (NR != 2) exit 1 }'
}

if [ -n "${BOOPIE_VERSION:-}" ]; then
	want=${BOOPIE_VERSION#v}
	compare_versions "$want" "$want" >/dev/null || die "BOOPIE_VERSION must be a release version such as 0.2.0"
	sums_dir="download/v$want"
else
	want=
	sums_dir=latest/download
fi

# BOOPIE_BINARIES is a list of words, never a glob.
set -f
binaries=
for bin in ${BOOPIE_BINARIES-boopie aac-broker}; do
	case $bin in
	boopie | aac-broker) ;;
	*) die "BOOPIE_BINARIES may name boopie and aac-broker only" ;;
	esac
	case " $binaries " in
	*" $bin "*) die "duplicate binary name" ;;
	esac
	binaries="$binaries $bin"
done
[ -n "$binaries" ] || die "BOOPIE_BINARIES is empty"

if [ -n "${BOOPIE_INSTALL_DIR:-}" ]; then
	dir=$BOOPIE_INSTALL_DIR
elif [ "$(id -u)" -eq 0 ]; then
	dir=/usr/local/bin
else
	[ -n "${HOME:-}" ] || die "HOME is not set; set BOOPIE_INSTALL_DIR"
	dir=$HOME/.local/bin
fi

tmp=$(mktemp -d)
staging=
rollback=
cleanup() {
	trap '' HUP INT TERM
	keep=
	for bin in $rollback; do
		# A failed rename leaves the staged file in place.
		[ ! -e "$staging/$bin" ] || continue
		failed=
		if [ -f "$staging/$bin.previous" ]; then
			mv -f -- "$staging/$bin.previous" "$dir/$bin" || failed=1
		else
			rm -f -- "$dir/$bin" || failed=1
		fi
		if [ -n "$failed" ]; then
			printf 'rollback failed for %s %s; check %s for backups\n' "$bin" "$version" "$staging" >&2
			keep=1
		else
			printf 'rolled back %s\n' "$bin" >&2
		fi
	done
	if [ -n "$staging" ] && [ -z "$keep" ]; then rm -rf -- "$staging"; fi
	rm -rf -- "$tmp"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

if [ -n "${BOOPIE_RELEASE_KEY_FILE:-}" ]; then
	[ -r "$BOOPIE_RELEASE_KEY_FILE" ] || die "cannot read BOOPIE_RELEASE_KEY_FILE"
	key=$BOOPIE_RELEASE_KEY_FILE
else
	case $release_key in
	*"BEGIN PUBLIC KEY"*) ;;
	*) die "this install.sh has no release key yet; set BOOPIE_RELEASE_KEY_FILE" ;;
	esac
	key=$tmp/release-key.pem
	printf '%s\n' "$release_key" >"$key"
fi
if grep -q 'PRIVATE KEY-----' "$key"; then
	die "BOOPIE_RELEASE_KEY_FILE is a private key; give the release public key"
fi

fetch() {
	curl -q -fsL --retry 2 --proto "$proto" --proto-redir '=https' \
		-o "$tmp/$2" -- "$base/$1/$2" 2>/dev/null ||
		die "cannot download $2"
}

fetch "$sums_dir" SHA256SUMS
fetch "$sums_dir" SHA256SUMS.sig
openssl pkeyutl -verify -pubin -inkey "$key" -rawin \
	-in "$tmp/SHA256SUMS" -sigfile "$tmp/SHA256SUMS.sig" >/dev/null 2>&1 ||
	die "SHA256SUMS: the signature does not match the release key"

# The version is the one in the signed file names.
version=$(sed -n "s/^[0-9a-f]\{64\}  boopie-v\([0-9A-Za-z.-]*\)-$target\$/\1/p" "$tmp/SHA256SUMS" | head -n 1)
[ -n "$version" ] || version=$(sed -n "s/^[0-9a-f]\{64\}  aac-broker-v\([0-9A-Za-z.-]*\)-$target\$/\1/p" "$tmp/SHA256SUMS" | head -n 1)
[ -n "$version" ] || die "SHA256SUMS lists no binary for $target"
compare_versions "$version" "$version" >/dev/null || die "invalid release version"
if [ -n "$want" ] && [ "$version" != "$want" ]; then
	die "the release for $want lists binaries for $version"
fi

# Check every requested target, even if another one needs an upgrade.
change=
for bin in $binaries; do
	path=$dir/$bin
	if [ -L "$path" ] || { [ -e "$path" ] && [ ! -f "$path" ]; }; then
		die "$bin is not a regular file; nothing was replaced"
	fi
	if [ -n "$want" ] || [ ! -e "$path" ]; then
		change=1
		continue
	fi
	got=$(env -i "$path" --version </dev/null 2>/dev/null) || die "cannot check installed $bin version"
	case $got in
	"$bin "*) current=${got#* } ;;
	*) die "invalid installed $bin version" ;;
	esac
	order=$(compare_versions "$version" "$current") || die "invalid installed $bin version"
	case $order in
	-1) die "latest is older than installed $bin; pin BOOPIE_VERSION to downgrade" ;;
	0) ;;
	1) change=1 ;;
	*) die "cannot compare $bin versions" ;;
	esac
done
if [ -z "$change" ]; then
	printf 'release %s already installed\n' "$version"
	exit 0
fi

repo=
if [ "${BOOPIE_VERIFY_ATTESTATION:-}" = 1 ]; then
	need gh
	case $base in
	https://github.com/*/*/releases)
		repo=${base#https://github.com/}
		repo=${repo%/releases}
		;;
	*) die "BOOPIE_VERIFY_ATTESTATION needs a github.com release URL" ;;
	esac
fi

for bin in $binaries; do
	file=$bin-v$version-$target
	expected=$(awk -v f="$file" '
		$2 == f && length($1) == 64 && $1 !~ /[^0-9a-f]/ { print $1; n++ }
		END { exit n == 1 ? 0 : 1 }' "$tmp/SHA256SUMS") ||
		die "SHA256SUMS must list $file exactly once"
	fetch "download/v$version" "$file"
	actual=$(openssl dgst -sha256 -r "$tmp/$file" | cut -c1-64)
	[ "$actual" = "$expected" ] || die "$file: the download does not match SHA256SUMS"
	if [ -n "$repo" ]; then
		gh attestation verify "$tmp/$file" --repo "$repo" \
			--signer-workflow "$repo/.github/workflows/release.yml" >/dev/null 2>&1 ||
			die "$file: gh attestation verify failed"
	fi
done

# A private staging directory on the destination filesystem allows atomic
# renames and hard-link backups, even when the download directory is noexec.
mkdir -p -- "$dir"
staging=$(mktemp -d "$dir/.boopie.install-XXXXXXXX")
for bin in $binaries; do
	cp -- "$tmp/$bin-v$version-$target" "$staging/$bin"
	chmod 0755 "$staging/$bin"
	got=$(env -i "$staging/$bin" --version </dev/null 2>/dev/null) || die "cannot run new $bin"
	[ "$got" = "$bin $version" ] || die "$bin does not report version $version"
	if [ -f "$dir/$bin" ]; then
		ln -- "$dir/$bin" "$staging/$bin.previous" || die "cannot back up $bin; nothing was replaced"
	fi
done
for bin in $binaries; do
	rollback="$bin $rollback"
	mv -f -- "$staging/$bin" "$dir/$bin" || die "cannot replace $bin"
done
rollback=
for bin in $binaries; do
	printf 'installed %s %s at %s\n' "$bin" "$version" "$dir/$bin"
done

case :${PATH:-}: in
*:"$dir":*) ;;
*) printf 'install.sh: %s is not on PATH\n' "$dir" >&2 ;;
esac
