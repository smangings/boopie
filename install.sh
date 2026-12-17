#!/bin/sh
# Install boopie and aac-broker from a signed release.
#
#   curl -fsSL https://raw.githubusercontent.com/smangings/boopie/main/install.sh | sh
#
# Before anything is installed:
#   1. SHA256SUMS.sig must be a valid Ed25519 signature over SHA256SUMS by the
#      release key below (or BOOPIE_RELEASE_KEY_FILE).
#   2. Each binary must match its line in SHA256SUMS.
#   3. Each binary must report the release version.
# With BOOPIE_VERIFY_ATTESTATION=1, `gh attestation verify` must also accept
# each binary's build provenance.
#
# Variables, all optional:
#   BOOPIE_VERSION            a release such as 0.2.0 (default: the latest)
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

if [ -n "${BOOPIE_VERSION:-}" ]; then
	want=${BOOPIE_VERSION#v}
	case $want in
	[0-9]*.[0-9]*.[0-9]*) ;;
	*) die "BOOPIE_VERSION must be a release version such as 0.2.0" ;;
	esac
	case $want in
	*[!0-9A-Za-z.-]*) die "BOOPIE_VERSION must be a release version such as 0.2.0" ;;
	esac
	sums_dir="download/v$want"
else
	want=
	sums_dir=latest/download
fi

binaries=${BOOPIE_BINARIES:-boopie aac-broker}
for bin in $binaries; do
	case $bin in
	boopie | aac-broker) ;;
	*) die "BOOPIE_BINARIES may name boopie and aac-broker only" ;;
	esac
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
cleanup() {
	rm -rf -- "$tmp"
	if [ -n "$staging" ]; then
		rm -f -- "$dir/.boopie.install-$$" "$dir/.aac-broker.install-$$"
	fi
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
	curl -fsSL --retry 2 --proto "$proto" --proto-redir "$proto" \
		-o "$tmp/$2" -- "$base/$1/$2" ||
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
if [ -n "$want" ] && [ "$version" != "$want" ]; then
	die "the release for $want lists binaries for $version"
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
			--signer-workflow "$repo/.github/workflows/release.yml" >/dev/null ||
			die "$file: gh attestation verify failed"
	fi
done

# Write each binary beside the file it replaces and run it there (the
# temporary directory may be mounted noexec). Rename only when all are good,
# so a running binary is never half written.
mkdir -p -- "$dir"
staging=1
for bin in $binaries; do
	file=$bin-v$version-$target
	cp -- "$tmp/$file" "$dir/.$bin.install-$$"
	chmod 0755 "$dir/.$bin.install-$$"
	[ "$("$dir/.$bin.install-$$" --version 2>/dev/null)" = "$bin $version" ] ||
		die "$file does not report version $version"
done
for bin in $binaries; do
	mv -f -- "$dir/.$bin.install-$$" "$dir/$bin"
	printf 'installed %s %s at %s\n' "$bin" "$version" "$dir/$bin"
done

case :${PATH:-}: in
*:"$dir":*) ;;
*) printf 'install.sh: %s is not on PATH\n' "$dir" >&2 ;;
esac
