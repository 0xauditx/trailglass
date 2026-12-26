#!/bin/sh
set -eu

fail() {
    printf 'trailglass: %s\n' "$1" >&2
    exit 1
}

fetch() {
    curl -q --fail --silent --show-error --location --proto '=https' \
        --proto-redir '=https' --connect-timeout 10 --max-time 120 "$@"
}

case $(uname -s) in
    Linux) os=linux ;;
    Darwin) os=darwin ;;
    *) fail "unsupported OS (expected Linux or macOS)" ;;
esac
case $(uname -m) in
    x86_64|amd64) arch=amd64 ;;
    arm64|aarch64) arch=arm64 ;;
    *) fail "unsupported architecture (expected amd64 or arm64)" ;;
esac

command -v curl >/dev/null || fail "curl is required"
if command -v sha256sum >/dev/null; then
    digest() { sha256sum < "$1"; }
elif command -v shasum >/dev/null; then
    digest() { shasum -a 256 < "$1"; }
else
    fail "sha256sum or shasum is required"
fi

releases=https://github.com/0xauditx/trailglass/releases
version=${TRAILGLASS_VERSION:-}
if [ -z "$version" ]; then
    url=$(fetch -o /dev/null -w '%{url_effective}' "$releases/latest")
    case $url in
        "$releases"/tag/v*) version=${url##*/} ;;
        *) fail "could not resolve the latest release" ;;
    esac
fi
version=${version#v}
case $version in
    ''|*[!a-zA-Z0-9.-]*) fail "invalid release version" ;;
esac
printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$' ||
    fail "expected a version such as v2.1.0 or 2.1.0-rc.1"

dir=${TRAILGLASS_INSTALL_DIR:-}
if [ -z "$dir" ]; then
    if [ -d /usr/local/bin ] && [ -w /usr/local/bin ]; then
        dir=/usr/local/bin
    else
        dir=${HOME:?HOME is required for a user install}/.local/bin
    fi
fi
case $dir in /*) ;; *) dir=$PWD/$dir ;; esac
[ ! -d "$dir/trailglass" ] || fail "destination is a directory"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/trailglass.XXXXXXXX")
stage=
cleanup() {
    if [ -n "$stage" ]; then rm -f "$stage"; fi
    rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

asset=trailglass_${version}_${os}_${arch}.tar.gz
base=$releases/download/v$version
fetch -o "$tmp/SHA256SUMS" "$base/SHA256SUMS"
fetch -o "$tmp/$asset" "$base/$asset"

expected=$(awk -v name="$asset" '
    $2 == name {
        if (++count > 1 || NF != 2 || length($1) != 64 || $1 ~ /[^0-9a-f]/) exit 1
        print $1
    }
    END { if (count != 1) exit 1 }
' "$tmp/SHA256SUMS") || fail "missing, duplicate or invalid checksum for $asset"
actual=$(digest "$tmp/$asset")
[ "${actual%% *}" = "$expected" ] || fail "SHA-256 mismatch for $asset"

tar -xzf "$tmp/$asset" -C "$tmp" trailglass
[ -f "$tmp/trailglass" ] && [ ! -L "$tmp/trailglass" ] || fail "expected a regular binary"
mkdir -p "$dir"
stage=$(mktemp "$dir/.trailglass.XXXXXXXX")
cat "$tmp/trailglass" > "$stage"
chmod 755 "$stage"
mv -f "$stage" "$dir/trailglass"
stage=
"$dir/trailglass" version
