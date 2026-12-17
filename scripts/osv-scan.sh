#!/bin/sh
# Update the development scanner and check the selected checkout's lockfile.
set -eu
umask 077

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

repo=$(CDPATH='' cd "$(dirname "$0")/.." && pwd)
checkout=${1:-"$repo"}
test -f "$checkout/Cargo.lock" && test -f "$checkout/osv-scanner.toml" ||
    fail 'OSV-Scanner requires Cargo.lock and osv-scanner.toml.'

case "$(uname -s)" in
    Darwin) platform=darwin ;;
    Linux) platform=linux ;;
    *) fail 'OSV-Scanner setup supports macOS and Linux.' ;;
esac
case "$(uname -m)" in
    arm64|aarch64) arch=arm64 ;;
    x86_64) arch=amd64 ;;
    *) fail 'OSV-Scanner setup supports arm64 and amd64.' ;;
esac
asset=osv-scanner_${platform}_${arch}

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum < "$1"
    else
        shasum -a 256 < "$1"
    fi
}

fetch() {
    curl -q --fail --silent --show-error --location --proto '=https' \
        --proto-redir '=https' --connect-timeout 10 --max-time 60 "$@"
}

# Fetch fresh release metadata even when the matching binary is cached.
release=$(fetch -H 'Accept: application/vnd.github+json' \
    'https://api.github.com/repos/google/osv-scanner/releases/latest')
tag=$(printf '%s\n' "$release" | jq -er \
    'select(.draft == false and .prerelease == false) |
     .tag_name | select(test("^v[0-9]+\\.[0-9]+\\.[0-9]+$"))')
digest=$(printf '%s\n' "$release" | jq -er --arg asset "$asset" \
    '[.assets[] | select(.name == $asset and .state == "uploaded")] |
     select(length == 1) | .[0].digest |
     select(test("^sha256:[0-9a-f]{64}$")) | sub("^sha256:"; "")')

cache="$repo/.tools-cache/osv-scanner"
test ! -L "$repo/.tools-cache" && test ! -L "$cache" ||
    fail 'Refusing a symbolic link in the OSV-Scanner cache.'
mkdir -p "$cache"
binary="$cache/$asset-$tag-$digest"
test ! -L "$binary" || fail 'Refusing a symbolic link at the scanner path.'
if test ! -e "$binary"; then
    download=$(mktemp "$cache/download.XXXXXXXX")
    trap 'rm -f -- "$download"' EXIT
    trap 'exit 1' HUP INT TERM
    fetch --output "$download" "https://github.com/google/osv-scanner/releases/download/$tag/$asset"
    actual=$(sha256 "$download")
    test "${actual%% *}" = "$digest" || fail "OSV-Scanner $tag download digest mismatch."
    chmod 700 "$download"
    mv -f -- "$download" "$binary"
fi
test -f "$binary" && test -x "$binary" || fail 'Scanner cache entry is not an executable file.'
actual=$(sha256 "$binary")
test "${actual%% *}" = "$digest" || fail "OSV-Scanner $tag cache digest mismatch."
printf 'OSV-Scanner %s\n' "$tag"
"$binary" scan source --lockfile "$checkout/Cargo.lock" --config "$checkout/osv-scanner.toml"
