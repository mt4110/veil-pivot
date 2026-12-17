#!/bin/sh
# Online developer check only. Never run inside the experimental sandbox.
set -eu
cd "$(dirname "$0")/.."
umask 077
version=0.22.3
toolchain=$(sed -n 's/^channel = "\([^"]*\)"$/\1/p' rust-toolchain.toml)
test -n "$toolchain"
case "$(uname -s)-$(uname -m)" in
    Darwin-arm64)
        target=aarch64-apple-darwin
        archive_hash=be9bf38764d7b87998a27cd1897e507161bd6ac18fca12609cb292b6853ba4c9
        binary_hash=fe2248c3380ef40b67839a65905134ca592d50d20976635fdd58f9629b191594
        ;;
    Linux-x86_64)
        target=x86_64-unknown-linux-musl
        archive_hash=f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c
        binary_hash=5e7b8eeebfd444dad8e949ca7ba2148091fd56e5a7e6464dc59c76a2225f81ad
        ;;
    *)
        echo "Use a verified cargo-deny $version binary with --locked check -D warnings." >&2
        exit 2
        ;;
esac

verify_hash() {
    line=$(sha256sum "$1")
    if [ "${line%% *}" != "$2" ]; then
        echo "cargo-deny checksum mismatch: $1" >&2
        exit 1
    fi
}

stem=cargo-deny-$version-$target
cache=.tools-cache/$stem
if [ -L .tools-cache ] || [ -L "$cache" ] || [ -L "$cache/cargo-deny" ]; then
    echo "Refusing a symlink in the tool cache." >&2
    exit 1
fi
if [ ! -f "$cache/cargo-deny" ]; then
    mkdir -p .tools-cache
    download=$(mktemp -d ".tools-cache/fetch.XXXXXXXX")
    curl --proto '=https' --proto-redir '=https' --fail --silent --show-error \
        --location --retry 3 --max-time 120 \
        "https://github.com/EmbarkStudios/cargo-deny/releases/download/$version/$stem.tar.gz" \
        --output "$download/release.tar.gz"
    verify_hash "$download/release.tar.gz" "$archive_hash"
    mkdir "$cache"
    tar -xzf "$download/release.tar.gz" -C "$cache" --strip-components=1 "$stem/cargo-deny"
fi
verify_hash "$cache/cargo-deny" "$binary_hash"
rustup run "$toolchain" "$PWD/$cache/cargo-deny" --locked check -D warnings --show-stats
