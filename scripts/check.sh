#!/bin/sh
# Offline, unprivileged workspace checks. No container runtime or advisory fetch.
set -eu
cd "$(dirname "$0")/.."
toolchain=$(sed -n 's/^channel = "\([^"]*\)"$/\1/p' rust-toolchain.toml)
test -n "$toolchain"
export CARGO_NET_OFFLINE=true

pivot_cargo() {
    rustup run "$toolchain" cargo "$@"
}

# Check each final binary in a separate resolution, even on non-Linux hosts.
check_evidence_features() {
    selected=$(pivot_cargo tree --locked --offline --target "$1" -p "$2" \
        --invert pivot-evidence --depth 0 --format '{lib}=[{f}]')
    if [ "$selected" != "pivot_evidence=[$3]" ]; then
        printf '%s\n' "$1: unexpected features for $2: $selected" >&2
        exit 1
    fi
}

pivot_cargo fmt --all -- --check
pivot_cargo xtask check-architecture
for target in x86_64-unknown-linux-musl aarch64-unknown-linux-musl; do
    check_evidence_features "$target" pivot-worker ''
    check_evidence_features "$target" veil-pivot host
done
pivot_cargo clippy --workspace --all-targets --locked --offline -- -D warnings
pivot_cargo test --workspace --locked --offline
pivot_cargo test -p pivot-evidence --no-default-features --locked --offline
pivot_cargo check -p pivot-worker --locked --offline
