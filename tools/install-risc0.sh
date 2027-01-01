#!/usr/bin/env bash
# Pinned, user-local, CPU-only release toolchain. No modification to rustup defaults.
set -euo pipefail
if [[ $(uname -sm) != 'Linux x86_64' ]]; then
    echo "The pinned binary kit requires Linux x86-64." >&2
    exit 2
fi
dest=${1:-"${XDG_DATA_HOME:-$HOME/.local/share}/mprd/risc0-3.2.0"}
mkdir -p "$(dirname "$dest")"
if [[ -e $dest ]]; then
    echo "Destination exists. Use the existing installation or a new directory." >&2
    exit 2
fi
work=$(mktemp -d "$(dirname "$dest")/.mprd-install.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
fetch() {
    local name=$1 digest=$2 url=$3
    if [[ -n ${MPRD_RISC0_ARCHIVES:-} ]]; then
        cp "$MPRD_RISC0_ARCHIVES/$name" "$work/$name"
    else
        curl --fail --location --proto '=https' --proto-redir '=https' --retry 3 "$url" -o "$work/$name"
    fi
    (cd "$work" && printf '%s  %s\n' "$digest" "$name" | sha256sum --check)
}
fetch release.tgz 76a7b1459ebbf5ec664f8ab4d7b8d69735eaa993ec0fa444156e581aec03dbfc \
    https://github.com/risc0/risc0/releases/download/v3.2.0/cargo-risczero-x86_64-unknown-linux-gnu.tgz
fetch r0.tar.gz 100b597d605b706bec94e1d32bfaaf5851df8d75173f986d4b56a3e90916be53 \
    https://github.com/risc0/rust/releases/download/r0.1.97.0/rust-toolchain-x86_64-unknown-linux-gnu.tar.gz
kit="$work/kit"
compiler="$kit/toolchains/v1.97.0-rust-x86_64-unknown-linux-gnu"
mkdir -p "$compiler" "$kit/bin"
tar -xzf "$work/release.tgz" --no-same-owner -C "$kit/bin" r0vm cargo-risczero
tar -xzf "$work/r0.tar.gz" --no-same-owner -C "$compiler"
printf '[default_versions]\nrust = "1.97.0"\n' >"$kit/settings.toml"
[[ $("$kit/bin/r0vm" --version) = 'risc0-r0vm 3.2.0' ]]
[[ $("$compiler/bin/rustc" --version) = 'rustc 1.97.0-dev (e638c6cfe 2026-07-15)' ]]
mv -T "$kit" "$dest"
printf 'Installed in %s\n' "$dest"
