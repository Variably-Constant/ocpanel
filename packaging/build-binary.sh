#!/bin/sh
# Builds ocpanel's static binary for one Rust target as every release
# publishes it, in the Rust image the panel builds with, and writes it to
# <out dir>/ocpanel. x86_64 links with the image's gcc; the other targets
# cross-compile with zig through cargo-zigbuild 0.24.1, after the soft
# open-file limit is raised to the hard one, since zig builds musl with many
# files open at once. cargo-zigbuild is built from its published crate,
# checked against its SHA-256, with cargo-zigbuild-0.24.1.patch from this
# directory applied to its lock file. No target CPU is set: each target's default is its
# architecture's baseline, and cargo-zigbuild passes a set one to zig, whose
# generic ARM CPU cannot assemble the bx instruction in musl's ARM code.
# Every target installs GNU patch and the wasm32 target, which build.rs
# needs to patch and build the RemoteApp client. The release workflow and
# CI both run this script. POSIX sh.
#
# Usage: build-binary.sh <target> <out dir> [<container engine>]
#   target  x86_64-unknown-linux-musl, aarch64-unknown-linux-musl or
#           armv7-unknown-linux-musleabihf
set -eu

usage="usage: build-binary.sh <target> <out dir> [<container engine>]"
target=${1:?$usage}
out=${2:?$usage}
engine=${3:-docker}
case $target in
    x86_64-unknown-linux-musl | aarch64-unknown-linux-musl | armv7-unknown-linux-musleabihf) ;;
    *)
        echo "unsupported target: $target" >&2
        exit 1
        ;;
esac
source=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$out"
out=$(cd "$out" && pwd)

# shellcheck disable=SC2016 # the container's shell expands this script
"$engine" run --rm -v "$source:/src:ro" -v "$out:/out" -w /src -e TARGET="$target" \
    -e CARGO_TARGET_DIR=/tmp/target \
    docker.io/library/rust:1.100.0-alpine3.24@sha256:8d0e82abfdf9a38071e07cabc5afba4ddbe077631a80e4e742a760c38beadc33 \
    sh -euc '
        apk add --no-cache patch
        rustup target add "$TARGET" wasm32-unknown-unknown
        if [ "$TARGET" = x86_64-unknown-linux-musl ]; then
            cargo build --locked --release --target "$TARGET"
        else
            apk add --no-cache zig curl
            crate=cargo-zigbuild-0.24.1
            curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors -o "/tmp/$crate.crate" "https://static.crates.io/crates/cargo-zigbuild/$crate.crate" ||
                curl -4 -fsSL --retry 5 --retry-delay 5 --retry-all-errors -o "/tmp/$crate.crate" "https://static.crates.io/crates/cargo-zigbuild/$crate.crate"
            echo "3b86eef6428a2c4554e1ecdb8b193a698732f242bb15a245bf12c7935914802a  /tmp/$crate.crate" | sha256sum -c -
            tar -xzf "/tmp/$crate.crate" -C /tmp
            patch -p1 --forward --batch -d "/tmp/$crate" < "packaging/$crate.patch"
            (cd / && cargo install --locked --path "/tmp/$crate")
            ulimit -Sn "$(ulimit -Hn)"
            cargo zigbuild --locked --release --target "$TARGET"
        fi
        install -D -m 0755 "/tmp/target/$TARGET/release/ocpanel" /out/ocpanel'
