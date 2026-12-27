#!/bin/sh
# Builds ocpanel's .deb, .rpm and .apk for one architecture with nfpm and
# packaging/nfpm.yaml, and ocpanel-witness's with packaging/nfpm-witness.yaml,
# from one static binary, into <out dir>:
#   ocpanel_<version>-1_<amd64|arm64|armhf>.deb
#   ocpanel-<version>-1.<x86_64|aarch64|armv7hl>.rpm
#   ocpanel-<version>-r1.<x86_64|aarch64|armv7>.apk
# and the same names with ocpanel-witness in place of ocpanel.
# The .apk's name includes its architecture so the three can be side by
# side; a repository keeps it as ocpanel-<version>-r1.apk in that
# architecture's directory, the name apk fetches. APK_SIGNING_KEY_FILE names
# the RSA key that signs the .apk and OPENPGP_SIGNING_KEY_FILE the armored
# OpenPGP key that signs the .rpm. NFPM names nfpm, by default the one on
# PATH.
#
# Usage: build-packages.sh <version> <x86_64|aarch64|armv7> <binary> <out dir>
set -eu

if [ $# -ne 4 ]; then
    echo "usage: build-packages.sh <version> <x86_64|aarch64|armv7> <binary> <out dir>" >&2
    exit 1
fi
version=$1
arch=$2
binary=$3
out=$4
: "${APK_SIGNING_KEY_FILE:?APK_SIGNING_KEY_FILE names the RSA key that signs the .apk}"
: "${OPENPGP_SIGNING_KEY_FILE:?OPENPGP_SIGNING_KEY_FILE names the OpenPGP key that signs the .rpm}"
nfpm=${NFPM:-nfpm}
case $arch in
    x86_64) nfpm_arch=amd64 ;;
    aarch64) nfpm_arch=arm64 ;;
    armv7) nfpm_arch=arm7 ;;
    *)
        echo "the architecture must be x86_64, aarch64 or armv7, not '$arch'" >&2
        exit 1
        ;;
esac
[ -x "$binary" ] || {
    echo "$binary is not an executable" >&2
    exit 1
}

root=$(cd "$(dirname "$0")/.." && pwd)
binary=$(cd "$(dirname "$binary")" && pwd)/$(basename "$binary")
mkdir -p "$out"
out=$(cd "$out" && pwd)
cd "$root"
# nfpm takes the environment in a field's value but not in a content's
# source, so the binary's path goes into a copy of the recipe; nfpm reads
# every source relative to the repository's root, where this runs.
config=$(mktemp)
trap 'rm -f "$config"' EXIT
export VERSION="$version" NFPM_ARCH="$nfpm_arch"
export APK_SIGNING_KEY_FILE OPENPGP_SIGNING_KEY_FILE
for package in ocpanel ocpanel-witness; do
    case $package in
        ocpanel) recipe=packaging/nfpm.yaml ;;
        ocpanel-witness) recipe=packaging/nfpm-witness.yaml ;;
    esac
    sed "s|\${BINARY}|$binary|" "$recipe" >"$config"
    "$nfpm" package --config "$config" --packager deb --target "$out/"
    "$nfpm" package --config "$config" --packager rpm --target "$out/"
    "$nfpm" package --config "$config" --packager apk --target "$out/$package-$version-r1.$arch.apk"
done
