#!/bin/sh
# Puts ocpanel's and ocpanel-witness's packages from <packages dir>, as
# build-packages.sh names them, into the package site in <site dir>,
# replacing any older ones, and
# rebuilds and signs the site's repositories with a container engine:
#   apt/     pool/main/o/ocpanel/*.deb and dists/stable, whose Release the
#            OpenPGP key signs as InRelease and Release.gpg (debian:trixie)
#   rpm/     the .rpm files and repodata, whose repomd.xml the OpenPGP key
#            signs as repomd.xml.asc (fedora)
#   alpine/  ocpanel-<version>-r1.apk and ocpanel-witness-<version>-r1.apk in
#            each architecture directory of every
#            Alpine release the site already serves ocserv to, each index
#            rebuilt and signed by apk-index.sh in that release's container
#   keys/    the public keys: packages.ocpanel.app.asc, the same as
#            a binary keyring in .gpg for apt's signed-by, and
#            packages.ocpanel.app.rsa.pub for apk
# OPENPGP_SIGNING_KEY_FILE names the armored OpenPGP private key and
# APK_SIGNING_KEY_FILE the RSA private key, with its .pub beside it.
#
# Usage: build-repositories.sh <site dir> <packages dir> [<container engine>]
set -eu

if [ $# -lt 2 ] || [ $# -gt 3 ]; then
    echo "usage: build-repositories.sh <site dir> <packages dir> [<container engine>]" >&2
    exit 1
fi
: "${OPENPGP_SIGNING_KEY_FILE:?OPENPGP_SIGNING_KEY_FILE names the armored OpenPGP private key}"
: "${APK_SIGNING_KEY_FILE:?APK_SIGNING_KEY_FILE names the RSA private key}"
engine=${3:-docker}
packaging=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1/keys"
site=$(cd "$1" && pwd)
packages=$(cd "$2" && pwd)
keys=$(mktemp -d)
trap 'rm -f "$keys"/*; rmdir "$keys"' EXIT
cp "$OPENPGP_SIGNING_KEY_FILE" "$keys/openpgp.asc"
cp "$APK_SIGNING_KEY_FILE" "$keys/packages.ocpanel.app.rsa"
cp "$APK_SIGNING_KEY_FILE.pub" "$keys/packages.ocpanel.app.rsa.pub"

run() {
    image=$1
    shift
    "$engine" run --rm -v "$site:/site" -v "$packages:/packages:ro" -v "$keys:/keys:ro" \
        -v "$packaging:/packaging:ro" "$image" sh -euc "$@"
}

set -- "$packages"/ocpanel_*.deb
[ -e "$1" ] || {
    echo "$packages contains no ocpanel .deb" >&2
    exit 1
}

echo "apt"
mkdir -p "$site/apt/pool/main/o/ocpanel"
rm -f "$site"/apt/pool/main/o/ocpanel/ocpanel_*.deb "$site"/apt/pool/main/o/ocpanel/ocpanel-witness_*.deb
cp "$packages"/ocpanel_*.deb "$packages"/ocpanel-witness_*.deb "$site/apt/pool/main/o/ocpanel/"
# shellcheck disable=SC2016 # the container's shell expands this script
run docker.io/library/debian:trixie '
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends apt-utils gnupg >/dev/null
    export GNUPGHOME=$(mktemp -d)
    gpg --batch --quiet --import /keys/openpgp.asc
    sh /packaging/apt-index.sh /site/apt stable
    gpg --batch --yes --armor --export >/site/keys/packages.ocpanel.app.asc
    gpg --batch --yes --export >/site/keys/packages.ocpanel.app.gpg
'

echo "rpm"
mkdir -p "$site/rpm"
rm -f "$site"/rpm/ocpanel-*.rpm
cp "$packages"/ocpanel-*.rpm "$site/rpm/"
# shellcheck disable=SC2016 # the container's shell expands this script
run docker.io/library/fedora:latest '
    dnf -q -y install createrepo_c gnupg2 >/dev/null
    export GNUPGHOME=$(mktemp -d)
    gpg --batch --quiet --import /keys/openpgp.asc
    createrepo_c --quiet --update /site/rpm
    rm -f /site/rpm/repodata/repomd.xml.asc
    gpg --batch --yes --armor --detach-sign -o /site/rpm/repodata/repomd.xml.asc /site/rpm/repodata/repomd.xml
'

echo "alpine"
cp "$keys/packages.ocpanel.app.rsa.pub" "$site/keys/"
for release in "$site"/alpine/v*/; do
    [ -d "$release/main" ] || continue
    branch=$(basename "$release")
    rm -f "$release"/main/*/ocpanel-[0-9]*.apk "$release"/main/*/ocpanel-witness-[0-9]*.apk
    for apk in "$packages"/ocpanel-*.apk; do
        arch=${apk%.apk}
        arch=${arch##*.}
        file=${apk##*/}
        dir=$release/main/$arch
        mkdir -p "$dir"
        cp "$apk" "$dir/${file%."$arch".apk}.apk"
    done
    run "docker.io/library/alpine:${branch#v}" \
        "PACKAGER_PRIVKEY=/keys/packages.ocpanel.app.rsa sh /packaging/apk-index.sh /site/alpine/$branch/main 'packages.ocpanel.app $branch'"
done
echo "done"
