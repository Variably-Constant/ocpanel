#!/bin/sh
# Rebuilds and signs the APKINDEX of every architecture directory in one
# Alpine release's repository on the package site, such as
# alpine/v3.24/main, from the .apk files in each, as abuild indexes its own.
# Runs as root in an Alpine container of that release, so the index is one
# its apk reads. The RSA key PACKAGER_PRIVKEY names signs each index, its
# public key beside it with .pub added, and that file's name is the key's
# name. apk refuses to index a package that key did not sign.
#
# Usage: apk-index.sh <repository dir> <description>
set -eu

repo=${1:?usage: apk-index.sh <repository dir> <description>}
description=${2:?usage: apk-index.sh <repository dir> <description>}
: "${PACKAGER_PRIVKEY:?PACKAGER_PRIVKEY names the RSA key that signs the index}"
repo=$(cd "$repo" && pwd)
apk add --no-cache abuild >/dev/null
cp "$PACKAGER_PRIVKEY.pub" /etc/apk/keys/
# Packages whose signatures name the key packages.variablyconstant.com.rsa.pub
# verify against it too.
cp "$PACKAGER_PRIVKEY.pub" /etc/apk/keys/packages.variablyconstant.com.rsa.pub
for dir in "$repo"/*/; do
    arch=$(basename "$dir")
    cd "$dir"
    set -- *.apk
    if [ ! -e "$1" ]; then
        echo "$dir contains no package" >&2
        exit 1
    fi
    apk index --no-warnings --quiet --output APKINDEX.tar.gz.next \
        --description "$description" --rewrite-arch "$arch" "$@"
    abuild-sign -q -k "$PACKAGER_PRIVKEY" APKINDEX.tar.gz.next
    chmod 0644 APKINDEX.tar.gz.next
    mv APKINDEX.tar.gz.next APKINDEX.tar.gz
    echo "indexed $# packages in $dir"
done
