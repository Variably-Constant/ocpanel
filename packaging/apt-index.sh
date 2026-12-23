#!/bin/sh
# Indexes and signs one suite of the package site's apt repository. In
# <apt dir>, the .deb files under the suite's pool paths go into
# dists/<suite>/main for amd64, arm64 and armhf, the source packages there,
# when they have any, into its source index, and the suite's Release is signed
# with the OpenPGP key in GNUPGHOME as InRelease and Release.gpg. The suites
# and their pool paths:
#   stable    main/o/ocpanel
#   trixie    main/o/ocserv and main/o/openconnect/trixie, for Debian 13
#   noble     main/o/openconnect/noble, for Ubuntu 24.04
#   resolute  main/o/openconnect/resolute, for Ubuntu 26.04
# Each suite lists only its own pool paths, so a package built for one release
# is never offered to another, and whichever workflow publishes into a suite
# indexes all of it. A pool path nothing has been published to yet is skipped.
# Runs in a Debian container with apt-utils and gnupg.
#
# Usage: apt-index.sh <apt dir> <suite>
set -eu

if [ $# -ne 2 ]; then
    echo "usage: apt-index.sh <apt dir> <suite>" >&2
    exit 1
fi
cd "$1"
suite=$2
case $suite in
    stable) paths="main/o/ocpanel" ;;
    trixie) paths="main/o/ocserv main/o/openconnect/trixie" ;;
    noble | resolute) paths="main/o/openconnect/$suite" ;;
    *)
        echo "apt-index.sh knows no suite named '$suite'" >&2
        exit 1
        ;;
esac
pools=""
sources=""
for path in $paths; do
    if [ -d "pool/$path" ]; then
        pools="$pools pool/$path"
        set -- "pool/$path"/*.dsc
        if [ -e "$1" ]; then
            sources="$sources pool/$path"
        fi
    fi
done
if [ -z "$pools" ]; then
    echo "the $suite suite has no pool yet: none of $paths is under $PWD/pool" >&2
    exit 1
fi
architectures="amd64 arm64 armhf"
for arch in $architectures; do
    mkdir -p "dists/$suite/main/binary-$arch"
    for pool in $pools; do
        apt-ftparchive --arch "$arch" packages "$pool"
    done >"dists/$suite/main/binary-$arch/Packages"
    gzip -9nkf "dists/$suite/main/binary-$arch/Packages"
done
rm -rf "dists/$suite/main/source"
if [ -n "$sources" ]; then
    mkdir -p "dists/$suite/main/source"
    for pool in $sources; do
        apt-ftparchive sources "$pool"
    done >"dists/$suite/main/source/Sources"
    gzip -9nkf "dists/$suite/main/source/Sources"
fi
rm -f "dists/$suite/Release" "dists/$suite/InRelease" "dists/$suite/Release.gpg"
apt-ftparchive \
    -o APT::FTPArchive::Release::Origin=packages.ocpanel.app \
    -o APT::FTPArchive::Release::Label=ocpanel \
    -o "APT::FTPArchive::Release::Suite=$suite" \
    -o "APT::FTPArchive::Release::Codename=$suite" \
    -o "APT::FTPArchive::Release::Architectures=$architectures" \
    -o APT::FTPArchive::Release::Components=main \
    release "dists/$suite" >Release.next
mv Release.next "dists/$suite/Release"
gpg --batch --yes --clearsign -o "dists/$suite/InRelease" "dists/$suite/Release"
gpg --batch --yes --armor --detach-sign -o "dists/$suite/Release.gpg" "dists/$suite/Release"
