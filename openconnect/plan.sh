#!/bin/sh
# Determines what the openconnect workflow builds, and prints it as key=value
# lines for GITHUB_OUTPUT:
#   version     the newest openconnect release
#   gnutls      the newest GnuTLS release, which libopenconnect links to
#   leancrypto  the newest leancrypto release, which GnuTLS is built with
#   nettle      the newest nettle 3 release, which GnuTLS is built with on a
#               release whose own nettle is older than GnuTLS needs
#   releases    the releases the client is built for, each with its apt suite
#               and the container image it builds in, written as
#               [{"suite":"trixie","image":"debian:trixie"},...]
#   pkgrel      the package release to build: the .deb's -1+ocpanel<pkgrel + 1>
#   build       true when a release's suite has no published build of version,
#               or has one on another GnuTLS, leancrypto or nettle, or when
#               REBUILD is true
# SITE is the package site's address; set to the empty string, nothing counts
# as published. REBUILD=true asks for a new build of a version already
# published, with the next pkgrel. VERSION, GNUTLS_VERSION, LEANCRYPTO_VERSION
# and NETTLE_VERSION name the releases to judge in place of the newest. Needs
# curl.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
latest=$here/../ocserv/latest-version.sh
site=${SITE-https://packages.ocpanel.app}
rebuild=${REBUILD:-false}
version=${VERSION:-$(sh "$latest" openconnect)}
gnutls=${GNUTLS_VERSION:-$(sh "$latest" gnutls)}
leancrypto=${LEANCRYPTO_VERSION:-$(sh "$latest" leancrypto)}
nettle=${NETTLE_VERSION:-$(sh "$latest" nettle)}
# Each release as <suite>=<image>: Debian 13, Ubuntu 24.04 and Ubuntu 26.04.
releases="trixie=debian:trixie noble=ubuntu:24.04 resolute=ubuntu:26.04"

# The highest pkgrel any suite publishes for version, or -1; whether some
# suite publishes none; and whether a published build of version is on
# another GnuTLS, leancrypto or nettle, which the ending of its description
# names, as debian/rules writes it: nettle only where the build has its own.
highest=-1
missing=false
stale=false
index=$(mktemp)
trap 'rm -f "$index"' EXIT

for release in $releases; do
    suite=${release%%=*}
    if [ -z "$site" ]; then
        missing=true
        continue
    fi
    url="$site/apt/dists/$suite/main/binary-amd64/Packages"
    code=$(curl -sS --retry 5 --retry-delay 5 -o "$index" -w '%{http_code}' "$url")
    case $code in
        200)
            published=$(awk '/^Package:/ { name = $2 } /^Version:/ && name == "openconnect" { print $2 }' "$index")
            description=$(awk '/^Package:/ { name = $2 }
                /^Description:/ && name == "openconnect" { print substr($0, 14) }' "$index")
            ;;
        404)
            published=""
            description=""
            ;;
        *)
            echo "$url returned $code" >&2
            exit 1
            ;;
    esac
    # A suite's build of version is <version>-1+ocpanel<pkgrel + 1>~<suite>.
    case $published in
        "$version-1+ocpanel"*"~$suite")
            rel=${published#"$version-1+ocpanel"}
            rel=${rel%"~$suite"}
            ;;
        *) rel="" ;;
    esac
    case $rel in
        '' | *[!0-9]*)
            missing=true
            continue
            ;;
    esac
    if [ "$((rel - 1))" -gt "$highest" ]; then
        highest=$((rel - 1))
    fi
    case $description in
        *"(GnuTLS $gnutls, leancrypto $leancrypto)") ;;
        *"(GnuTLS $gnutls, leancrypto $leancrypto, nettle $nettle)") ;;
        *) stale=true ;;
    esac
done

if [ "$highest" -lt 0 ]; then
    pkgrel=0
    build=true
elif [ "$missing" = true ] || [ "$stale" = true ] || [ "$rebuild" = true ]; then
    pkgrel=$((highest + 1))
    build=true
else
    pkgrel=$highest
    build=false
fi

json=""
for release in $releases; do
    json="$json${json:+,}{\"suite\":\"${release%%=*}\",\"image\":\"${release#*=}\"}"
done

echo "version=$version"
echo "gnutls=$gnutls"
echo "leancrypto=$leancrypto"
echo "nettle=$nettle"
echo "releases=[$json]"
echo "pkgrel=$pkgrel"
echo "build=$build"
