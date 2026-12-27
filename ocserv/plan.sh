#!/bin/sh
# Determines what the ocserv workflow builds, and prints it as key=value lines
# for GITHUB_OUTPUT:
#   version     the newest stable ocserv release
#   gnutls      the newest GnuTLS release, which ocserv links to
#   leancrypto  the newest leancrypto release, which GnuTLS is built with
#   branches    the Alpine releases still supported, written as
#               ["v3.24","v3.23","v3.22"], from Alpine's releases.json
#   pkgrel      the package release to build: the .apk's -r<pkgrel> and the
#               .deb's -1+ocpanel<pkgrel + 1>
#   build       true when a supported Alpine release or the Debian 13 suite
#               has no published build of version, or has one on another
#               GnuTLS or leancrypto, or when REBUILD is true
# SITE is the package site's address; set to the empty string, nothing counts
# as published. REBUILD=true asks for a new build of a version already
# published, with the next pkgrel. VERSION, GNUTLS_VERSION and
# LEANCRYPTO_VERSION name the releases to judge in place of the newest. Needs
# curl, jq and tar.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
site=${SITE-https://packages.ocpanel.app}
rebuild=${REBUILD:-false}
version=${VERSION:-$(sh "$here/latest-version.sh")}
gnutls=${GNUTLS_VERSION:-$(sh "$here/latest-version.sh" gnutls)}
leancrypto=${LEANCRYPTO_VERSION:-$(sh "$here/latest-version.sh" leancrypto)}
today=$(date -u +%Y-%m-%d)
branches=$(curl -fsSL --retry 5 --retry-delay 5 https://alpinelinux.org/releases.json \
    | jq -c --arg today "$today" '[.release_branches[]
        | select(.rel_branch != "edge" and .eol_date != null and .eol_date > $today)
        | .rel_branch]')
if [ "$branches" = "[]" ]; then
    echo "Alpine's releases.json names no supported release" >&2
    exit 1
fi

# The highest pkgrel any supported release publishes for version, or -1;
# whether some supported release publishes none; and whether a published
# build of version is on another GnuTLS or leancrypto, which the ending of
# its description names, as the APKBUILD writes it.
highest=-1
missing=false
stale=false
index=$(mktemp)
trap 'rm -f "$index"' EXIT

# judge <pkgrel> <description> counts one published build of version.
judge() {
    case $1 in
        '' | *[!0-9]*)
            missing=true
            return
            ;;
    esac
    if [ "$1" -gt "$highest" ]; then
        highest=$1
    fi
    case $2 in
        *"(GnuTLS $gnutls, leancrypto $leancrypto)") ;;
        *) stale=true ;;
    esac
}

for branch in $(printf '%s' "$branches" | jq -r '.[]'); do
    if [ -z "$site" ]; then
        missing=true
        continue
    fi
    url="$site/alpine/$branch/main/x86_64/APKINDEX.tar.gz"
    code=$(curl -sS --retry 5 --retry-delay 5 -o "$index" -w '%{http_code}' "$url")
    case $code in
        200)
            record=$(tar -xzOf "$index" APKINDEX | awk '
                /^P:/ { name = substr($0, 3) }
                /^V:/ && name == "ocserv" { v = substr($0, 3) }
                /^T:/ && name == "ocserv" { t = substr($0, 3) }
                END { print v; print t }')
            published=$(printf '%s\n' "$record" | sed -n 1p)
            description=$(printf '%s\n' "$record" | sed -n 2p)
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
    case $published in
        "$version"-r*) judge "${published##*-r}" "$description" ;;
        *) missing=true ;;
    esac
done

# The Debian 13 suite counts as one more release: its build of version is
# <version>-1+ocpanel<pkgrel + 1>, and its description ends as the
# APKBUILD's does.
if [ -z "$site" ]; then
    missing=true
else
    url="$site/apt/dists/trixie/main/binary-amd64/Packages"
    code=$(curl -sS --retry 5 --retry-delay 5 -o "$index" -w '%{http_code}' "$url")
    case $code in
        200)
            record=$(awk '
                /^Package:/ { name = $2 }
                /^Version:/ && name == "ocserv" { v = $2 }
                /^Description:/ && name == "ocserv" { t = substr($0, 14) }
                END { print v; print t }' "$index")
            published=$(printf '%s\n' "$record" | sed -n 1p)
            description=$(printf '%s\n' "$record" | sed -n 2p)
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
    case $published in
        "$version"-1+ocpanel*)
            rel=${published##*+ocpanel}
            case $rel in
                '' | *[!0-9]*) missing=true ;;
                *) judge "$((rel - 1))" "$description" ;;
            esac
            ;;
        *) missing=true ;;
    esac
fi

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

echo "version=$version"
echo "gnutls=$gnutls"
echo "leancrypto=$leancrypto"
echo "branches=$branches"
echo "pkgrel=$pkgrel"
echo "build=$build"
