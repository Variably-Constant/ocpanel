#!/bin/sh
# Builds the openconnect client's .deb packages, openconnect, libopenconnect5
# and libopenconnect-dev, for the Debian or Ubuntu release and architecture
# this runs on, linked to a GnuTLS of their own built with leancrypto, the
# same build ocserv's package uses (../ocserv/private-gnutls.mk). On a release
# whose own nettle is older than GnuTLS needs, as Ubuntu 24.04's is, GnuTLS
# is built with a nettle of its own too. Runs as root in a debian:trixie,
# ubuntu:24.04 or ubuntu:26.04 container that has the repository's ocserv and
# openconnect directories mounted side by side. GNUTLS_VERSION,
# LEANCRYPTO_VERSION and NETTLE_VERSION name the GnuTLS, leancrypto and
# nettle releases to build with, the newest of each when unset (nettle's from
# its 3 series).
#
#   build.sh deb-package <version> <pkgrel> <out dir>
#       Builds openconnect <version>-1+ocpanel<pkgrel + 1>~<codename>, the
#       source package and the .deb files, from the debian directory beside
#       this script, into <out dir> with each release's signature.
#   build.sh deb-smoke <out dir>
#       Installs openconnect from <out dir> through apt, which must prefer
#       it and its libopenconnect5 to the release's own, and checks that it
#       runs and that libopenconnect loads GnuTLS, and GnuTLS leancrypto, and
#       nettle when the package has its own, from the package's private
#       directory.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
# David Woodhouse's key, which signs openconnect's releases, as
# https://www.infradead.org/openconnect/download.html names it.
fingerprint=BE07D9FD54809AB2C4B0FF5F63762CDA67E2F359
# Niels Möller's key, which signs nettle's releases, as
# https://www.lysator.liu.se/~nisse/nettle/ gives its fingerprint.
nettle_fingerprint=343C2FF0FBEE5EC2EDBEF399F3599FF828C67298
work=/tmp/openconnect-build
ocserv_dir=$here/../ocserv
# shellcheck source=ocserv/releases.sh
. "$ocserv_dir/releases.sh"
private=/usr/lib/openconnect/gnutls

# fetch_nettle_release <dir> downloads the nettle release NETTLE_VERSION
# names, the newest of nettle 3 when unset, into <dir> once its signature
# verifies, and keeps the signature in $work. It sets nettle_version and
# nettle, the tarball's name.
fetch_nettle_release() {
    nettle_version=${NETTLE_VERSION:-$(sh "$ocserv_dir/latest-version.sh" nettle)}
    check_version nettle "$nettle_version"
    case $nettle_version in
        3.*) ;;
        *)
            echo "nettle $nettle_version is not a nettle 3 release, whose ABI the releases' own nettle has" >&2
            exit 1
            ;;
    esac
    nettle=nettle-$nettle_version.tar.gz
    # The signature is checked below, so a mirror will do when the server
    # itself does not respond.
    for server in https://ftp.gnu.org/gnu https://ftpmirror.gnu.org/gnu; do
        if fetch "$1/$nettle" "$server/nettle/$nettle" &&
            fetch "$work/$nettle.sig" "$server/nettle/$nettle.sig"; then
            break
        fi
    done
    verified "$1/$nettle" "$work/$nettle.sig" "$here/nettle-signing-key.asc" "$nettle_fingerprint"
}

# deb_lay_out <version> <revision> <codename> fetches and verifies the
# releases and lays out the source tree, with the GnuTLS and leancrypto
# releases as the source package's gnutls and leancrypto components, and
# nettle's as its nettle component when the release's own nettle is too old,
# then changes into it. It sets top and tree.
deb_lay_out() {
    version=$1
    revision=$2
    codename=$3
    top=$work/debian
    rm -rf "$top"
    check_version openconnect "$version"
    mkdir -p "$top" "$work"
    url="https://www.infradead.org/openconnect/download/openconnect-$version.tar.gz"
    fetch "$top/openconnect_$version.orig.tar.gz" "$url"
    fetch "$work/openconnect-$version.tar.gz.asc" "$url.asc"
    verified "$top/openconnect_$version.orig.tar.gz" "$work/openconnect-$version.tar.gz.asc" \
        "$here/signing-key.asc" "$fingerprint"
    fetch_tls_releases "$top"
    # GnuTLS has needed nettle 3.10 since 3.8.11. A release whose own is
    # older gets nettle as one more component, built in beside GnuTLS.
    own_nettle=$(apt-cache policy nettle-dev | awk '$1 == "Candidate:" { print $2 }')
    if [ -z "$own_nettle" ] || [ "$own_nettle" = "(none)" ]; then
        echo "$codename offers no nettle-dev" >&2
        exit 1
    fi
    nettle_version=""
    if dpkg --compare-versions "$own_nettle" lt 3.10; then
        fetch_nettle_release "$top"
    fi
    if [ -n "$nettle_version" ]; then
        echo "openconnect $version with GnuTLS $gnutls_version, leancrypto $leancrypto_version" \
            "and nettle $nettle_version, since $codename has nettle $own_nettle"
    else
        echo "openconnect $version with GnuTLS $gnutls_version and leancrypto $leancrypto_version"
    fi
    mv "$top/$gnutls" "$top/openconnect_$version.orig-gnutls.tar.xz"
    mv "$top/$leancrypto" "$top/openconnect_$version.orig-leancrypto.tar.xz"
    tree=$top/openconnect-$version
    mkdir -p "$tree/gnutls" "$tree/leancrypto"
    tar -xzf "$top/openconnect_$version.orig.tar.gz" -C "$tree" --strip-components=1
    tar -xJf "$top/openconnect_$version.orig-gnutls.tar.xz" -C "$tree/gnutls" --strip-components=1
    tar -xJf "$top/openconnect_$version.orig-leancrypto.tar.xz" -C "$tree/leancrypto" --strip-components=1
    if [ -n "$nettle_version" ]; then
        mv "$top/$nettle" "$top/openconnect_$version.orig-nettle.tar.gz"
        mkdir -p "$tree/nettle"
        tar -xzf "$top/openconnect_$version.orig-nettle.tar.gz" -C "$tree/nettle" --strip-components=1
    fi
    cp -R "$here/debian" "$tree/debian"
    cp "$ocserv_dir/private-gnutls.mk" "$tree/debian/private-gnutls.mk"
    chmod 0755 "$tree/debian/rules"
    # NETTLE_VERSION is written even when empty: the assignment overrides
    # one the build's environment may set, so make builds nettle only
    # when the source package has it.
    printf 'GNUTLS_VERSION = %s\nLEANCRYPTO_VERSION = %s\nNETTLE_VERSION = %s\n' \
        "$gnutls_version" "$leancrypto_version" "$nettle_version" >"$tree/debian/versions.mk"
    {
        printf 'openconnect (%s-%s) %s; urgency=medium\n\n' "$version" "$revision" "$codename"
        printf '  * openconnect %s linked to GnuTLS %s built with leancrypto %s%s,\n' \
            "$version" "$gnutls_version" "$leancrypto_version" "${nettle_version:+ and nettle $nettle_version}"
        printf '    all private to libopenconnect, for ML-KEM key exchange.\n\n'
        printf ' -- %s  %s\n' "$deb_maintainer" "$(date -R)"
    } >"$tree/debian/changelog"
    cd "$tree"
}

case ${1:-} in
    deb-package)
        [ $# -eq 4 ] || { echo "usage: build.sh deb-package <version> <pkgrel> <out dir>" >&2; exit 1; }
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y -qq --no-install-recommends build-essential ca-certificates curl dpkg-dev \
            gnupg xz-utils >/dev/null
        # shellcheck source=/dev/null # the release's own
        . /etc/os-release
        deb_lay_out "$2" "1+ocpanel$(($3 + 1))~$VERSION_CODENAME" "$VERSION_CODENAME"
        apt-get build-dep -y -qq --no-install-recommends . >/dev/null
        # dpkg-source runs `chmod -R`, which fails with the uutils that Ubuntu
        # 26.04 has by default when the build runs on an emulated 32-bit
        # system. The release also has the older chmod, as gnuchmod.
        if [ -x /usr/bin/gnuchmod ]; then
            mkdir -p "$work/bin"
            ln -sf /usr/bin/gnuchmod "$work/bin/chmod"
            PATH=$work/bin:$PATH
        fi
        dpkg-buildpackage -us -uc
        mkdir -p "$4"
        cp "$top"/*.deb "$top"/*.dsc "$top"/*.debian.tar.xz "$top"/*.orig*.tar.* "$top"/*.buildinfo \
            "$top"/*.changes "$work/openconnect-$2.tar.gz.asc" "$work/$gnutls.sig" "$work/$leancrypto.asc" \
            ${nettle_version:+"$work/$nettle.sig"} "$4/"
        ;;
    deb-smoke)
        [ $# -eq 2 ] || { echo "usage: build.sh deb-smoke <out dir>" >&2; exit 1; }
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y -qq --no-install-recommends apt-utils >/dev/null
        (cd "$2" && apt-ftparchive packages . >Packages)
        echo "deb [trusted=yes] file:$2 ./" >/etc/apt/sources.list.d/openconnect-build.list
        apt-get update -qq
        for package in openconnect libopenconnect5; do
            candidate=$(apt-cache policy "$package" | awk '$1 == "Candidate:" { print $2 }')
            case $candidate in
                *+ocpanel*) echo "apt prefers $package $candidate to the release's own" ;;
                *)
                    echo "apt prefers $package '$candidate', not this build" >&2
                    exit 1
                    ;;
            esac
        done
        apt-get install -y -qq --no-install-recommends openconnect >/dev/null
        openconnect --version
        library=$(dpkg -L libopenconnect5 | awk '/\/libopenconnect\.so\.5$/ { print; exit }')
        [ -n "$library" ] || { echo "libopenconnect5 contains no libopenconnect.so.5" >&2; exit 1; }
        ldd "$library" >/tmp/libopenconnect-ldd
        awk -v want="$private/lib/libgnutls.so.30" 'index($0, want) { found = 1 } END { exit !found }' \
            /tmp/libopenconnect-ldd || { echo "libopenconnect does not load GnuTLS from $private" >&2; exit 1; }
        ldd "$private/lib/libgnutls.so.30" >/tmp/gnutls-ldd
        awk -v want="$private/lib/libleancrypto.so" 'index($0, want) { found = 1 } END { exit !found }' \
            /tmp/gnutls-ldd || { echo "GnuTLS does not load leancrypto from $private" >&2; exit 1; }
        if [ -n "$(find "$private/lib" -maxdepth 1 -name 'libnettle.so.*')" ]; then
            for want in libnettle.so libhogweed.so; do
                awk -v want="$private/lib/$want" 'index($0, want) { found = 1 } END { exit !found }' \
                    /tmp/gnutls-ldd || { echo "GnuTLS does not load ${want%.so} from $private" >&2; exit 1; }
            done
            echo "GnuTLS loads its own nettle from $private"
        fi
        dpkg-query -W -f='${Package} ${Version}\n' openconnect libopenconnect5
        echo "openconnect installs and runs"
        ;;
    *)
        echo "usage: build.sh deb-package|deb-smoke ..." >&2
        exit 1
        ;;
esac
