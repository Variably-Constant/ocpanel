#!/bin/sh
# Builds ocserv's .apk for the Alpine release, or its .deb for Debian 13, and
# the architecture this runs on. Runs as root in an Alpine or a Debian 13
# container that has this directory mounted. GNUTLS_VERSION and
# LEANCRYPTO_VERSION name the GnuTLS and leancrypto releases to build with,
# the newest of each when unset.
#
#   build.sh check [<version>]
#       Applies every patch to the release, the newest one by default, and
#       stops. Exits non-zero when the release's signature does not verify
#       or a patch does not apply.
#   build.sh package <version> <flavor> <pkgrel> <out dir>
#       Builds the default or oidc flavor into <out dir>/main/<arch>, with
#       the APKINDEX, signed with the RSA key PACKAGER_PRIVKEY names. Its
#       public key is the same path with .pub added, and the key's name in
#       every signature is that file's name.
#   build.sh smoke <out dir> <flavor>
#       Trusts the public key PACKAGER_PUBKEY names, verifies every package's
#       signature, installs the flavor from <out dir> and runs its programs.
#   build.sh source <version> <pkgrel> <out dir>
#       Writes the corresponding source to <out dir>: abuild's source package
#       ocserv-<version>-<pkgrel>.src.tar.gz (this recipe, the service, the
#       patches, and the release tarballs of ocserv, GnuTLS and leancrypto)
#       and each release's signature.
#   build.sh deb-package <version> <pkgrel> <out dir>
#       On Debian 13: builds ocserv <version>-1+ocpanel<pkgrel + 1>, the
#       source package and the .deb, from the debian directory beside this
#       script, with the .apk's releases, patches and GnuTLS and leancrypto
#       options, into <out dir> with each release's signature.
#   build.sh deb-smoke <out dir>
#       On Debian 13: installs ocserv from <out dir> through apt, which must
#       prefer it to Debian's, and checks that its programs run, that ocserv
#       and GnuTLS load the private libraries, that GnuTLS offers ML-KEM and
#       makes ML-DSA keys, and the package's user, conffile and service.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
# Nikos Mavrogiannopoulos, the key every ocserv release is signed with.
fingerprint=1F42418905D8206AA754CCDC29EE58B996865171
work=/tmp/ocserv-build
export PACKAGER="Variably-Constant/ocpanel"
# fetch, verified, check_version, fetch_tls_releases and deb_maintainer,
# shared with openconnect/build.sh.
ocserv_dir=$here
# shellcheck source=ocserv/releases.sh
. "$here/releases.sh"

package_name() {
    case $1 in
        default) echo ocserv ;;
        oidc) echo ocserv-oidc ;;
        *)
            echo "the flavor must be default or oidc, not '$1'" >&2
            return 1
            ;;
    esac
}

# fetch_releases <version> <dir> downloads the ocserv release <version> and
# the GnuTLS and leancrypto releases GNUTLS_VERSION and LEANCRYPTO_VERSION
# name, the newest of each when unset, into <dir> once each signature
# verifies, and keeps the signatures in $work. It sets gnutls_version and
# leancrypto_version, and gnutls and leancrypto to the tarballs' names. The
# GnuTLS ocserv links to is built with that leancrypto for ML-KEM and ML-DSA.
fetch_releases() {
    version=$1
    dir=$2
    check_version ocserv "$version"
    mkdir -p "$dir" "$work"
    url="https://www.infradead.org/ocserv/download/ocserv-$version.tar.xz"
    fetch "$dir/ocserv-$version.tar.xz" "$url"
    fetch "$work/ocserv-$version.tar.xz.sig" "$url.sig"
    verified "$dir/ocserv-$version.tar.xz" "$work/ocserv-$version.tar.xz.sig" \
        "$here/signing-key.asc" "$fingerprint"
    fetch_tls_releases "$dir"
    echo "ocserv $version with GnuTLS $gnutls_version and leancrypto $leancrypto_version"
}

# Lays out this recipe, the service, the script that runs after an upgrade or
# an installation, every patch, the release tarball, and GnuTLS's and
# leancrypto's, in $work/main/<package>, the directory abuild builds from,
# exports what the recipe reads and enters the directory.
lay_out() {
    version=$1
    flavor=$2
    pkgrel=$3
    name=$(package_name "$flavor")
    tree=$work/main/$name
    rm -rf "$tree"
    mkdir -p "$tree"
    cp "$here/APKBUILD" "$here/ocserv.initd" "$here"/patches/*.patch "$tree/"
    cp "$here/ocserv.post-upgrade" "$tree/$name.post-upgrade"
    cp "$here/ocserv.post-upgrade" "$tree/$name.post-install"
    fetch_releases "$version" "$tree"
    export OCSERV_VERSION="$version" OCSERV_PKGREL="$pkgrel" OCSERV_FLAVOR="$flavor" \
        GNUTLS_VERSION="$gnutls_version" LEANCRYPTO_VERSION="$leancrypto_version"
    cd "$tree"
    abuild -F checksum
}

# deb_lay_out <version> <revision> lays out the Debian source package of
# ocserv <version>-<revision> in $work/debian: the ocserv release as its
# .orig tarball, GnuTLS's and leancrypto's as its gnutls and leancrypto
# components, and the debian directory beside this script with every patch
# in name order, the GnuTLS and leancrypto versions debian/rules reads, and a
# changelog entry. It enters the unpacked tree.
deb_lay_out() {
    version=$1
    revision=$2
    top=$work/debian
    rm -rf "$top"
    fetch_releases "$version" "$top"
    mv "$top/ocserv-$version.tar.xz" "$top/ocserv_$version.orig.tar.xz"
    mv "$top/$gnutls" "$top/ocserv_$version.orig-gnutls.tar.xz"
    mv "$top/$leancrypto" "$top/ocserv_$version.orig-leancrypto.tar.xz"
    tree=$top/ocserv-$version
    mkdir -p "$tree/gnutls" "$tree/leancrypto"
    tar -xJf "$top/ocserv_$version.orig.tar.xz" -C "$tree" --strip-components=1
    tar -xJf "$top/ocserv_$version.orig-gnutls.tar.xz" -C "$tree/gnutls" --strip-components=1
    tar -xJf "$top/ocserv_$version.orig-leancrypto.tar.xz" -C "$tree/leancrypto" --strip-components=1
    cp -R "$here/debian" "$tree/debian"
    cp "$here/private-gnutls.mk" "$tree/debian/private-gnutls.mk"
    chmod 0755 "$tree/debian/rules"
    mkdir -p "$tree/debian/patches"
    for patch in "$here"/patches/*.patch; do
        cp "$patch" "$tree/debian/patches/"
        basename "$patch" >>"$tree/debian/patches/series"
    done
    printf 'GNUTLS_VERSION = %s\nLEANCRYPTO_VERSION = %s\n' "$gnutls_version" "$leancrypto_version" \
        >"$tree/debian/versions.mk"
    {
        printf 'ocserv (%s-%s) trixie; urgency=medium\n\n' "$version" "$revision"
        printf '  * ocserv %s with the patches ocpanel applies, linked to GnuTLS %s\n' \
            "$version" "$gnutls_version"
        printf '    built with leancrypto %s, both private to ocserv.\n\n' "$leancrypto_version"
        printf ' -- %s  %s\n' "$deb_maintainer" "$(date -R)"
    } >"$tree/debian/changelog"
    cd "$tree"
}

# Ends the check unless the installed GnuTLS of ocserv's own runs in FIPS mode
# when a program's environment asks for it, and its checksum file contains
# that library alone.
check_fips_mode() {
    private=/usr/lib/ocserv/gnutls
    GNUTLS_FORCE_FIPS_MODE=1 "$private/bin/gnutls-cli" --fips140-mode ||
        { echo "GnuTLS does not run in FIPS mode" >&2; exit 1; }
    [ "$(grep '^\[lib' "$private/lib/.libgnutls.so.30.hmac")" = '[libgnutls.so.30]' ] ||
        { echo "GnuTLS's checksum file contains other libraries too" >&2; exit 1; }
}

mode=${1:-}
case $mode in
    check)
        apk add --no-cache abuild curl gnupg patch xz >/dev/null
        version=${2:-$(sh "$here/latest-version.sh")}
        lay_out "$version" default 0
        abuild -F unpack prepare
        echo "every patch applies to ocserv $version"
        ;;
    package)
        [ $# -eq 5 ] || { echo "usage: build.sh package <version> <flavor> <pkgrel> <out dir>" >&2; exit 1; }
        : "${PACKAGER_PRIVKEY:?PACKAGER_PRIVKEY names the RSA key the packages are signed with}"
        if ! { [ -r "$PACKAGER_PRIVKEY" ] && [ -r "$PACKAGER_PRIVKEY.pub" ]; }; then
            echo "$PACKAGER_PRIVKEY and $PACKAGER_PRIVKEY.pub must both be readable" >&2
            exit 1
        fi
        export PACKAGER_PRIVKEY
        # abuild installs the build dependencies from the indexes this keeps.
        apk update >/dev/null
        apk add abuild build-base curl gnupg patch xz >/dev/null
        cp "$PACKAGER_PRIVKEY.pub" /etc/apk/keys/
        lay_out "$2" "$3" "$4"
        mkdir -p "$5"
        abuild -F -r -P "$5"
        ;;
    smoke)
        [ $# -eq 3 ] || { echo "usage: build.sh smoke <out dir> <flavor>" >&2; exit 1; }
        : "${PACKAGER_PUBKEY:?PACKAGER_PUBKEY names the RSA public key the packages are signed with}"
        name=$(package_name "$3")
        cp "$PACKAGER_PUBKEY" /etc/apk/keys/
        apk verify "$2"/main/*/*.apk
        apk add --no-cache --repository "$2/main" "$name"
        ocserv --version
        occtl --version
        ocpasswd --version
        [ -x /etc/init.d/ocserv ] || { echo "/etc/init.d/ocserv is missing" >&2; exit 1; }
        [ -f /etc/ocserv/ocserv.conf ] || { echo "/etc/ocserv/ocserv.conf is missing" >&2; exit 1; }
        check_fips_mode
        echo "$name installs and runs"
        ;;
    source)
        [ $# -eq 4 ] || { echo "usage: build.sh source <version> <pkgrel> <out dir>" >&2; exit 1; }
        apk add --no-cache abuild curl gnupg xz >/dev/null
        lay_out "$2" default "$3"
        abuild -F -P "$work/srcpkg" srcpkg
        mkdir -p "$4"
        cp "$work"/srcpkg/src/*.src.tar.gz "$work/ocserv-$2.tar.xz.sig" "$work/$gnutls.sig" \
            "$work/$leancrypto.asc" "$4/"
        ;;
    deb-package)
        [ $# -eq 4 ] || { echo "usage: build.sh deb-package <version> <pkgrel> <out dir>" >&2; exit 1; }
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y -qq --no-install-recommends build-essential ca-certificates curl dpkg-dev \
            gnupg xz-utils >/dev/null
        deb_lay_out "$2" "1+ocpanel$(($3 + 1))"
        apt-get build-dep -y -qq --no-install-recommends . >/dev/null
        dpkg-buildpackage -us -uc
        mkdir -p "$4"
        cp "$top"/*.deb "$top"/*.dsc "$top"/*.debian.tar.xz "$top"/*.orig*.tar.xz "$top"/*.buildinfo \
            "$top"/*.changes "$work/ocserv-$2.tar.xz.sig" "$work/$gnutls.sig" "$work/$leancrypto.asc" "$4/"
        ;;
    deb-smoke)
        [ $# -eq 2 ] || { echo "usage: build.sh deb-smoke <out dir>" >&2; exit 1; }
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y -qq --no-install-recommends apt-utils >/dev/null
        (cd "$2" && apt-ftparchive packages . >Packages)
        echo "deb [trusted=yes] file:$2 ./" >/etc/apt/sources.list.d/ocserv-build.list
        apt-get update -qq
        candidate=$(apt-cache policy ocserv | awk '$1 == "Candidate:" { print $2 }')
        case $candidate in
            *+ocpanel*) echo "apt prefers ocserv $candidate to Debian's" ;;
            *)
                echo "apt prefers ocserv '$candidate', not this build" >&2
                exit 1
                ;;
        esac
        apt-get install -y -qq --no-install-recommends ocserv >/dev/null
        ocserv --version
        occtl --version
        ocpasswd --version
        private=/usr/lib/ocserv/gnutls
        ldd /usr/sbin/ocserv >/tmp/ocserv-ldd
        grep -q "$private/lib/libgnutls.so.30" /tmp/ocserv-ldd ||
            { echo "ocserv does not load GnuTLS from $private" >&2; exit 1; }
        ldd "$private/lib/libgnutls.so.30" >/tmp/gnutls-ldd
        grep -q "$private/lib/libleancrypto.so" /tmp/gnutls-ldd ||
            { echo "GnuTLS does not load leancrypto from $private" >&2; exit 1; }
        "$private/bin/gnutls-cli" --list >/tmp/gnutls-list
        for group in X25519-MLKEM768 SECP256R1-MLKEM768 SECP384R1-MLKEM1024; do
            grep -q "GROUP-$group" /tmp/gnutls-list || { echo "GnuTLS lacks the group $group" >&2; exit 1; }
        done
        "$private/bin/certtool" --generate-privkey --key-type=mldsa65 --outfile /tmp/mldsa65.pem >/dev/null 2>&1 ||
            { echo "certtool makes no ML-DSA-65 key" >&2; exit 1; }
        check_fips_mode
        getent passwd ocserv >/dev/null || { echo "no ocserv user" >&2; exit 1; }
        dpkg-query -W -f='${Conffiles}\n' ocserv | grep -q /etc/ocserv/ocserv.conf ||
            { echo "/etc/ocserv/ocserv.conf is not a conffile" >&2; exit 1; }
        [ -f /usr/lib/systemd/system/ocserv.service ] || { echo "ocserv.service is missing" >&2; exit 1; }
        if [ -e /etc/systemd/system/multi-user.target.wants/ocserv.service ]; then
            echo "the package enabled ocserv.service" >&2
            exit 1
        fi
        dpkg-query -W -f='${Version}: ${binary:Summary}\n' ocserv
        echo "ocserv installs and runs"
        ;;
    *)
        echo "usage: build.sh check|package|smoke|source|deb-package|deb-smoke ..." >&2
        exit 1
        ;;
esac
