# Release fetching shared by ocserv/build.sh and openconnect/build.sh, which
# source it after setting ocserv_dir to this directory and work to their
# scratch directory. Not run on its own. Checked alone, shellcheck sees work
# and ocserv_dir unset and deb_maintainer unread, since those scripts set and
# read them.
# shellcheck disable=SC2034,SC2154

# The keys of gnutls.org's release keyring, gnutls-signing-keys.asc: Zoltan
# Fridrich, Daiki Ueno, Alexander Sosedkin and Tim Ruehsen.
gnutls_signers="5D46CB0F763405A7053556F47A75A648B3F9220C 462225C3B46F34879FC8496CD605848ED7E69871
    E987AB7F7E89667776D05B3BB0E9DD20B29F1432 1CB27DBC98614B2D5841646D08302DB6A2670428"
# Stephan Mueller's key that signs leancrypto's releases, among the keys he
# publishes at github.com/smuellerDD.gpg, leancrypto-signing-keys.asc.
leancrypto_signer=342C4E3A39EA5F19909BE38AAE5D0DA3FD092353
# The maintainer ocpanel's own .deb packages name.
deb_maintainer="Variably Constant <admin@variablyconstant.com>"

fetch() {
    curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors -o "$1" "$2" \
        || curl -4 -fsSL --retry 5 --retry-delay 5 --retry-all-errors -o "$1" "$2"
}

# verified <file> <signature> <keys> <fingerprint>... exits unless the
# signature on the file is good and made by the key of one of the
# fingerprints, as the keys file has it.
verified() {
    file=$1
    signature=$2
    keys=$3
    shift 3
    GNUPGHOME=$(mktemp -d)
    export GNUPGHOME
    gpg --batch --quiet --import "$keys"
    signer=$(gpg --batch --status-fd 1 --verify "$signature" "$file" 2>/dev/null |
        awk '$2 == "VALIDSIG" { print $NF }')
    for allowed in "$@"; do
        if [ "$signer" = "$allowed" ]; then
            return 0
        fi
    done
    echo "${file##*/} is not signed by any of $* (signer: ${signer:-none})" >&2
    exit 1
}

# check_version <name> <version> exits unless the version is digits and dots.
check_version() {
    case $2 in
        '' | *[!0-9.]*)
            echo "invalid $1 version: '$2'" >&2
            exit 1
            ;;
    esac
}

# fetch_tls_releases <dir> downloads the GnuTLS and leancrypto releases
# GNUTLS_VERSION and LEANCRYPTO_VERSION name, the newest of each when unset,
# into <dir> once each signature verifies, and keeps the signatures in $work.
# It sets gnutls_version and leancrypto_version, and gnutls and leancrypto to
# the tarballs' names. The GnuTLS is built with that leancrypto for ML-KEM
# and ML-DSA.
fetch_tls_releases() {
    dir=$1
    gnutls_version=${GNUTLS_VERSION:-$(sh "$ocserv_dir/latest-version.sh" gnutls)}
    leancrypto_version=${LEANCRYPTO_VERSION:-$(sh "$ocserv_dir/latest-version.sh" leancrypto)}
    check_version GnuTLS "$gnutls_version"
    check_version leancrypto "$leancrypto_version"
    mkdir -p "$dir" "$work"
    gnutls=gnutls-$gnutls_version.tar.xz
    series=$(printf '%s\n' "$gnutls_version" | cut -d. -f1-2)
    url="https://www.gnupg.org/ftp/gcrypt/gnutls/v$series/$gnutls"
    fetch "$dir/$gnutls" "$url"
    fetch "$work/$gnutls.sig" "$url.sig"
    # shellcheck disable=SC2086 # one argument per fingerprint
    verified "$dir/$gnutls" "$work/$gnutls.sig" "$ocserv_dir/gnutls-signing-keys.asc" $gnutls_signers
    leancrypto=leancrypto-$leancrypto_version.tar.xz
    url="https://leancrypto.org/leancrypto/releases/leancrypto-$leancrypto_version/$leancrypto"
    fetch "$dir/$leancrypto" "$url"
    fetch "$work/$leancrypto.asc" "$url.asc"
    verified "$dir/$leancrypto" "$work/$leancrypto.asc" "$ocserv_dir/leancrypto-signing-keys.asc" "$leancrypto_signer"
}
