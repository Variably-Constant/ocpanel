#!/bin/sh
# Materializes the crates the RemoteApp client patches, as the image's build
# applies patches/*.patch to ocserv: for each line of SHA256SUMS it fetches
# the published .crate from crates.io, checks its SHA-256, extracts it into
# ../patched/<name>-<version> and applies <name>-<version>.patch from this
# directory. A crate materialized from the same patch is left as it is; one
# materialized from another patch is moved aside into ../patched/.stale.*.
#
# sh apply.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out="$here/../patched"
mkdir -p "$out"

# wget_tries <file> <url> [<wget option>] tries once and retries up to 5 times,
# 5 seconds apart, as curl's --retry 5 --retry-delay 5 does. BusyBox wget has
# neither --tries nor -4, so the retries are a loop.
wget_tries() {
    retry=0
    until wget -q ${3:+"$3"} -O "$1" "$2"; do
        [ "$retry" -lt 5 ] || return 1
        retry=$((retry + 1))
        sleep 5
    done
}

# fetch <file> <url> downloads with curl, or else wget; both fall back to IPv4
# where they can, and BusyBox wget cannot.
fetch() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors -o "$1" "$2" ||
            curl -4 -fsSL --retry 5 --retry-delay 5 --retry-all-errors -o "$1" "$2"
    else
        case $(wget --version 2>/dev/null) in
            *"GNU Wget"*) wget_tries "$1" "$2" || wget_tries "$1" "$2" -4 ;;
            *) wget_tries "$1" "$2" ;;
        esac
    fi
}

while read -r sum file; do
    [ -n "$file" ] || continue
    stem=${file%.crate}
    rest=$stem
    name=
    while :; do
        name=${name:+$name-}${rest%%-*}
        rest=${rest#*-}
        case $rest in [0-9]*) break ;; esac
    done
    version=$rest
    patch_file="$here/$stem.patch"
    stamp=$(sha256sum "$patch_file" | cut -d ' ' -f 1)
    if [ -e "$out/$stem" ]; then
        if [ "$(cat "$out/$stem/.patched" 2>/dev/null || true)" = "$stamp" ]; then
            echo "$stem: already patched"
            continue
        fi
        stale=$(mktemp -d "$out/.stale.XXXXXX")
        mv "$out/$stem" "$stale/"
        echo "$stem: moved the copy from another patch to $stale"
    fi
    work=$(mktemp -d "$out/.work.XXXXXX")
    echo "$stem: fetching $name $version"
    fetch "$work/$file" "https://static.crates.io/crates/$name/$file"
    (cd "$work" && printf '%s  %s\n' "$sum" "$file" | sha256sum -c -)
    tar -xzf "$work/$file" -C "$work"
    patch -p1 --forward --batch -d "$work/$stem" < "$patch_file"
    printf '%s\n' "$stamp" > "$work/$stem/.patched"
    mv "$work/$stem" "$out/$stem"
    rm -f "$work/$file"
    rmdir "$work"
    echo "$stem: patched"
done < "$here/SHA256SUMS"
