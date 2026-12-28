#!/bin/sh
# Prints the newest stable release of ocserv, GnuTLS, leancrypto or
# strongSwan, ocserv when no name is given: the newest ocserv-X.Y.Z tarball in
# ocserv's download directory, the newest gnutls-X.Y.Z[.W] tarball in the
# newest vX.Y series on GnuTLS's download server, the newest leancrypto-X.Y.Z
# on leancrypto's releases page, and the newest strongswan-X.Y.Z tarball on
# strongSwan's download server. Only numeric versions count, so release
# candidates and pre-releases are never selected. Used by the Dockerfile and
# by CI. Fetches over IPv4 when the default route fails, as on a host without
# working IPv6.
#
#   latest-version.sh [ocserv|gnutls|leancrypto|strongswan]
set -eu

listing() {
    curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors "$1" \
        || curl -4 -fsSL --retry 5 --retry-delay 5 --retry-all-errors "$1"
}

# Reads versions, one a line, and prints the highest.
highest() {
    sort -u -t. -k1,1n -k2,2n -k3,3n -k4,4n | tail -n 1
}

name=${1:-ocserv}
case $name in
    ocserv)
        url="${OCSERV_DOWNLOAD_URL:-https://www.infradead.org/ocserv/download/}"
        page=$(listing "$url")
        version=$(printf '%s\n' "$page" \
            | grep -oE 'ocserv-[0-9]+\.[0-9]+\.[0-9]+\.tar\.xz' \
            | sed -E 's/^ocserv-(.*)\.tar\.xz$/\1/' | highest)
        ;;
    gnutls)
        url=https://www.gnupg.org/ftp/gcrypt/gnutls/
        page=$(listing "$url")
        series=$(printf '%s\n' "$page" \
            | grep -oE 'href="v[0-9]+\.[0-9]+/?"' \
            | sed -E 's/^href="v([0-9.]+)\/?"$/\1/' | highest)
        if [ -z "$series" ]; then
            echo "no GnuTLS release series found at $url" >&2
            exit 1
        fi
        url=${url}v$series/
        page=$(listing "$url")
        version=$(printf '%s\n' "$page" \
            | grep -oE 'gnutls-[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?\.tar\.xz' \
            | sed -E 's/^gnutls-(.*)\.tar\.xz$/\1/' | highest)
        ;;
    leancrypto)
        url=https://leancrypto.org/leancrypto/releases/
        page=$(listing "$url")
        version=$(printf '%s\n' "$page" \
            | grep -oE 'leancrypto-[0-9]+\.[0-9]+\.[0-9]+/' \
            | sed -E 's/^leancrypto-(.*)\/$/\1/' | highest)
        ;;
    strongswan)
        url=https://download.strongswan.org/
        page=$(listing "$url")
        version=$(printf '%s\n' "$page" \
            | grep -oE '"strongswan-[0-9]+\.[0-9]+\.[0-9]+\.tar\.bz2"' \
            | sed -E 's/^"strongswan-(.*)\.tar\.bz2"$/\1/' | highest)
        ;;
    *)
        echo "usage: latest-version.sh [ocserv|gnutls|leancrypto|strongswan]" >&2
        exit 1
        ;;
esac

if [ -z "$version" ]; then
    echo "no $name release found at $url" >&2
    exit 1
fi

printf '%s\n' "$version"
