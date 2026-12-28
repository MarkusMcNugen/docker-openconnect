# syntax=docker/dockerfile:1

# The source ocserv is compiled from: its release, with the patches in patches/
# applied. `tests/run.sh ocserv` runs ocserv's own tests on it. Every Alpine
# stage uses the same release, pinned by digest.
FROM --platform=$BUILDPLATFORM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS ocserv-source

SHELL ["/bin/ash", "-eo", "pipefail", "-c"]

# "latest" resolves to the newest stable release on the upstream download server.
ARG OCSERV_VERSION=latest
# Nikos Mavrogiannopoulos, the key every ocserv release is signed with.
ARG OCSERV_GPG_FINGERPRINT=1F42418905D8206AA754CCDC29EE58B996865171

RUN apk add --no-cache curl gnupg patch xz

COPY scripts/latest-version.sh /usr/local/bin/latest-version
COPY keys/ocserv-signing-key.asc /usr/src/
COPY patches/ /usr/src/patches/

WORKDIR /usr/src

# Download the release, over IPv4 when the default route fails, as on a
# builder without working IPv6, and verify its signature against the pinned
# key. A download that receives nothing for a minute fails, and curl's
# retries start it again.
RUN set -eu; \
    version="$OCSERV_VERSION"; \
    if [ "$version" = latest ]; then version="$(sh /usr/local/bin/latest-version)"; fi; \
    case "$version" in ''|*[!0-9.]*) echo "invalid OCSERV_VERSION: $version" >&2; exit 1 ;; esac; \
    url="https://www.infradead.org/ocserv/download/ocserv-$version.tar.xz"; \
    get() { curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors --speed-limit 1 --speed-time 60 "$@"; }; \
    fetch() { get -o "$1" "$2" || get -4 -o "$1" "$2"; }; \
    fetch ocserv.tar.xz "$url"; \
    fetch ocserv.tar.xz.sig "$url.sig"; \
    GNUPGHOME="$(mktemp -d)"; export GNUPGHOME; \
    gpg --batch --quiet --import ocserv-signing-key.asc; \
    signer="$(gpg --batch --status-fd 1 --verify ocserv.tar.xz.sig ocserv.tar.xz 2>/dev/null \
        | awk '$2 == "VALIDSIG" { print $NF }')"; \
    if [ "$signer" != "$OCSERV_GPG_FINGERPRINT" ]; then \
        echo "ocserv-$version.tar.xz is not signed by $OCSERV_GPG_FINGERPRINT (signer: ${signer:-none})" >&2; \
        exit 1; \
    fi; \
    mkdir ocserv; \
    tar -xJf ocserv.tar.xz -C ocserv --strip-components=1; \
    printf '%s\n' "$version" > ocserv-version

# A patch that no longer applies stops the build. The IPC code the tarball
# ships generated is removed, so meson generates it from the patched .proto
# files instead of compiling against the old headers.
WORKDIR /usr/src/ocserv
RUN set -eu; \
    for p in /usr/src/patches/*.patch; do patch -p1 --forward --batch < "$p"; done; \
    rm -f src/*.pb-c.c src/*.pb-c.h


FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS build

SHELL ["/bin/ash", "-eo", "pipefail", "-c"]

# ocserv links to a GnuTLS of its own, built with leancrypto for ML-KEM key
# exchange and ML-DSA keys, which Alpine's GnuTLS lacks; "latest" resolves
# each to its newest stable release. Its signers are the keys of gnutls.org's
# release keyring, keys/gnutls-signing-keys.asc, and leancrypto's is Stephan
# Mueller's key, among those in keys/leancrypto-signing-keys.asc.
ARG GNUTLS_VERSION=latest
ARG GNUTLS_SIGNERS="5D46CB0F763405A7053556F47A75A648B3F9220C 462225C3B46F34879FC8496CD605848ED7E69871 E987AB7F7E89667776D05B3BB0E9DD20B29F1432 1CB27DBC98614B2D5841646D08302DB6A2670428"
ARG LEANCRYPTO_VERSION=latest
ARG LEANCRYPTO_SIGNER=342C4E3A39EA5F19909BE38AAE5D0DA3FD092353
# OIDC=true builds ocserv with single sign-on, the image published with the
# -oidc tags. Its cjose and libcurl link against OpenSSL, which the default
# image does not include.
ARG OIDC=false

RUN set -eu; \
    case "$OIDC" in true | false) ;; *) echo "OIDC must be true or false, not '$OIDC'" >&2; exit 1 ;; esac; \
    apk add --no-cache \
        bash build-base curl gnupg gperf linux-headers meson pax-utils pkgconf protobuf-c-compiler \
        samurai xz \
        brotli-dev libev-dev libidn2-dev libnl3-dev libseccomp-dev libtasn1-dev libunistring-dev lz4-dev \
        nettle-dev oath-toolkit-dev p11-kit-dev protobuf-c-dev radcli-dev readline-dev talloc-dev \
        zlib-dev zstd-dev; \
    if [ "$OIDC" = true ]; then apk add --no-cache cjose-dev curl-dev jansson-dev; fi

COPY scripts/latest-version.sh /usr/local/bin/latest-version
COPY keys/gnutls-signing-keys.asc keys/leancrypto-signing-keys.asc /usr/src/

WORKDIR /usr/src

# GnuTLS with leancrypto, each from its signed release and fetched as ocserv's
# is, into /usr/lib/ocserv/gnutls, where ocserv links to GnuTLS and GnuTLS to
# leancrypto by their run paths: leancrypto as a shared library without the
# parts GnuTLS does not use, its assembly or its test programs, then GnuTLS with
# Alpine's configure options, leancrypto, and no C++ library. Both libraries
# and the certtool and gnutls-cli built with them go into the image. A shared
# leancrypto build runs its FIPS integrity checker, a bash script. leancrypto's
# CFLAGS have no fortify pair: it sets _FORTIFY_SOURCE itself, at 3 where the
# compiler supports it, and meson keeps only the last of identical -U flags,
# so an added pair drops leancrypto's own. GnuTLS configures without its
# developer warning set, which is for work on GnuTLS itself. GnuTLS is built
# with its FIPS 140 mode, which stays off unless FIPS_MODE turns it on, and
# its fipshmac writes the integrity file that mode checks beside the stripped
# library, since make install leaves it out. One RUN builds both source trees,
# so it changes directory between them.
# hadolint ignore=DL3003
RUN set -eu; \
    get() { curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors --speed-limit 1 --speed-time 60 "$@"; }; \
    fetch() { get -o "$1" "$2" || get -4 -o "$1" "$2"; }; \
    verified() { \
        GNUPGHOME="$(mktemp -d)"; export GNUPGHOME; \
        gpg --batch --quiet --import "$3"; \
        signer="$(gpg --batch --status-fd 1 --verify "$2" "$1" 2>/dev/null | awk '$2 == "VALIDSIG" { print $NF }')"; \
        for allowed in $4; do if [ "$signer" = "$allowed" ]; then return 0; fi; done; \
        echo "$1 is not signed by any of $4 (signer: ${signer:-none})" >&2; \
        exit 1; \
    }; \
    gnutls_version="$GNUTLS_VERSION"; \
    if [ "$gnutls_version" = latest ]; then gnutls_version="$(sh /usr/local/bin/latest-version gnutls)"; fi; \
    leancrypto_version="$LEANCRYPTO_VERSION"; \
    if [ "$leancrypto_version" = latest ]; then leancrypto_version="$(sh /usr/local/bin/latest-version leancrypto)"; fi; \
    case "$gnutls_version" in ''|*[!0-9.]*) echo "invalid GNUTLS_VERSION: $gnutls_version" >&2; exit 1 ;; esac; \
    case "$leancrypto_version" in ''|*[!0-9.]*) echo "invalid LEANCRYPTO_VERSION: $leancrypto_version" >&2; exit 1 ;; esac; \
    echo "GnuTLS $gnutls_version with leancrypto $leancrypto_version"; \
    series="$(printf '%s\n' "$gnutls_version" | cut -d. -f1-2)"; \
    url="https://www.gnupg.org/ftp/gcrypt/gnutls/v$series/gnutls-$gnutls_version.tar.xz"; \
    fetch gnutls.tar.xz "$url"; \
    fetch gnutls.tar.xz.sig "$url.sig"; \
    verified gnutls.tar.xz gnutls.tar.xz.sig gnutls-signing-keys.asc "$GNUTLS_SIGNERS"; \
    url="https://leancrypto.org/leancrypto/releases/leancrypto-$leancrypto_version/leancrypto-$leancrypto_version.tar.xz"; \
    fetch leancrypto.tar.xz "$url"; \
    fetch leancrypto.tar.xz.asc "$url.asc"; \
    verified leancrypto.tar.xz leancrypto.tar.xz.asc leancrypto-signing-keys.asc "$LEANCRYPTO_SIGNER"; \
    mkdir gnutls leancrypto; \
    tar -xJf gnutls.tar.xz -C gnutls --strip-components=1; \
    tar -xJf leancrypto.tar.xz -C leancrypto --strip-components=1; \
    hardening="-fstack-protector-strong -fstack-clash-protection -Wformat -Werror=format-security"; \
    case "$(uname -m)" in x86_64) hardening="$hardening -fcf-protection=full" ;; esac; \
    export CFLAGS="-O2 -pipe $hardening"; \
    export LDFLAGS="-Wl,-z,relro -Wl,-z,now -Wl,--as-needed"; \
    cd leancrypto; \
    meson setup build --prefix=/usr/lib/ocserv/gnutls --libdir=lib --buildtype=plain \
        -Ddefault_library=shared -Ddisable-asm=true -Dapps=disabled -Dtests=disabled \
        -Dascon=disabled -Dascon_keccak=disabled -Dbike_5=disabled -Dbike_3=disabled -Dbike_1=disabled \
        -Dkyber_x25519=disabled -Ddilithium_ed25519=disabled \
        -Dslh_dsa_ascon_128s=disabled -Dslh_dsa_ascon_128f=disabled \
        -Dx509_parser=disabled -Dx509_generator=disabled -Dx509_csr_parser=disabled -Dx509_csr_generator=disabled \
        -Dpkcs7_parser=disabled -Dpkcs7_generator=disabled -Dpkcs8_parser=disabled -Dpkcs8_generator=disabled \
        -Dsha2-256=disabled \
        -Daes_block=disabled -Daes_gcm=disabled -Daes_cbc=disabled -Daes_ctr=disabled -Daes_xts=disabled -Daes_kw=disabled \
        -Dchacha20=disabled -Dchacha20poly1305=disabled -Dchacha20_drng=disabled \
        -Ddrbg_ctr=disabled -Ddrbg_hash=disabled -Ddrbg_hmac=disabled -Dhash_crypt=disabled \
        -Dhmac=disabled -Dhkdf=disabled -Dkdf_ctr=disabled -Dkdf_fb=disabled -Dkdf_dpi=disabled -Dpbkdf2=disabled \
        -Dkmac_drng=disabled -Dcshake_drng=disabled -Dhotp=disabled -Dtotp=disabled; \
    meson compile -C build; \
    meson install -C build; \
    export CFLAGS="$CFLAGS -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2"; \
    cd ../gnutls; \
    LEANCRYPTO_CFLAGS=-I/usr/lib/ocserv/gnutls/include \
        LEANCRYPTO_LIBS="-L/usr/lib/ocserv/gnutls/lib -lleancrypto" \
        LDFLAGS="$LDFLAGS -Wl,-rpath,/usr/lib/ocserv/gnutls/lib" \
        ./configure --prefix=/usr/lib/ocserv/gnutls --sysconfdir=/etc --enable-ktls \
        --disable-openssl-compatibility --disable-rpath --disable-static \
        --disable-valgrind-tests --disable-doc --disable-cxx --disable-gcc-warnings \
        --with-leancrypto --enable-fips140-mode; \
    make -j"$(nproc)"; \
    make install; \
    install -d /out/usr/lib/ocserv/gnutls/lib /out/usr/lib/ocserv/gnutls/bin; \
    cp -a /usr/lib/ocserv/gnutls/lib/libgnutls.so.30* /usr/lib/ocserv/gnutls/lib/libleancrypto.so.* \
        /out/usr/lib/ocserv/gnutls/lib/; \
    strip --strip-unneeded /out/usr/lib/ocserv/gnutls/lib/libgnutls.so.30.* \
        /out/usr/lib/ocserv/gnutls/lib/libleancrypto.so.*.*.*; \
    install -s -m 0755 /usr/lib/ocserv/gnutls/bin/certtool /usr/lib/ocserv/gnutls/bin/gnutls-cli \
        /out/usr/lib/ocserv/gnutls/bin/; \
    ./lib/fipshmac /out/usr/lib/ocserv/gnutls/lib/libgnutls.so.30 \
        >/out/usr/lib/ocserv/gnutls/lib/.libgnutls.so.30.hmac

# Compile ocserv with hardening flags and install it into /out. Compression
# support is built in so it can be enabled, and the entrypoint turns it off by
# default: compressing before encrypting leaks plaintext length.
COPY --from=ocserv-source /usr/src/ocserv-version /usr/src/
COPY --from=ocserv-source /usr/src/ocserv/ /usr/src/ocserv/
WORKDIR /usr/src/ocserv
RUN set -eu; \
    if [ "$OIDC" = true ]; then oidc_auth=enabled; else oidc_auth=disabled; fi; \
    hardening="-fstack-protector-strong -fstack-clash-protection -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -Wformat -Werror=format-security"; \
    case "$(uname -m)" in x86_64) hardening="$hardening -fcf-protection=full" ;; esac; \
    export CFLAGS="-O2 -pipe $hardening"; \
    export LDFLAGS="-Wl,-z,relro -Wl,-z,now -Wl,--as-needed -Wl,-rpath,/usr/lib/ocserv/gnutls/lib"; \
    export PKG_CONFIG_PATH=/usr/lib/ocserv/gnutls/lib/pkgconfig; \
    meson setup build \
        --prefix=/usr --sysconfdir=/etc --localstatedir=/var \
        --buildtype=plain -Db_ndebug=false -Db_pie=true \
        -Dpam=disabled -Dradius=enabled -Dgssapi=disabled -Dliboath=enabled \
        -Dlibnl=enabled -Dmaxmind=disabled -Dgeoip=disabled -Dlz4=enabled \
        -Dcompression=enabled -Dseccomp=enabled -Dsystemd=disabled \
        -Doidc-auth="$oidc_auth" -Dlatency-stats=disabled -Danyconnect-compat=enabled \
        -Dnamespaces=enabled -Dutmp=disabled -Dlibwrap=disabled -Dsock-diag=auto \
        -Dassume-glibc=false -Dtests=false -Dpager= -Dfirewall-script=nftables; \
    meson compile -C build; \
    DESTDIR=/out meson install -C build --no-rebuild --strip; \
    rm -rf /out/usr/share/man /out/usr/share/doc; \
    mkdir -p /out/usr/local/share/ocserv-docker; \
    cp ../ocserv-version /out/usr/local/share/ocserv-docker/ocserv-version; \
    scanelf --needed --nobanner --format '%n#p' --recursive /out/usr \
        | tr ',' '\n' | sort -u \
        | while read -r lib; do \
            [ -e "/out/usr/lib/$lib" ] || [ -e "/out/usr/lib/ocserv/gnutls/lib/$lib" ] || printf 'so:%s\n' "$lib"; \
        done \
        > /out/usr/local/share/ocserv-docker/runtime-deps


# The admin panel's source: ocpanel's release archive for OCPANEL_VERSION,
# checked against OCPANEL_SHA256 and fetched as the sources above are. A
# build given --build-context ocpanel=<directory> builds the ocpanel source
# in that directory instead.
FROM --platform=$BUILDPLATFORM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS ocpanel-release

SHELL ["/bin/ash", "-eo", "pipefail", "-c"]

ARG OCPANEL_VERSION=1.3.0
ARG OCPANEL_SHA256=c779ce821450fd3dcd1099eda3c7a3db0d5e6d157cbe9190d3ad2d0e7d11d3f8

RUN set -eu; \
    if [ -z "$OCPANEL_VERSION" ] || [ -z "$OCPANEL_SHA256" ]; then \
        echo "OCPANEL_VERSION and OCPANEL_SHA256 name the ocpanel release to build; --build-context ocpanel=<directory> builds a checkout instead" >&2; \
        exit 1; \
    fi; \
    apk add --no-cache curl; \
    url="https://github.com/Variably-Constant/ocpanel/releases/download/v$OCPANEL_VERSION/ocpanel-$OCPANEL_VERSION.tar.gz"; \
    get() { curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors --speed-limit 1 --speed-time 60 "$@"; }; \
    get -o /tmp/ocpanel.tar.gz "$url" || get -4 -o /tmp/ocpanel.tar.gz "$url"; \
    echo "$OCPANEL_SHA256  /tmp/ocpanel.tar.gz" | sha256sum -c -; \
    mkdir /ocpanel; \
    tar -xzf /tmp/ocpanel.tar.gz -C /ocpanel --strip-components=1

FROM scratch AS ocpanel
COPY --from=ocpanel-release /ocpanel/ /


# The admin panel, compiled on the build machine's own platform for the target
# platform, so no platform is emulated. The binary is static.
FROM --platform=$BUILDPLATFORM docker.io/library/rust:1.100.0-alpine3.24@sha256:8d0e82abfdf9a38071e07cabc5afba4ddbe077631a80e4e742a760c38beadc33 AS panel

SHELL ["/bin/ash", "-eo", "pipefail", "-c"]

ARG BUILDARCH
ARG BUILDVARIANT
ARG TARGETARCH
ARG TARGETVARIANT

WORKDIR /usr/src/panel
COPY --from=ocpanel / ./

# The builder's own platform links with the image's gcc. Every other platform
# is cross-compiled with zig through cargo-zigbuild 0.24.1 or newer, which
# leaves out the -Wl,-O1 that zig 0.16 warns about. zig builds musl with many
# files open at once, so the soft open-file limit is raised to the hard one.
# cargo-zigbuild is built from its published crate, checked against its
# SHA-256, with ocpanel's packaging/cargo-zigbuild-0.24.1.patch applied to its
# lock file, and installed from /, since cargo install warns when the panel's
# rust-toolchain.toml would choose the toolchain it builds with.
# ocpanel's build.rs builds the portal's RemoteApp client for wasm32 and
# patches five of its crates with GNU patch.
# hadolint ignore=SC3045,DL3003
RUN set -eu; \
    case "$TARGETARCH/$TARGETVARIANT" in \
        amd64/*) target=x86_64-unknown-linux-musl ;; \
        arm64/*) target=aarch64-unknown-linux-musl ;; \
        arm/v7) target=armv7-unknown-linux-musleabihf ;; \
        *) echo "unsupported platform: $TARGETARCH/$TARGETVARIANT" >&2; exit 1 ;; \
    esac; \
    apk add --no-cache patch; \
    rustup target add "$target" wasm32-unknown-unknown; \
    if [ "$TARGETARCH/$TARGETVARIANT" = "$BUILDARCH/$BUILDVARIANT" ]; then \
        cargo build --locked --release --target "$target"; \
    else \
        apk add --no-cache zig curl; \
        crate=cargo-zigbuild-0.24.1; \
        curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors -o "/tmp/$crate.crate" "https://static.crates.io/crates/cargo-zigbuild/$crate.crate" \
            || curl -4 -fsSL --retry 5 --retry-delay 5 --retry-all-errors -o "/tmp/$crate.crate" "https://static.crates.io/crates/cargo-zigbuild/$crate.crate"; \
        echo "3b86eef6428a2c4554e1ecdb8b193a698732f242bb15a245bf12c7935914802a  /tmp/$crate.crate" | sha256sum -c -; \
        tar -xzf "/tmp/$crate.crate" -C /tmp; \
        patch -p1 --forward --batch -d "/tmp/$crate" < "packaging/$crate.patch"; \
        (cd / && cargo install --locked --path "/tmp/$crate"); \
        ulimit -Sn "$(ulimit -Hn)"; \
        cargo zigbuild --locked --release --target "$target"; \
    fi; \
    install -D -m 0755 "target/$target/release/ocpanel" /out/usr/local/bin/ocpanel


# DB-IP Lite, the country database the country rules read unless a MaxMind
# key is given: this month's, or last month's until this month's appears.
# CC BY 4.0, credited "IP Geolocation by DB-IP" with a link to db-ip.com. A
# download that receives nothing for a minute fails, and curl's retries
# start it again.
FROM --platform=$BUILDPLATFORM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS geo

SHELL ["/bin/ash", "-eo", "pipefail", "-c"]

RUN set -eu; \
    apk add --no-cache curl; \
    year="$(date -u +%Y)"; \
    month="$(date -u +%m)"; \
    m="${month#0}"; \
    if [ "$m" = 1 ]; then previous="$((year - 1))-12"; else previous="$year-$(printf %02d "$((m - 1))")"; fi; \
    base=https://download.db-ip.com/free/dbip-country-lite; \
    get() { curl -fsSL --retry 3 --speed-limit 1 --speed-time 60 -o /tmp/dbip.mmdb.gz "$@"; }; \
    fetch() { get "$1" || get -4 "$1"; }; \
    fetch "$base-$year-$month.mmdb.gz" || fetch "$base-$previous.mmdb.gz"; \
    gunzip /tmp/dbip.mmdb.gz; \
    install -D -m 0644 /tmp/dbip.mmdb /out/usr/local/share/ocserv-docker/geo/dbip-country-lite.mmdb

# Suricata, the optional intrusion detection: Alpine's newest build that runs
# with this Alpine release's libraries. A new Suricata comes to edge, Alpine's
# development branch, first, so the package is taken from there, and from this
# release when edge's does not run. apk checks the signature of either. The
# image keeps the binary and its configuration files. The libraries it loads
# go into the image from this release's packages by the names in
# suricata-deps, so scanners see them and none of the Python the package's own
# tools need comes with them. Alpine builds it with Hyperscan only where
# vectorscan exists, so each platform's list is its own. The configuration
# files are readable by every account, since Suricata runs as its own; without
# classification.config every rule's priority would be 3.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS suricata

SHELL ["/bin/ash", "-eo", "pipefail", "-c"]

RUN set -eu; \
    edge=https://dl-cdn.alpinelinux.org/alpine/edge/community; \
    package=/tmp/suricata/package; \
    take() { \
        rm -rf /tmp/suricata \
            && mkdir -p "$package" \
            && apk fetch --no-cache --output /tmp/suricata "$@" suricata \
            && apk verify /tmp/suricata/suricata-*.apk \
            && apk extract --destination "$package" /tmp/suricata/suricata-*.apk \
            && scanelf --needed --nobanner --format '%n#p' "$package/usr/bin/suricata" \
                | tr ',' '\n' | sort -u | sed 's/^/so:/' > /tmp/suricata/deps \
            && xargs -r apk add --no-cache < /tmp/suricata/deps \
            && "$package/usr/bin/suricata" --build-info > /tmp/suricata/build-info \
            && grep -Eq 'NFLOG support: +yes' /tmp/suricata/build-info \
            && grep -Eq 'NFQueue support: +yes' /tmp/suricata/build-info; \
    }; \
    apk add --no-cache pax-utils; \
    take --repository "$edge" \
        || { echo "Suricata from edge does not run with this release's libraries, so it comes from this release" >&2; take; }; \
    "$package/usr/bin/suricata" -V; \
    install -D -m 0755 "$package/usr/bin/suricata" /out/usr/bin/suricata; \
    for file in classification.config reference.config threshold.config; do \
        install -D -m 0644 "$package/etc/suricata/$file" "/out/etc/suricata/$file"; \
    done; \
    install -D -m 0644 /tmp/suricata/deps /out/usr/local/share/ocserv-docker/suricata-deps

# strongSwan, which makes the IPsec tunnels, compiled from its newest signed
# release: the daemon, its two libraries and the plugins ocpanel has it load,
# and no IKEv1. The other libraries they need go into the image from Alpine's
# packages by the names in strongswan-deps, so scanners see them.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS strongswan

SHELL ["/bin/ash", "-eo", "pipefail", "-c"]

# "latest" resolves to the newest stable release on the upstream download server.
ARG STRONGSWAN_VERSION=latest
# Andreas Steffen, the key every strongSwan release is signed with.
ARG STRONGSWAN_GPG_FINGERPRINT=948F158A4E76A27BF3D07532DF42C170B34DBA77

COPY scripts/latest-version.sh /usr/local/bin/latest-version
COPY keys/strongswan-signing-key.asc /usr/src/

WORKDIR /usr/src/strongswan

# The download server keeps every release but the newest in a folder of its
# major version. The account the daemon runs as and the paths it is installed
# at are those of Alpine's own package. The file with its process ID goes into
# the folder that ocpanel makes for that account.
# hadolint ignore=SC2086
RUN set -eu; \
    apk add --no-cache build-base curl gnupg libcap-dev linux-headers openssl-dev pax-utils; \
    newest="$(sh /usr/local/bin/latest-version strongswan)"; \
    version="$STRONGSWAN_VERSION"; \
    if [ "$version" = latest ]; then version="$newest"; fi; \
    case "$version" in ''|*[!0-9.]*) echo "invalid STRONGSWAN_VERSION: $version" >&2; exit 1 ;; esac; \
    folder=https://download.strongswan.org; \
    if [ "$version" != "$newest" ]; then folder="$folder/old/${version%%.*}.x"; fi; \
    get() { curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors --speed-limit 1 --speed-time 60 "$@"; }; \
    fetch() { get -o "$1" "$2" || get -4 -o "$1" "$2"; }; \
    fetch ../strongswan.tar.bz2 "$folder/strongswan-$version.tar.bz2"; \
    fetch ../strongswan.tar.bz2.sig "$folder/strongswan-$version.tar.bz2.sig"; \
    GNUPGHOME="$(mktemp -d)"; export GNUPGHOME; \
    gpg --batch --quiet --import ../strongswan-signing-key.asc; \
    signer="$(gpg --batch --status-fd 1 --verify ../strongswan.tar.bz2.sig ../strongswan.tar.bz2 2>/dev/null \
        | awk '$2 == "VALIDSIG" { print $NF }')"; \
    if [ "$signer" != "$STRONGSWAN_GPG_FINGERPRINT" ]; then \
        echo "strongswan-$version.tar.bz2 is not signed by $STRONGSWAN_GPG_FINGERPRINT (signer: ${signer:-none})" >&2; \
        exit 1; \
    fi; \
    tar -xjf ../strongswan.tar.bz2 --strip-components=1; \
    hardening="-fstack-protector-strong -fstack-clash-protection -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -Wformat -Werror=format-security"; \
    case "$(uname -m)" in x86_64) hardening="$hardening -fcf-protection=full" ;; esac; \
    export CFLAGS="-O2 -pipe $hardening"; \
    export LDFLAGS="-Wl,-z,relro -Wl,-z,now -Wl,--as-needed"; \
    plugins="nonce random openssl kdf pem pkcs1 pkcs8 x509 pubkey constraints revocation kernel-netlink socket-default vici"; \
    enabled=; \
    for plugin in $plugins; do enabled="$enabled --enable-$plugin"; done; \
    ./configure --prefix=/usr --sysconfdir=/etc --libexecdir=/usr/lib --with-ipsecdir=/usr/lib/strongswan \
        --with-piddir=/run/strongswan/vici --with-capabilities=libcap --with-user=ipsec --with-group=ipsec \
        --disable-defaults --disable-static --enable-charon --enable-ikev2 $enabled; \
    make -j"$(nproc)"; \
    make install DESTDIR=/installed; \
    lib=/usr/lib/ipsec; \
    install -D -s -m 0755 /installed/usr/lib/strongswan/charon /out/usr/lib/strongswan/charon; \
    for library in libstrongswan.so.0 libcharon.so.0; do \
        install -D -s -m 0755 "/installed$lib/$library" "/out$lib/$library"; \
    done; \
    for plugin in $plugins; do \
        install -D -s -m 0755 "/installed$lib/plugins/libstrongswan-$plugin.so" \
            "/out$lib/plugins/libstrongswan-$plugin.so"; \
    done; \
    mkdir -p /out/usr/local/share/ocserv-docker; \
    scanelf --recursive --needed --nobanner --format '%n#p' /out | tr ',' '\n' | sort -u \
        | while read -r library; do \
            [ -e "/out$lib/$library" ] || echo "so:$library"; \
        done > /out/usr/local/share/ocserv-docker/strongswan-deps

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

SHELL ["/bin/ash", "-eo", "pipefail", "-c"]

ARG OCSERV_VERSION=latest
ARG GNUTLS_VERSION=latest
ARG LEANCRYPTO_VERSION=latest
ARG OIDC=false

# The publish workflow reads which GnuTLS and leancrypto an image has from the
# ending of its description.
LABEL org.opencontainers.image.title="OpenConnect VPN Server" \
      org.opencontainers.image.description="ocserv, built from the newest signed upstream release, with a hardened default configuration (GnuTLS $GNUTLS_VERSION, leancrypto $LEANCRYPTO_VERSION)" \
      org.opencontainers.image.source="https://github.com/MarkusMcNugen/docker-openconnect" \
      org.opencontainers.image.licenses="GPL-3.0-only" \
      org.opencontainers.image.version="$OCSERV_VERSION"

COPY --from=build /out/ /
COPY --from=panel /out/ /
COPY --from=geo /out/ /
COPY --from=suricata /out/ /
COPY --from=strongswan /out/ /

# The running container keeps no package manager. Of OpenSSL the default image
# keeps libcrypto alone, which only strongSwan loads, for the IPsec tunnels'
# keys and ciphers: ocserv uses GnuTLS and the panel rustls. The image with
# single sign-on keeps libssl too, which cjose and libcurl link against,
# and with it BusyBox's TLS helper, which Alpine installs wherever BusyBox
# and libssl3 both are. Its CA bundle, which libcurl reads, is a link to the
# one the entrypoint builds at each start from Alpine's and OIDC_CA_FILE. The
# package database stays, so scanners still see every package. tzdata lets
# TZ name the container's time zone, in which data allowances' days and
# months begin. setpriv starts Suricata, when the IDS is on, as its own
# account keeping only NET_ADMIN. Where the firewall falls back to legacy
# iptables, iptables-legacy loads every rule through the extension modules
# in /usr/lib/xtables, which only the iptables package includes, and ipset
# keeps the sets the rules match. certtool and gnutls-cli are the ones built
# with ocserv's GnuTLS, which offers ML-KEM and makes ML-DSA keys. Each check
# greps a file, not a pipe: under pipefail, grep -q's early exit can kill the
# writer with SIGPIPE.
RUN set -eu; \
    apk upgrade --no-cache; \
    xargs -r apk add --no-cache < /usr/local/share/ocserv-docker/runtime-deps; \
    xargs -r apk add --no-cache < /usr/local/share/ocserv-docker/suricata-deps; \
    xargs -r apk add --no-cache < /usr/local/share/ocserv-docker/strongswan-deps; \
    apk add --no-cache bash ipset iptables iptables-legacy nftables setpriv tini tzdata; \
    ln -s /usr/lib/ocserv/gnutls/bin/certtool /usr/bin/certtool; \
    ln -s /usr/lib/ocserv/gnutls/bin/gnutls-cli /usr/bin/gnutls-cli; \
    gnutls-cli --list > /tmp/gnutls-list; \
    grep -q 'GROUP-X25519-MLKEM768' /tmp/gnutls-list; \
    grep -q 'ML-DSA-65' /tmp/gnutls-list; \
    rm -f /tmp/gnutls-list; \
    addgroup -S ocserv; \
    adduser -S -D -H -h /var/empty -s /sbin/nologin -G ocserv -g ocserv ocserv; \
    addgroup -S ocpanel; \
    adduser -S -D -H -h /var/empty -s /sbin/nologin -G ocpanel -g ocpanel ocpanel; \
    addgroup -S suricata; \
    adduser -S -D -H -h /var/empty -s /sbin/nologin -G suricata -g suricata suricata; \
    addgroup -S ipsec; \
    adduser -S -D -H -h /var/empty -s /sbin/nologin -G ipsec -g ipsec ipsec; \
    ocserv --version; \
    occtl --version; \
    ocpasswd --version; \
    ocpanel --version; \
    setpriv --version; \
    suricata --build-info > /tmp/suricata-build-info; \
    grep -Eq 'NFLOG support: +yes' /tmp/suricata-build-info; \
    grep -Eq 'NFQueue support: +yes' /tmp/suricata-build-info; \
    rm -f /tmp/suricata-build-info; \
    : > /tmp/strongswan.conf; \
    STRONGSWAN_CONF=/tmp/strongswan.conf /usr/lib/strongswan/charon --version; \
    rm -f /tmp/strongswan.conf; \
    if [ "$OIDC" = true ]; then \
        mv /etc/ssl/certs/ca-certificates.crt /usr/local/share/ocserv-docker/ca-certificates.crt; \
        ln -s /run/ocserv/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt; \
        apk del --no-cache apk-tools; \
    else \
        apk del --no-cache apk-tools ssl_client libssl3; \
    fi

COPY rootfs/ /
# The image's own version, which the panel shows and failover exchanges.
COPY VERSION /usr/local/share/ocserv-docker/image-version

RUN chmod 0755 /usr/local/bin/docker-entrypoint.sh /usr/local/libexec/ocserv-docker/* \
    && chmod 0644 /usr/local/lib/ocserv-docker/*

VOLUME ["/config"]
EXPOSE 4443/tcp 4443/udp

# The container log is colored even though docker logs is not a terminal.
# LOG_COLOR=never, NO_COLOR and a CI service's variables take the color
# out; truecolor, 256 and 16 set its depth.
ENV LOG_COLOR=always

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["occtl", "show", "status"]

ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/docker-entrypoint.sh"]
CMD ["ocserv"]
