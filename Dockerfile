# syntax=docker/dockerfile:1

# Every Alpine stage uses the same release, pinned by digest.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS build

SHELL ["/bin/ash", "-eo", "pipefail", "-c"]

# "latest" resolves to the newest stable release on the upstream download server.
ARG OCSERV_VERSION=latest
# Nikos Mavrogiannopoulos, the key every ocserv release is signed with.
ARG OCSERV_GPG_FINGERPRINT=1F42418905D8206AA754CCDC29EE58B996865171
# OIDC=true builds ocserv with single sign-on, the image published with the
# -oidc tags. Its cjose and libcurl link against OpenSSL, which the default
# image does not carry.
ARG OIDC=false

RUN set -eu; \
    case "$OIDC" in true | false) ;; *) echo "OIDC must be true or false, not '$OIDC'" >&2; exit 1 ;; esac; \
    apk add --no-cache \
        build-base curl gnupg gperf linux-headers meson pax-utils pkgconf protobuf-c-compiler \
        samurai xz \
        gnutls-dev libev-dev libnl3-dev libseccomp-dev lz4-dev \
        nettle-dev oath-toolkit-dev protobuf-c-dev radcli-dev readline-dev talloc-dev; \
    if [ "$OIDC" = true ]; then apk add --no-cache cjose-dev curl-dev jansson-dev; fi

COPY scripts/latest-ocserv-version.sh /usr/local/bin/latest-ocserv-version
COPY keys/ocserv-signing-key.asc /usr/src/ocserv-signing-key.asc
COPY patches/ /usr/src/patches/

WORKDIR /usr/src

# Download the release, over IPv4 when the default route fails, as on a
# builder without working IPv6, and verify its signature against the pinned
# key.
RUN set -eu; \
    version="$OCSERV_VERSION"; \
    if [ "$version" = latest ]; then version="$(sh /usr/local/bin/latest-ocserv-version)"; fi; \
    case "$version" in ''|*[!0-9.]*) echo "invalid OCSERV_VERSION: $version" >&2; exit 1 ;; esac; \
    url="https://www.infradead.org/ocserv/download/ocserv-$version.tar.xz"; \
    fetch() { curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors -o "$1" "$2" \
        || curl -4 -fsSL --retry 5 --retry-delay 5 --retry-all-errors -o "$1" "$2"; }; \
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

# Apply the patches in patches/, compile with hardening flags and install into
# /out. A patch that no longer applies stops the build. The IPC code the
# tarball ships generated is removed, so meson generates it from the patched
# .proto files instead of compiling against the old headers. Compression support is
# built in so it can be enabled, and the entrypoint turns it off by default:
# compressing before encrypting leaks plaintext length.
WORKDIR /usr/src/ocserv
RUN set -eu; \
    if [ "$OIDC" = true ]; then oidc_auth=enabled; else oidc_auth=disabled; fi; \
    for p in /usr/src/patches/*.patch; do patch -p1 --forward --batch < "$p"; done; \
    rm -f src/*.pb-c.c src/*.pb-c.h; \
    hardening="-fstack-protector-strong -fstack-clash-protection -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -Wformat -Werror=format-security"; \
    case "$(uname -m)" in x86_64) hardening="$hardening -fcf-protection=full" ;; esac; \
    export CFLAGS="-O2 -pipe $hardening"; \
    export LDFLAGS="-Wl,-z,relro -Wl,-z,now -Wl,--as-needed"; \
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
        | while read -r lib; do [ -e "/out/usr/lib/$lib" ] || printf 'so:%s\n' "$lib"; done \
        > /out/usr/local/share/ocserv-docker/runtime-deps


# The admin panel's source: ocpanel's release archive for OCPANEL_VERSION,
# checked against OCPANEL_SHA256. A build given --build-context
# ocpanel=<directory> builds the ocpanel source in that directory instead.
FROM --platform=$BUILDPLATFORM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS ocpanel-release

SHELL ["/bin/ash", "-eo", "pipefail", "-c"]

ARG OCPANEL_VERSION=1.1.0
ARG OCPANEL_SHA256=3e6f406b2e93dd2382b7d93d6dd690d9ab7452a8a9a198cc6329b5f9f291a3df

RUN set -eu; \
    if [ -z "$OCPANEL_VERSION" ] || [ -z "$OCPANEL_SHA256" ]; then \
        echo "OCPANEL_VERSION and OCPANEL_SHA256 name the ocpanel release to build; --build-context ocpanel=<directory> builds a checkout instead" >&2; \
        exit 1; \
    fi; \
    wget -q -O /tmp/ocpanel.tar.gz \
        "https://github.com/Variably-Constant/ocpanel/releases/download/v$OCPANEL_VERSION/ocpanel-$OCPANEL_VERSION.tar.gz"; \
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
# cargo-zigbuild is installed from /, since cargo install warns when the
# panel's rust-toolchain.toml would choose the toolchain it builds with.
# hadolint ignore=SC3045,DL3003
RUN set -eu; \
    case "$TARGETARCH/$TARGETVARIANT" in \
        amd64/*) target=x86_64-unknown-linux-musl ;; \
        arm64/*) target=aarch64-unknown-linux-musl ;; \
        arm/v7) target=armv7-unknown-linux-musleabihf ;; \
        *) echo "unsupported platform: $TARGETARCH/$TARGETVARIANT" >&2; exit 1 ;; \
    esac; \
    rustup target add "$target"; \
    if [ "$TARGETARCH/$TARGETVARIANT" = "$BUILDARCH/$BUILDVARIANT" ]; then \
        cargo build --locked --release --target "$target"; \
    else \
        apk add --no-cache zig; \
        (cd / && cargo install --locked cargo-zigbuild@0.24.1); \
        ulimit -Sn "$(ulimit -Hn)"; \
        cargo zigbuild --locked --release --target "$target"; \
    fi; \
    install -D -m 0755 "target/$target/release/ocpanel" /out/usr/local/bin/ocpanel


# DB-IP Lite, the country database the country rules read unless a MaxMind
# key is given: this month's, or last month's until this month's appears.
# CC BY 4.0, credited "IP Geolocation by DB-IP" with a link to db-ip.com.
FROM --platform=$BUILDPLATFORM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS geo

SHELL ["/bin/ash", "-eo", "pipefail", "-c"]

RUN set -eu; \
    apk add --no-cache curl; \
    year="$(date -u +%Y)"; \
    month="$(date -u +%m)"; \
    m="${month#0}"; \
    if [ "$m" = 1 ]; then previous="$((year - 1))-12"; else previous="$year-$(printf %02d "$((m - 1))")"; fi; \
    base=https://download.db-ip.com/free/dbip-country-lite; \
    fetch() { curl -fsSL --retry 3 -o /tmp/dbip.mmdb.gz "$1" \
        || curl -4 -fsSL --retry 3 -o /tmp/dbip.mmdb.gz "$1"; }; \
    fetch "$base-$year-$month.mmdb.gz" || fetch "$base-$previous.mmdb.gz"; \
    gunzip /tmp/dbip.mmdb.gz; \
    install -D -m 0644 /tmp/dbip.mmdb /out/usr/local/share/ocserv-docker/geo/dbip-country-lite.mmdb

# Suricata, the optional intrusion detection: Alpine's build, of which the
# image keeps the binary and its configuration files. The libraries it loads
# go into the image from Alpine's packages by the names in suricata-deps, so
# scanners see them and none of the Python the package's own tools need comes
# with them. Alpine builds it with Hyperscan only where vectorscan exists, so
# each platform's list is its own. The configuration files are readable by
# every account, since Suricata runs as its own; without classification.config
# every rule's priority would be 3.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS suricata

SHELL ["/bin/ash", "-eo", "pipefail", "-c"]

RUN set -eu; \
    apk add --no-cache suricata pax-utils; \
    suricata --build-info | grep -Eq 'NFLOG support: +yes'; \
    install -D -m 0755 /usr/bin/suricata /out/usr/bin/suricata; \
    mkdir -p /out/usr/local/share/ocserv-docker; \
    for file in classification.config reference.config threshold.config; do \
        install -D -m 0644 "/etc/suricata/$file" "/out/etc/suricata/$file"; \
    done; \
    scanelf --needed --nobanner --format '%n#p' /usr/bin/suricata \
        | tr ',' '\n' | sort -u | sed 's/^/so:/' \
        > /out/usr/local/share/ocserv-docker/suricata-deps

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

SHELL ["/bin/ash", "-eo", "pipefail", "-c"]

ARG OCSERV_VERSION=latest
ARG OIDC=false

LABEL org.opencontainers.image.title="OpenConnect VPN Server" \
      org.opencontainers.image.description="ocserv, built from the newest signed upstream release, with a hardened default configuration" \
      org.opencontainers.image.source="https://github.com/MarkusMcNugen/docker-openconnect" \
      org.opencontainers.image.licenses="GPL-3.0-only" \
      org.opencontainers.image.version="$OCSERV_VERSION"

COPY --from=build /out/ /
COPY --from=panel /out/ /
COPY --from=geo /out/ /
COPY --from=suricata /out/ /

# The running container keeps no package manager. The default image keeps no
# OpenSSL either: apk and BusyBox's TLS helper for wget are its only users,
# while ocserv uses GnuTLS and the panel rustls. The image with single
# sign-on keeps OpenSSL's libraries, which cjose and libcurl link against,
# and with them BusyBox's TLS helper, which Alpine installs wherever BusyBox
# and libssl3 both are. Its CA bundle, which libcurl reads, is a link to the
# one the entrypoint builds at each start from Alpine's and OIDC_CA_FILE. The
# package database stays, so scanners still see every package. tzdata lets
# TZ name the container's time zone, in which data allowances' days and
# months begin. setpriv starts Suricata, when the IDS is on, as its own
# account keeping only NET_ADMIN. Where the firewall falls back to legacy
# iptables, iptables-legacy loads every rule through the extension modules
# in /usr/lib/xtables, which only the iptables package carries, and ipset
# holds the sets the rules match.
RUN set -eu; \
    apk upgrade --no-cache; \
    xargs -r apk add --no-cache < /usr/local/share/ocserv-docker/runtime-deps; \
    xargs -r apk add --no-cache < /usr/local/share/ocserv-docker/suricata-deps; \
    apk add --no-cache bash gnutls-utils ipset iptables iptables-legacy nftables setpriv tini tzdata; \
    addgroup -S ocserv; \
    adduser -S -D -H -h /var/empty -s /sbin/nologin -G ocserv -g ocserv ocserv; \
    addgroup -S ocpanel; \
    adduser -S -D -H -h /var/empty -s /sbin/nologin -G ocpanel -g ocpanel ocpanel; \
    addgroup -S suricata; \
    adduser -S -D -H -h /var/empty -s /sbin/nologin -G suricata -g suricata suricata; \
    ocserv --version; \
    occtl --version; \
    ocpasswd --version; \
    ocpanel --version; \
    setpriv --version; \
    suricata --build-info | grep -Eq 'NFLOG support: +yes'; \
    if [ "$OIDC" = true ]; then \
        mv /etc/ssl/certs/ca-certificates.crt /usr/local/share/ocserv-docker/ca-certificates.crt; \
        ln -s /run/ocserv/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt; \
        apk del --no-cache apk-tools; \
    else \
        apk del --no-cache apk-tools ssl_client libssl3 libcrypto3; \
    fi

COPY rootfs/ /
# The image's own version, which the panel shows and failover exchanges.
COPY VERSION /usr/local/share/ocserv-docker/image-version

RUN chmod 0755 /usr/local/bin/docker-entrypoint.sh /usr/local/libexec/ocserv-docker/* \
    && chmod 0644 /usr/local/lib/ocserv-docker/*

VOLUME ["/config"]
EXPOSE 4443/tcp 4443/udp

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["occtl", "show", "status"]

ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/docker-entrypoint.sh"]
CMD ["ocserv"]
