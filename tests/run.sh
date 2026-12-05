#!/bin/bash
# Test runner for the image.
#
#   tests/run.sh unit              checks the entrypoint modules; needs only bash 5
#   tests/run.sh smoke <image>     runs the image with podman or docker, connects
#                                  real OpenConnect clients, and checks the tunnel,
#                                  the firewall, leak protection and the upgrade paths
#   tests/run.sh emulated <image>  checks an image for a platform that runs only
#                                  under QEMU emulation
#   tests/run.sh security <image>  scans the image with trivy and its ports with
#                                  ZAP's baseline scan and testssl.sh, keeping the
#                                  reports in SECURITY_REPORTS, ./security-reports
#                                  unless set
#
# TEST_SECTIONS="smoke_tunnel smoke_radius" runs only the sections named, and
# IMAGE_OIDC=true says the image is the one built with single sign-on.
#
# Prints one timestamped pass or fail line per check and a summary, and exits
# non-zero when any check fails.

# Single-quoted code passed to lib_run and sh -c expands in the child shell.
# shellcheck disable=SC2016
set -Eeuo pipefail

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
readonly REPO
readonly LIB=$REPO/rootfs/usr/local/lib/ocserv-docker
readonly FIXTURES=$REPO/tests/fixtures/legacy-1.x
PASSED=0
FAILED=0
T=$(mktemp -d)
readonly T

# Runs every step whatever the steps before it returned.
cleanup() {
    set +e
    [[ -n ${SMOKE_CLEANUP:-} ]] && "$SMOKE_CLEANUP"
    [[ $T == /tmp/* || $T == "${TMPDIR:-/tmp}"/* ]] && rm -rf -- "$T"
    return 0
}
trap cleanup EXIT

stamp() { date -u +%H:%M:%S; }

note() { printf '%s      %s\n' "$(stamp)" "$*"; }

pass() {
    PASSED=$((PASSED + 1))
    printf '%s PASS %s\n' "$(stamp)" "$1"
}

# fail <name> [<detail>] counts a failure, prints it with its detail
# indented, and returns 1, so `check ... || return 1` ends a section.
fail() {
    local line
    FAILED=$((FAILED + 1))
    printf '%s FAIL %s\n' "$(stamp)" "$1"
    if [[ -n ${2:-} ]]; then
        while IFS= read -r line; do
            printf '         %s\n' "$line"
        done <<<"$2"
    fi
    return 1
}

# check <name> <command>... passes when the command succeeds.
check() {
    local name=$1 output
    shift
    if output=$("$@" 2>&1); then
        pass "$name"
    else
        fail "$name" "$output"
    fi
}

# check_fails <name> <command>... passes when the command fails.
check_fails() {
    local name=$1 output
    shift
    if output=$("$@" 2>&1); then
        fail "$name" "expected a failure, got success: $output"
    else
        pass "$name"
    fi
}

has_line() {
    local file=$1 want=$2 line
    while IFS= read -r line; do
        [[ $line == "$want" ]] && return 0
    done <"$file"
    printf 'missing line: %s\n' "$want"
    return 1
}

lacks_line() {
    local file=$1 unwanted=$2 line
    while IFS= read -r line; do
        if [[ $line == "$unwanted" ]]; then
            printf 'unexpected line: %s\n' "$unwanted"
            return 1
        fi
    done <"$file"
}

# key_count <file> <key> <expected> passes when the key appears that many times.
key_count() {
    local file=$1 key=$2 expected=$3 line n=0
    while IFS= read -r line; do
        [[ $line == "$key = "* ]] && n=$((n + 1))
    done <"$file"
    [[ $n == "$expected" ]] || {
        printf '%s appears %s times, expected %s\n' "$key" "$n" "$expected"
        return 1
    }
}

contains() {
    [[ $1 == *"$2"* ]] || {
        printf 'expected to find: %s\nin: %s\n' "$2" "$1"
        return 1
    }
}

lacks() {
    [[ $1 != *"$2"* ]] || {
        printf 'did not expect: %s\nin: %s\n' "$2" "$1"
        return 1
    }
}

matches() {
    [[ $1 =~ $2 ]] || {
        printf 'expected to match %s: %s\n' "$2" "$1"
        return 1
    }
}

# same_lines <one> <other> passes when the two texts hold the same lines in
# any order, and else prints the lines only one of them holds.
same_lines() {
    local first second
    first=$(LC_ALL=C comm -23 <(LC_ALL=C sort <<<"$1") <(LC_ALL=C sort <<<"$2"))
    second=$(LC_ALL=C comm -13 <(LC_ALL=C sort <<<"$1") <(LC_ALL=C sort <<<"$2"))
    [[ -z $first && -z $second ]] && return 0
    printf 'only in the first: %s\nonly in the second: %s\n' "${first:-none}" "${second:-none}"
    return 1
}

# lib_run [<var>=<value>...] -- <code> runs the code in a clean environment
# with the entrypoint modules loaded, or with only those `MODULES` names, as a
# libexec script loads them.
lib_run() {
    local -a envs=()
    while [[ $1 != -- ]]; do
        envs+=("$1")
        shift
    done
    shift
    env -i PATH="$PATH" LIB="$LIB" LEGACY_HASHES="$LIB/legacy-defaults.sha256" \
        CONFIG_DIR="$T/config" RUNTIME_DIR="$T/run" IPV6_ENABLED=false \
        RESTRICT_ENABLED=false "${envs[@]}" bash -c '
        set -Eeuo pipefail
        for module in ${MODULES:-common settings legacy certs config system firewall ids}; do
            source "$LIB/$module.sh"
        done
        '"$1"
}

# render <out> [<var>=<value>...] writes the configuration the settings produce.
render() {
    local out=$1
    shift
    lib_run OUT="$out" "$@" -- 'load_settings; conf_build; conf_write "$OUT" test'
}

copy_crlf() {
    local line
    while IFS= read -r line || [[ -n $line ]]; do
        printf '%s\r\n' "${line%$'\r'}"
    done <"$1" >"$2"
}

# replace_line <src> <dst> <old> <new> copies the file with one line replaced.
replace_line() {
    local line found=false
    while IFS= read -r line || [[ -n $line ]]; do
        line=${line%$'\r'}
        if [[ $line == "$3" ]]; then
            printf '%s\n' "$4"
            found=true
        else
            printf '%s\n' "$line"
        fi
    done <"$1" >"$2"
    $found || {
        printf 'line not found in %s: %s\n' "$1" "$3"
        return 1
    }
}

unit_render_defaults() {
    local c=$T/defaults.conf
    render "$c"
    check "defaults: plain auth on the config password file" has_line "$c" "auth = \"plain[passwd=$T/config/ocpasswd]\""
    check "defaults: TCP port 4443" has_line "$c" "tcp-port = 4443"
    check "defaults: UDP port 4443" has_line "$c" "udp-port = 4443"
    check "defaults: full tunnel" has_line "$c" "route = default"
    check "defaults: Quad9 DNS" has_line "$c" "dns = 9.9.9.9"
    check "defaults: Cloudflare DNS" has_line "$c" "dns = 1.1.1.1"
    check "defaults: two DNS servers" key_count "$c" dns 2
    check "defaults: 128 clients" has_line "$c" "max-clients = 128"
    check "defaults: 4 sessions per user" has_line "$c" "max-same-clients = 4"
    check "defaults: all DNS through the tunnel" has_line "$c" "tunnel-all-dns = true"
    check "defaults: camouflage off" has_line "$c" "camouflage = false"
    check "defaults: Cisco client compatibility" has_line "$c" "cisco-client-compat = true"
    check "defaults: worker isolation" has_line "$c" "isolate-workers = true"
    check "defaults: worker memory limit" has_line "$c" "limit-worker-memory = true"
    check "defaults: strict TLS priorities" has_line "$c" "tls-priorities = \"NORMAL:%SERVER_PRECEDENCE:%COMPAT:-VERS-ALL:+VERS-TLS1.3:+VERS-TLS1.2:-RSA:-DHE-RSA:-AES-128-CBC:-AES-256-CBC:-CAMELLIA-128-CBC:-CAMELLIA-256-CBC:-3DES-CBC:-ARCFOUR-128:-SHA1:-SIGN-RSA-SHA1:-SIGN-ECDSA-SHA1:-SIGN-DSA-SHA1\""
    check "defaults: IPv4 pool" has_line "$c" "ipv4-network = 192.168.255.0/24"
    check "defaults: no IPv6 pool without IPv6" key_count "$c" ipv6-network 0
    check "defaults: session hook as connect script" has_line "$c" "connect-script = /usr/local/libexec/ocserv-docker/session-hook"
    check "defaults: eleven security headers" key_count "$c" included-http-headers 11
    check "defaults: compression off" has_line "$c" "compression = false"
    check "defaults: no route restriction in full tunnel" has_line "$c" "restrict-user-to-routes = false"
    check "defaults: log level 2" has_line "$c" "log-level = 2"
    check "defaults: no idle timeout" key_count "$c" idle-timeout 0
    check "defaults: published networks are routed" has_line "$c" \
        'route-add-cmd = "ip route add %{RI} dev %{D}"'
    check "defaults: published networks are unrouted" has_line "$c" \
        'route-del-cmd = "ip route delete %{RI} dev %{D}"'
    check "defaults: no PROXY protocol" has_line "$c" "listen-proxy-proto = false"
    check "defaults: the server's name is not dynamic DNS" has_line "$c" "listen-host-is-dyndns = false"
    check "defaults: no proxy auto-config URL" key_count "$c" proxy-url 0
    check "defaults: no groups offered at sign-in" key_count "$c" select-group 0
    check "defaults: no group reached by its address" key_count "$c" select-group-by-url 0
    check "defaults: no drain time" key_count "$c" server-drain-ms 0
    check "defaults: no AnyConnect profile" key_count "$c" user-profile 0
}

unit_render_ipv6() {
    local c=$T/ipv6.conf
    render "$c" IPV6_ENABLED=true
    check "ipv6: pool" has_line "$c" "ipv6-network = fd3e:7a0c:5b19::/48"
    check "ipv6: one address per client" has_line "$c" "ipv6-subnet-prefix = 128"
}

unit_render_split() {
    local c=$T/split.conf output
    render "$c" TUNNEL_MODE=split-include RESTRICT_ENABLED=true \
        "TUNNEL_ROUTES=192.168.1.0/24, 10.0.0.0/255.0.0.0" NO_ROUTES=192.168.1.128/25
    check "split: CIDR route kept" has_line "$c" "route = 192.168.1.0/24"
    check "split: netmask route converted" has_line "$c" "route = 10.0.0.0/8"
    check "split: two routes" key_count "$c" route 2
    check "split: no default route" lacks_line "$c" "route = default"
    check "split: excluded route" has_line "$c" "no-route = 192.168.1.128/25"
    check "split: route restriction" has_line "$c" "restrict-user-to-routes = true"
    check_fails "split: routes required" render "$T/x.conf" TUNNEL_MODE=split-include
    output=$(render "$T/x.conf" TUNNEL_MODE=split-include 2>&1) || true
    check "split: error names TUNNEL_ROUTES" contains "$output" "TUNNEL_ROUTES"
    mkdir -p "$T/config/panel"
    printf '%s\n' '{"rules":[],"egress":[]}' >"$T/config/panel/site-rules.json"
    lib_run OUT="$T/site.conf" TUNNEL_MODE=split-include TUNNEL_ROUTES=10.99.0.0/16 -- '
        ocpanel() { [[ $1 == site-routes ]] && printf "%s\n" 10.88.0.0/24 10.99.0.0/16; }
        load_settings; conf_build; conf_write "$OUT" test'
    check "split: a route the site rules give every client is added" has_line "$T/site.conf" \
        "route = 10.88.0.0/24"
    check "split: a site route already in TUNNEL_ROUTES is written once" key_count "$T/site.conf" route 2
    lib_run OUT="$T/site-all.conf" -- '
        ocpanel() { printf "%s\n" 10.88.0.0/24; }
        load_settings; conf_build; conf_write "$OUT" test'
    check "split: a full tunnel takes no site route" lacks_line "$T/site-all.conf" "route = 10.88.0.0/24"
    check_fails "split: site routes that cannot be read stop the start" \
        lib_run TUNNEL_MODE=split-include TUNNEL_ROUTES=10.99.0.0/16 -- '
        ocpanel() { return 1; }
        load_settings; conf_build'
    rm -f -- "$T/config/panel/site-rules.json"
}

# While a data allowance is set, ocpanel names the stats-report-time the
# counting needs; an allowances file it cannot read stops the start.
unit_render_quotas() {
    mkdir -p "$T/config/panel"
    printf '%s\n' '{"users":{},"groups":{}}' >"$T/config/panel/quotas.json"
    lib_run OUT="$T/quota.conf" -- '
        ocpanel() { [[ $1 == quota-report-time ]] && printf "%s\n" 60; }
        load_settings; conf_build; conf_write "$OUT" test'
    check "quotas: an allowance has ocserv report traffic every minute" has_line "$T/quota.conf" \
        "stats-report-time = 60"
    lib_run OUT="$T/quota-none.conf" -- '
        ocpanel() { :; }
        load_settings; conf_build; conf_write "$OUT" test'
    check "quotas: without an allowance ocserv keeps its own report time" \
        key_count "$T/quota-none.conf" stats-report-time 0
    lib_run OUT="$T/quota-own.conf" OCSERV_CONF_STATS_REPORT_TIME=300 -- '
        ocpanel() { printf "%s\n" 60; }
        load_settings; conf_build; conf_write "$OUT" test'
    check "quotas: OCSERV_CONF_STATS_REPORT_TIME overrides" has_line "$T/quota-own.conf" \
        "stats-report-time = 300"
    check_fails "quotas: allowances that cannot be read stop the start" \
        lib_run -- '
        ocpanel() { return 1; }
        load_settings; conf_build'
    rm -f -- "$T/config/panel/quotas.json"
}

unit_render_profile() {
    local c=$T/profile.conf servers='vpn2.example.com[Second office]'
    mkdir -p "$T/run"
    render "$c" "BACKUP_SERVERS=$servers" SRV_CN=vpn1.example.com
    check "profile: user-profile names the profile after the certificate's name" has_line "$c" \
        "user-profile = $T/run/vpn1.example.com.xml"
    lib_run "BACKUP_SERVERS=$servers" SRV_CN=vpn1.example.com LISTEN_PORT=443 \
        VPN_ADDRESS=vpn.example.com:8443 -- '
        ocpanel() {
            printf "%s|%s|%s|%s|%s|%s\n" "$1" "$2" "$BACKUP_SERVERS" "$SRV_CN" "$LISTEN_PORT" \
                "$VPN_ADDRESS" >"$RUNTIME_DIR/called"
        }
        load_settings; write_profile'
    check "profile: ocpanel writes it with the list and this server's address" has_line \
        "$T/run/called" \
        "anyconnect-profile|$T/run/vpn1.example.com.xml|$servers|vpn1.example.com|443|vpn.example.com:8443"
    rm -f -- "$T/run/called"
    lib_run -- '
        ocpanel() { : >"$RUNTIME_DIR/called"; }
        load_settings; write_profile'
    check_fails "profile: nothing is written without BACKUP_SERVERS" test -e "$T/run/called"
    check_fails "profile: a list ocpanel refuses stops the start" \
        lib_run BACKUP_SERVERS=bad -- 'ocpanel() { return 1; }; load_settings; write_profile'
}

unit_render_radius() {
    local c=$T/radius.conf out conf=$T/run/radcli/radiusclient.conf
    local -a radius=(RADIUS_SERVER=radius.example.com:1812 RADIUS_SECRET=s3cret-value)
    render "$c" "${radius[@]}"
    check "radius: passwords go to the RADIUS server" has_line "$c" "auth = \"radius[config=$conf]\""
    check "radius: accounting records go there too" has_line "$c" "acct = \"radius[config=$conf]\""
    render "$c" "${radius[@]}" RADIUS_SIGN_IN=false
    check "radius: accounting alone keeps the password file" has_line "$c" \
        "auth = \"plain[passwd=$T/config/ocpasswd]\""
    check "radius: accounting alone still accounts" key_count "$c" acct 1
    render "$c" "${radius[@]}" RADIUS_ACCOUNTING=false RADIUS_NAS_IDENTIFIER=vpn-1 AUTH_MODE=either
    check "radius: the NAS identifier goes with the sign-in" has_line "$c" \
        "auth = \"radius[config=$conf,nas-identifier=vpn-1]\""
    check "radius: a certificate still signs in on its own" has_line "$c" 'enable-auth = "certificate"'
    check "radius: no accounting while it is off" key_count "$c" acct 0
    mkdir -p "$T/run"
    lib_run "${radius[@]}" -- 'load_settings; write_radius_config'
    check "radius: radcli sends sign-ins to the server's port" has_line "$conf" \
        "authserver radius.example.com:1812"
    check "radius: and accounting records to the same host" has_line "$conf" \
        "acctserver radius.example.com"
    check "radius: the servers file contains the host and its secret" has_line "$T/run/radcli/servers" \
        "radius.example.com s3cret-value"
    check "radius: radcli waits 10 seconds for each reply" has_line "$conf" "radius_timeout 10"
    check "radius: and resends a request 3 times" has_line "$conf" "radius_retries 3"
    lib_run "${radius[@]}" RADIUS_TIMEOUT=60 RADIUS_RETRIES=0 -- 'load_settings; write_radius_config'
    check "radius: RADIUS_TIMEOUT sets radcli's wait" has_line "$conf" "radius_timeout 60"
    check "radius: RADIUS_RETRIES of 0 sends each request once" has_line "$conf" "radius_retries 0"
    check_fails "radius: a timeout of 0 stops the start" \
        render "$T/x.conf" "${radius[@]}" RADIUS_TIMEOUT=0
    check_fails "radius: a timeout that is not a number stops the start" \
        render "$T/x.conf" "${radius[@]}" RADIUS_TIMEOUT=10s
    check_fails "radius: a timeout without a server stops the start" \
        render "$T/x.conf" RADIUS_TIMEOUT=30
    lib_run RADIUS_SERVER='[2001:db8::5]' RADIUS_SECRET=s3cret-value -- 'load_settings; write_radius_config'
    check "radius: an IPv6 server without a port keeps its brackets" has_line "$T/run/radcli/servers" \
        "[2001:db8::5] s3cret-value"
    check_fails "radius: a server without its secret stops the start" \
        render "$T/x.conf" RADIUS_SERVER=radius.example.com
    out=$(render "$T/x.conf" RADIUS_SERVER=radius.example.com 2>&1) || true
    check "radius: the error names RADIUS_SECRET" contains "$out" RADIUS_SECRET
    out=$(render "$T/x.conf" RADIUS_SERVER=radius.example.com "RADIUS_SECRET=two words" 2>&1) || true
    check "radius: a secret with a space stops the start" contains "$out" "RADIUS_SECRET must not"
    check "radius: the error does not show the secret" lacks "$out" "two words"
    check_fails "radius: port 0 stops the start" \
        render "$T/x.conf" RADIUS_SERVER=radius.example.com:0 RADIUS_SECRET=s3cret-value
    check_fails "radius: a password check with certificates alone stops the start" \
        render "$T/x.conf" "${radius[@]}" AUTH_MODE=certificate
    check_fails "radius: a RADIUS setting without a server stops the start" \
        render "$T/x.conf" RADIUS_SIGN_IN=true
    check_fails "radius: a NAS identifier with a comma stops the start" \
        render "$T/x.conf" "${radius[@]}" RADIUS_NAS_IDENTIFIER=a,b
    render "$c"
    check "radius: without a server the password file signs in" has_line "$c" \
        "auth = \"plain[passwd=$T/config/ocpasswd]\""
    check "radius: and nothing is accounted" key_count "$c" acct 0
    lib_run OUT="$c" STATE="$T/radius-state" "${radius[@]}" OIDC_ISSUER=https://id.example.com \
        OIDC_CLIENT_ID=openconnect OIDC_CLIENT_SECRET=oidc-s3cret -- \
        'load_panel_settings; load_settings; conf_build; write_settings_state "$STATE"'
    check "radius: the settings' record says only that the secret is set" has_line \
        "$T/radius-state" $'RADIUS_SECRET\tstart\tenvironment\tset'
    check "radius: and so for the OIDC client's secret" has_line \
        "$T/radius-state" $'OIDC_CLIENT_SECRET\tstart\tenvironment\tset'
    check_fails "radius: the record holds neither secret" \
        grep -q -e s3cret-value -e oidc-s3cret "$T/radius-state"
}

unit_render_oidc() {
    local c=$T/oidc.conf login="\"oidc[config=$T/run/oidc.json,mode=browser]\"" out
    local -a oidc=(OIDC_ISSUER=https://id.example.com OIDC_CLIENT_ID=openconnect)
    render "$c" "${oidc[@]}"
    check "oidc: a browser login comes beside the password" has_line "$c" "enable-auth = $login"
    check "oidc: the password file still signs in" has_line "$c" \
        "auth = \"plain[passwd=$T/config/ocpasswd]\""
    render "$c" "${oidc[@]}" AUTH_MODE=either
    check "oidc: a certificate alone still signs in too" key_count "$c" enable-auth 2
    mkdir -p "$T/run"
    lib_run "${oidc[@]}" OIDC_CLIENT_SECRET=s3cret SRV_CN=vpn.example.com LISTEN_PORT=443 -- '
        ocpanel() {
            printf "%s|%s|%s|%s|%s|%s\n" "$1" "$2" "$OIDC_ISSUER" "$OIDC_CLIENT_ID" \
                "$OIDC_CLIENT_SECRET" "$SRV_CN" >"$RUNTIME_DIR/called"
        }
        load_settings; write_oidc_config'
    check "oidc: ocpanel writes the configuration with the provider and the client" has_line \
        "$T/run/called" \
        "oidc-config|$T/run/oidc.json|https://id.example.com|openconnect|s3cret|vpn.example.com"
    rm -f -- "$T/run/called"
    lib_run -- '
        ocpanel() { : >"$RUNTIME_DIR/called"; }
        load_settings; write_oidc_config'
    check_fails "oidc: nothing is written without OIDC_ISSUER" test -e "$T/run/called"
    check_fails "oidc: a configuration ocpanel refuses stops the start" \
        lib_run "${oidc[@]}" -- 'ocpanel() { return 1; }; load_settings; write_oidc_config'
    check_fails "oidc: an OIDC setting without the issuer stops the start" \
        render "$T/x.conf" OIDC_CLIENT_ID=openconnect
    local built='ocserv 1.6.0

Compiled with: seccomp, oath, radius, PKCS#11, AnyConnect'
    check "oidc: an image with single sign-on takes the issuer" \
        lib_run "${oidc[@]}" BUILT="$built, oidc_auth" -- 'check_oidc_build "$BUILT"'
    check_fails "oidc: an image without single sign-on refuses the issuer" \
        lib_run "${oidc[@]}" BUILT="$built" -- 'check_oidc_build "$BUILT"'
    out=$(lib_run "${oidc[@]}" BUILT="$built" -- 'check_oidc_build "$BUILT"' 2>&1) || true
    check "oidc: the refusal names the -oidc tags" contains "$out" "published with the -oidc tags"
    check "oidc: an image without single sign-on starts without the issuer" \
        lib_run BUILT="$built" -- 'check_oidc_build "$BUILT"'
    lib_run STATE="$T/oidc-state" BUILT="$built" -- \
        'load_panel_settings; load_settings; check_oidc_build "$BUILT"; conf_build; write_settings_state "$STATE"'
    check "oidc: without the module the record names the image as the issuer's source" has_line \
        "$T/oidc-state" $'OIDC_ISSUER\tstart\timage\t'
    check "oidc: and a setting single sign-on does not need keeps its own" has_line \
        "$T/oidc-state" $'NAT\tstart\tdefault\ttrue'
    lib_run STATE="$T/oidc-state" BUILT="$built, oidc_auth" -- \
        'load_panel_settings; load_settings; check_oidc_build "$BUILT"; conf_build; write_settings_state "$STATE"'
    check "oidc: with the module the issuer is the default's" has_line \
        "$T/oidc-state" $'OIDC_ISSUER\tstart\tdefault\t'
    render "$c" "${oidc[@]}" OIDC_STARTED=false
    check "oidc: a login the provider's check left off is not offered" key_count "$c" enable-auth 0
    # The provider's check: ocpanel stands in, failing as often as the
    # counter file says, and sleep is not waited out.
    local started='load_settings; check_oidc_provider; printf "%s\n" "$OIDC_STARTED" >"$RUNTIME_DIR/started"'
    local prelude='sleep() { :; }
        ocpanel() {
            local fails; fails=$(cat "$RUNTIME_DIR/fails")
            ((fails == 0)) && return 0
            printf "%s\n" $((fails - 1)) >"$RUNTIME_DIR/fails"
            printf "%s\n" "https://id.example.com did not reply" >&2
            return 1
        }'
    printf '1\n' >"$T/run/fails"
    out=$(lib_run "${oidc[@]}" -- "$prelude; $started" 2>&1)
    check "oidc: a provider that cannot be reached leaves the login off by default" has_line \
        "$T/run/started" false
    check "oidc: and the log says so" contains "$out" "single sign-on is off until the next start"
    check "oidc: and so does the record the panel reads" has_line "$T/run/oidc-unreachable" \
        "https://id.example.com did not reply"
    printf '2\n' >"$T/run/fails"
    out=$(lib_run "${oidc[@]}" OIDC_UNREACHABLE=wait -- "$prelude; $started" 2>&1)
    check "oidc: wait checks the provider until it responds" has_line "$T/run/started" true
    check "oidc: and says it is waiting once for the same reply" test \
        "$(grep -c "waiting for the OIDC provider" <<<"$out")" == 1
    check_fails "oidc: and leaves no record of the login being off" test -e "$T/run/oidc-unreachable"
    printf '5\n' >"$T/run/fails"
    lib_run "${oidc[@]}" OIDC_UNREACHABLE=stop -- "$prelude; $started"
    check "oidc: stop starts with the login without checking" has_line "$T/run/fails" 5
    check "oidc: and keeps it on" has_line "$T/run/started" true
    check_fails "oidc: an unknown OIDC_UNREACHABLE stops the start" \
        render "$T/x.conf" "${oidc[@]}" OIDC_UNREACHABLE=retry
    # The CA bundle libcurl reads in the image with single sign-on.
    mkdir -p "$T/config/certs"
    printf '%s\n' '-----BEGIN CERTIFICATE-----' 'alpine' '-----END CERTIFICATE-----' >"$T/alpine.crt"
    printf '%s\n' '-----BEGIN CERTIFICATE-----' 'private' '-----END CERTIFICATE-----' \
        >"$T/config/certs/oidc-ca.pem"
    lib_run "${oidc[@]}" OIDC_BUILT=true OIDC_CA_FILE="$T/config/certs/oidc-ca.pem" -- \
        "load_settings; write_ca_bundle '$T/alpine.crt' '$T/run/bundle/ca.crt'"
    check "oidc: the bundle contains Alpine's CAs" has_line "$T/run/bundle/ca.crt" alpine
    check "oidc: and the provider's CA" has_line "$T/run/bundle/ca.crt" private
    lib_run OIDC_BUILT=false -- "write_ca_bundle '$T/alpine.crt' '$T/run/default.crt'"
    check_fails "oidc: the default image writes no bundle" test -e "$T/run/default.crt"
    check_fails "oidc: a CA file outside the config directory stops the start" \
        render "$T/x.conf" "${oidc[@]}" OIDC_CA_FILE="$T/alpine.crt"
    check_fails "oidc: a CA file that is not there stops the start" \
        render "$T/x.conf" "${oidc[@]}" OIDC_CA_FILE="$T/config/certs/missing.pem"
    printf 'no certificate\n' >"$T/config/certs/empty.pem"
    check_fails "oidc: a CA file without a certificate stops the start" \
        render "$T/x.conf" "${oidc[@]}" OIDC_CA_FILE="$T/config/certs/empty.pem"
    check_fails "oidc: a CA file without the issuer stops the start" \
        render "$T/x.conf" OIDC_CA_FILE="$T/config/certs/oidc-ca.pem"
    rm -rf -- "$T/config/certs" "$T/alpine.crt" "$T/run/bundle" "$T/run/fails" "$T/run/started" \
        "$T/run/oidc-unreachable"
}

unit_render_overrides() {
    local c=$T/env.conf
    render "$c" MAX_CLIENTS=64 IDLE_TIMEOUT=1200 OCSERV_CONF_MAX_CLIENTS=500 \
        "OCSERV_CONF_ROUTE=10.1.0.0/16, 10.2.0.0/16" OCSERV_CONF_TRY_MTU_DISCOVERY= \
        'OCSERV_CONF_CAMOUFLAGE_REALM="Hidden"' "OCSERV_CONF_CUSTOM_HEADER=X-One: 1"$'\n'"X-Two: 2"
    check "env: OCSERV_CONF beats the named variable" has_line "$c" "max-clients = 500"
    check "env: option written once" key_count "$c" max-clients 1
    check "env: named variable sets an unset option" has_line "$c" "idle-timeout = 1200"
    check "env: list option split on commas" has_line "$c" "route = 10.2.0.0/16"
    check "env: list option replaces the default" key_count "$c" route 2
    check "env: empty value removes the option" key_count "$c" try-mtu-discovery 0
    check "env: underscore option name kept" has_line "$c" 'camouflage_realm = "Hidden"'
    check "env: newline-separated values" has_line "$c" "custom-header = X-Two: 2"
    render "$c" DYNAMIC_DNS=on 'PROXY_PAC_URL=https://proxy.example.com/%{U}.pac'
    check "env: dynamic DNS turned on" has_line "$c" "listen-host-is-dyndns = true"
    check "env: proxy auto-config URL written quoted with its placeholder" has_line "$c" \
        'proxy-url = "https://proxy.example.com/%{U}.pac"'
    render "$c" 'SIGN_IN_GROUPS=staff [Staff network], guests' GROUP_BY_URL=yes
    check "env: a group offered at sign-in with the name users see" has_line "$c" \
        'select-group = "staff[Staff network]"'
    check "env: a group offered at sign-in by its own name" has_line "$c" 'select-group = "guests"'
    check "env: two groups offered at sign-in" key_count "$c" select-group 2
    check "env: a group reached by its address" has_line "$c" "select-group-by-url = true"
}

# AUTH_MODE: ocserv requires every auth line and accepts enable-auth alone;
# certificates come from the client CA, which names the user and groups.
unit_render_auth() {
    local c=$T/auth.conf plain="auth = \"plain[passwd=$T/config/ocpasswd]\""
    render "$c"
    check "auth: password by default" has_line "$c" "$plain"
    check "auth: no client CA by default" key_count "$c" ca-cert 0
    render "$c" AUTH_MODE=certificate
    check "auth: certificate alone" has_line "$c" 'auth = "certificate"'
    check "auth: certificate is the only method" key_count "$c" auth 1
    check "auth: the client CA verifies certificates" has_line "$c" "ca-cert = $T/config/certs/client-ca.pem"
    check "auth: the client CA's revocation list" has_line "$c" "crl = $T/config/certs/client-crl.pem"
    check "auth: the user is the certificate's user ID" has_line "$c" "cert-user-oid = 0.9.2342.19200300.100.1.1"
    check "auth: the groups are the certificate's units" has_line "$c" "cert-group-oid = 2.5.4.11"
    : >"$T/admin-ca.pem"
    : >"$T/admin-ca-key.pem"
    render "$c" AUTH_MODE=certificate "CLIENT_CA_CERT=$T/admin-ca.pem" "CLIENT_CA_KEY=$T/admin-ca-key.pem"
    check "auth: CLIENT_CA_CERT is the client CA ocserv trusts" has_line "$c" "ca-cert = $T/admin-ca.pem"
    check "auth: the revocation list stays in /config/certs with CLIENT_CA_CERT" has_line "$c" \
        "crl = $T/config/certs/client-crl.pem"
    check "auth: render-config's modules alone build a certificate configuration" \
        render "$c" "MODULES=common settings config" AUTH_MODE=certificate
    check "auth: render-config's modules give ocserv the client CA" has_line "$c" \
        "ca-cert = $T/config/certs/client-ca.pem"
    render "$c" AUTH_MODE=Both
    check "auth: both methods required" key_count "$c" auth 2
    check "auth: both includes the certificate" has_line "$c" 'auth = "certificate"'
    check "auth: both includes the password" has_line "$c" "$plain"
    check "auth: with both, the groups come from the password file" key_count "$c" cert-group-oid 0
    render "$c" AUTH_MODE=either
    check "auth: either signs in with the password" has_line "$c" "$plain"
    check "auth: either accepts a certificate alone" has_line "$c" 'enable-auth = "certificate"'
    check_fails "auth: an unknown mode stops the start" render "$T/x.conf" AUTH_MODE=sometimes
}

unit_render_extra_config() {
    local c=$T/extra.conf line n=0 vhost_at=0 last_global=0
    mkdir -p "$T/config"
    printf '%s\n' '# local additions' 'dns = 192.168.1.1' 'dns = 192.168.1.2' \
        'max-clients = 9' '[vhost:vpn2.example.com]' 'auth = "certificate"' >"$T/config/ocserv-extra.conf"
    render "$c"
    check "extra: replaces the DNS list" key_count "$c" dns 2
    check "extra: first DNS" has_line "$c" "dns = 192.168.1.1"
    check "extra: sets an option" has_line "$c" "max-clients = 9"
    check "extra: vhost section kept" has_line "$c" "[vhost:vpn2.example.com]"
    while IFS= read -r line; do
        n=$((n + 1))
        [[ $line == '[vhost:'* ]] && vhost_at=$n
        [[ $vhost_at == 0 && $line == *' = '* ]] && last_global=$n
    done <"$c"
    check "extra: vhost section after every global option" test "$vhost_at" -gt "$last_global"
    render "$c" OCSERV_CONF_MAX_CLIENTS=11
    check "extra: OCSERV_CONF beats the extra file" has_line "$c" "max-clients = 11"
    rm -f -- "$T/config/ocserv-extra.conf"
}

# The groups' own address pools are read from their settings files and
# translated by the firewall like the server's pool.
unit_group_pools() {
    local dir=$T/config/config-per-group out count
    mkdir -p "$dir"
    printf '%s\n' 'ipv4-network = 10.20.0.0' 'ipv4-netmask = 255.255.255.0' >"$dir/staff"
    printf '%s\n' 'ipv4-network = 10.30.0.0/25' >"$dir/lab"
    printf '%s\n' 'route = 10.0.0.0/8' >"$dir/plain"
    printf '%s\n' 'ipv4-network = nonsense' >"$dir/broken"
    out=$(lib_run NAT=true -- \
        'read_group_pools "$CONFIG_DIR/config-per-group" 2>/dev/null; nft_nat_ruleset ip 192.168.255.0/24 "${GROUP_POOLS[@]}"')
    check "group pools: the server's pool is translated" contains "$out" \
        'ip saddr 192.168.255.0/24 oifname != "vpns*" masquerade'
    check "group pools: a pool given with a netmask is translated" contains "$out" \
        'ip saddr 10.20.0.0/24 oifname != "vpns*" masquerade'
    check "group pools: a pool given with a prefix is translated" contains "$out" \
        'ip saddr 10.30.0.0/25 oifname != "vpns*" masquerade'
    count=$(printf '%s\n' "$out" | awk '/saddr [0-9][^ ]* oifname .* masquerade/{n++} END{print n+0}')
    check "group pools: a file without a pool and a broken pool add nothing" test "$count" == 3
    out=$(lib_run -- 'read_group_pools "$CONFIG_DIR/config-per-group"' 2>&1)
    check "group pools: a broken pool is named in a warning" contains "$out" "broken: the group's address pool 'nonsense'"
    rm -rf -- "$dir"
}

# The admin panel's stored settings fill what the environment leaves unset,
# and the state file names where each setting's value came from.
unit_panel_settings() {
    local c=$T/panel.conf s=$T/panel-settings
    mkdir -p "$T/config/panel"
    printf '%s\n' 'DNS_SERVERS=10.0.0.53' 'IDLE_TIMEOUT=900' 'MAX_CLIENTS=50' \
        'SERVER_DRAIN_MS=15000' 'PROXY_PROTOCOL=true' 'DYNAMIC_DNS=true' \
        'PROXY_PAC_URL=http://proxy.example.com/%{G}.pac' 'SIGN_IN_GROUPS=staff[Staff network],guests' \
        'METRICS_PER_USER=true' >"$T/config/panel/settings.env"
    lib_run OUT="$c" STATE="$s" MAX_CLIENTS=64 OCSERV_CONF_IDLE_TIMEOUT=600 -- \
        'load_panel_settings; load_settings; conf_build; conf_write "$OUT" test; write_settings_state "$STATE"'
    check "panel settings: a stored value fills an unset setting" has_line "$c" "dns = 10.0.0.53"
    check "panel settings: a stored drain time is written" has_line "$c" "server-drain-ms = 15000"
    check "panel settings: a stored PROXY protocol is written" has_line "$c" "listen-proxy-proto = true"
    check "panel settings: PROXY protocol changes with a reload" has_line "$s" \
        $'PROXY_PROTOCOL\treload\tpanel\ttrue'
    check "panel settings: the drain time changes with a reload" has_line "$s" \
        $'SERVER_DRAIN_MS\treload\tpanel\t15000'
    check "panel settings: a stored dynamic DNS setting is written" has_line "$c" "listen-host-is-dyndns = true"
    check "panel settings: dynamic DNS changes with a reload" has_line "$s" \
        $'DYNAMIC_DNS\treload\tpanel\ttrue'
    check "panel settings: a stored proxy auto-config URL is written" has_line "$c" \
        'proxy-url = "http://proxy.example.com/%{G}.pac"'
    check "panel settings: the proxy auto-config URL changes with a reload" has_line "$s" \
        $'PROXY_PAC_URL\treload\tpanel\thttp://proxy.example.com/%{G}.pac'
    check "panel settings: stored groups are offered at sign-in" has_line "$c" \
        'select-group = "staff[Staff network]"'
    check "panel settings: the groups offered at sign-in change with a reload" has_line "$s" \
        $'SIGN_IN_GROUPS\treload\tpanel\tstaff[Staff network],guests'
    check "panel settings: each user's metrics change with a reload" has_line "$s" \
        $'METRICS_PER_USER\treload\tpanel\ttrue'
    check "panel settings: each user's metrics are the panel's alone" lacks "$(<"$c")" metrics
    check "panel settings: the plain metrics port waits for the next start" has_line "$s" \
        $'METRICS_PORT\tstart\tdefault\t'
    check "panel settings: the backup settings change with a reload, from their defaults" has_line "$s" \
        $'BACKUP_WORK_FACTOR\treload\tdefault\t18'
    check "panel settings: the backup caps are recorded at their defaults" has_line "$s" \
        $'BACKUP_UNPACKED_MAX_MB\treload\tdefault\t1024'
    check "panel settings: the quota settings change with a reload, from their defaults" has_line "$s" \
        $'QUOTA_WARN_PERCENT\treload\tdefault\t80'
    check "panel settings: quota periods are recorded at their default" has_line "$s" \
        $'QUOTA_PERIODS\treload\tdefault\tcalendar'
    check "panel settings: a setup link's lifetime changes with a reload, from its default" has_line "$s" \
        $'ONBOARDING_LINK_HOURS\treload\tdefault\t72'
    check "panel settings: emailing the kit is recorded off by default" has_line "$s" \
        $'ONBOARDING_EMAIL_KIT\treload\tdefault\tfalse'
    check "panel settings: the environment overrides a stored value" has_line "$c" "max-clients = 64"
    check "panel settings: OCSERV_CONF overrides a stored value" has_line "$c" "idle-timeout = 600"
    check "panel settings: state names the panel" has_line "$s" $'DNS_SERVERS\treload\tpanel\t10.0.0.53'
    check "panel settings: state names the environment" has_line "$s" $'MAX_CLIENTS\treload\tenvironment\t64'
    check "panel settings: state names the overriding variable" has_line "$s" \
        $'IDLE_TIMEOUT\treload\tOCSERV_CONF_IDLE_TIMEOUT\t'
    check "panel settings: state names the default" has_line "$s" $'NAT\tstart\tdefault\ttrue'
    check "panel settings: state shows a RADIUS setting's default without a server" has_line "$s" \
        $'RADIUS_SIGN_IN\tstart\tdefault\ttrue'
    check "panel settings: a start setting's default is not read as set when the panel builds again" \
        lib_run STATE="$s" -- 'load_panel_settings; keep_start_settings "$STATE"; load_settings'
    printf '%s\n' 'NAT=false' >>"$T/config/panel/settings.env"
    check "panel settings: a start setting keeps the server's value until the next start" \
        lib_run STATE="$s" -- 'load_panel_settings; keep_start_settings "$STATE"; load_settings; [[ $NAT == true ]]'
    printf '%s\n' 'LISTEN_PORT=1' >"$T/config/panel/settings.env"
    check_fails "panel settings: a setting the panel does not manage stops the start" \
        lib_run -- 'load_panel_settings'
    printf '%s\n' 'MAX_CLIENTS=lots' >"$T/config/panel/settings.env"
    check_fails "panel settings: stored values are checked like the environment" \
        lib_run -- 'load_panel_settings; load_settings'
    rm -rf -- "$T/config/panel"
}

unit_validation() {
    local x=$T/invalid.conf
    check_fails "validation: non-numeric limit" render "$x" MAX_CLIENTS=abc
    check_fails "validation: unknown boolean" render "$x" CLIENT_TO_CLIENT=maybe
    check_fails "validation: unknown dynamic DNS value" render "$x" DYNAMIC_DNS=maybe
    check_fails "validation: unknown per-user metrics value" render "$x" METRICS_PER_USER=maybe
    check_fails "validation: a backup cap of 0 MB" render "$x" BACKUP_MAX_MB=0
    check_fails "validation: an unpacked backup cap that is no number" render "$x" BACKUP_UNPACKED_MAX_MB=lots
    check_fails "validation: a backup passphrase minimum below 8" render "$x" BACKUP_PASSPHRASE_MIN_LENGTH=7
    check_fails "validation: a backup work factor above 22" render "$x" BACKUP_WORK_FACTOR=23
    check "validation: a backup work factor of 15 is taken" render "$x" BACKUP_WORK_FACTOR=15
    check_fails "validation: quota periods neither calendar nor rolling" render "$x" QUOTA_PERIODS=weekly
    check_fails "validation: quota counts that name no direction" render "$x" QUOTA_COUNTS=sideways
    check_fails "validation: a quota warning below 50 percent" render "$x" QUOTA_WARN_PERCENT=49
    check_fails "validation: a quota warning of 100 percent" render "$x" QUOTA_WARN_PERCENT=100
    check "validation: a quota warning of 99 percent is taken" render "$x" QUOTA_WARN_PERCENT=99
    check_fails "validation: a setup link lasting 0 hours" render "$x" ONBOARDING_LINK_HOURS=0
    check_fails "validation: a setup link lasting more than a week" render "$x" ONBOARDING_LINK_HOURS=169
    check "validation: a setup link lasting a week is taken" render "$x" ONBOARDING_LINK_HOURS=168
    check_fails "validation: unknown kit email value" render "$x" ONBOARDING_EMAIL_KIT=maybe
    check_fails "validation: proxy auto-config URL without http or https" render "$x" \
        PROXY_PAC_URL=proxy.example.com/proxy.pac
    check_fails "validation: proxy auto-config URL with a space" render "$x" \
        'PROXY_PAC_URL=http://proxy example.com/proxy.pac'
    check_fails "validation: a group offered at sign-in with a bad name" render "$x" SIGN_IN_GROUPS=-staff
    check_fails "validation: a group's sign-in name without its closing bracket" render "$x" \
        'SIGN_IN_GROUPS=staff[Staff'
    check_fails "validation: empty brackets after a group" render "$x" 'SIGN_IN_GROUPS=staff[]'
    check_fails "validation: a group offered twice" render "$x" 'SIGN_IN_GROUPS=staff,staff[Staff]'
    check "validation: a group named in 50 bytes fits the sign-in form shown as itself" render "$x" \
        "SIGN_IN_GROUPS=$(printf 'g%.0s' {1..50})"
    check_fails "validation: a group named in 51 bytes overflows the sign-in form shown as itself" \
        render "$x" "SIGN_IN_GROUPS=$(printf 'g%.0s' {1..51})"
    check_fails "validation: a group and the name users see over 100 bytes together" render "$x" \
        "SIGN_IN_GROUPS=staff[$(printf 'l%.0s' {1..96})]"
    check_fails "validation: camouflage secret with a space" render "$x" "CAMOUFLAGE_SECRET=a b"
    check_fails "validation: network without prefix" render "$x" VPN_NETWORK=10.0.0.0
    check_fails "validation: port out of range" render "$x" LISTEN_PORT=70000
    check_fails "validation: DNS that is not an address" render "$x" DNS_SERVERS=dns.example.com
    check_fails "validation: route that is not a network" render "$x" TUNNEL_MODE=split-include TUNNEL_ROUTES=lan
    check_fails "validation: quote in a banner" render "$x" 'BANNER=say "hi"'
    check_fails "validation: unknown tunnel mode" render "$x" TUNNEL_MODE=split-exclude
    check_fails "validation: unknown key type" render "$x" CERT_KEY_TYPE=dsa
    check "validation: yes is a boolean" render "$x" CLIENT_TO_CLIENT=yes POWER_USER=No
}

unit_helpers() {
    check "helpers: netmask to prefix" lib_run -- '[[ $(netmask_to_prefix 255.255.255.0) == 24 ]]'
    check_fails "helpers: non-contiguous netmask" lib_run -- 'netmask_to_prefix 255.255.0.255'
    check "helpers: netmask route" lib_run -- '[[ $(normalize_route 10.0.0.0/255.0.0.0) == 10.0.0.0/8 ]]'
    check "helpers: IPv6 route" lib_run -- '[[ $(normalize_route fd00::/8) == fd00::/8 ]]'
    check "helpers: option name" lib_run -- '[[ $(env_to_option OCSERV_CONF_MAX_SAME_CLIENTS) == max-same-clients ]]'
    check "helpers: camouflage option name" lib_run -- '[[ $(env_to_option OCSERV_CONF_CAMOUFLAGE_SECRET) == camouflage_secret ]]'
    check "helpers: certificate names, deduplicated" lib_run "SRV_SAN=1.2.3.4, vpn2.example.com, vpn.example.com" -- '
        load_settings
        expected=$(printf "%s\n" "dns_name = \"vpn.example.com\"" "ip_address = \"1.2.3.4\"" "dns_name = \"vpn2.example.com\"")
        [[ $(san_lines) == "$expected" ]]'
    check "helpers: a stopped writer's lock and copy of the OTP file are removed" \
        lib_run OTP_FILE="$T/otp/users.oath" -- '
        mkdir -p "${OTP_FILE%/*}"
        printf "%s\n" "HOTP/T30 alex - 3132" >"$OTP_FILE"
        : >"$OTP_FILE.lock"
        : >"$OTP_FILE.new"
        out=$(clear_otp_leftovers 2>&1)
        [[ -s $OTP_FILE && ! -e $OTP_FILE.lock && ! -e $OTP_FILE.new && $out == *"removed $OTP_FILE.lock"* ]]'
}

unit_firewall() {
    local out
    out=$(lib_run -- 'load_settings; nft_filter_ruleset')
    check "firewall: forward policy drop" contains "$out" "type filter hook forward priority filter; policy drop;"
    check "firewall: tunnel traffic goes through the policy" contains "$out" 'iifname "vpns*" jump firewall_policy'
    check "firewall: MSS clamp" contains "$out" "tcp option maxseg size set rt mtu"
    check "firewall: input limited to replies and ICMP" contains "$out" 'iifname "vpns*" drop'
    check "firewall: no rule names the panel's port while the panel is off" lacks "$out" "dport"
    out=$(lib_run -- 'load_settings
        PANEL_FW_PORT=8443 PANEL_FW_V4=(127.0.0.0/8 192.168.255.0/24) PANEL_FW_V6=(::1/128)
        nft_filter_ruleset')
    check "firewall: panel's port admits each network" contains "$out" "tcp dport 8443 ip saddr 192.168.255.0/24 accept"
    check "firewall: panel's port admits IPv6 networks" contains "$out" "tcp dport 8443 ip6 saddr ::1/128 accept"
    check "firewall: panel's port closed before the tunnel drop" matches "$out" 'tcp dport 8443 drop.*iifname "vpns\*" drop'
    check "firewall: panel networks split by family" lib_run PANEL_ENABLED=true -- '
        ocpanel() {
            case $1 in
                port) printf "8443\n" ;;
                allowed-networks) printf "%s\n" 127.0.0.0/8 ::1/128 172.17.0.1/32 fd00::/64 ;;
            esac
        }
        load_settings; read_panel_exposure
        [[ $PANEL_FW_PORT == 8443 && ${PANEL_FW_V4[*]} == "127.0.0.0/8 172.17.0.1/32" && ${PANEL_FW_V6[*]} == "::1/128 fd00::/64" ]]'
    check_fails "firewall: invalid panel settings stop the start" lib_run PANEL_ENABLED=true -- '
        ocpanel() { return 2; }
        load_settings; read_panel_exposure'
    out=$(lib_run -- 'load_settings
        fake_iptables() { printf "%s\n" "$*"; }
        PANEL_FW_PORT=8443; ipt_panel_rules fake_iptables 10.0.0.0/8')
    check "firewall: iptables admits each network to the panel's port" contains "$out" \
        "-w -A VPN_INPUT -p tcp --dport 8443 -s 10.0.0.0/8 -j ACCEPT"
    check "firewall: iptables closes the panel's port to the rest" contains "$out" \
        "-w -A VPN_INPUT -p tcp --dport 8443 -j DROP"
    out=$(lib_run -- 'load_settings
        PORTAL_FW_PORT=8444 PORTAL_FW_V4=(10.0.0.0/8) PORTAL_FW_V6=(fd00::/64)
        nft_filter_ruleset')
    check "firewall: a narrowed portal admits its networks" contains "$out" "tcp dport 8444 ip saddr 10.0.0.0/8 accept"
    check "firewall: a narrowed portal admits IPv6 networks" contains "$out" "tcp dport 8444 ip6 saddr fd00::/64 accept"
    check "firewall: a narrowed portal drops the rest" contains "$out" "tcp dport 8444 drop"
    check "firewall: an open portal gets no rule" lib_run PANEL_ENABLED=true -- '
        ocpanel() {
            case $1 in
                portal-port) printf "8444\n" ;;
                portal-networks) ;;
            esac
        }
        load_settings; read_portal_exposure
        [[ -z $PORTAL_FW_PORT ]]'
    out=$(lib_run -- 'load_settings
        ip6tables_fake() { printf "%s\n" "$*"; }
        PORTAL_FW_PORT=8444 PORTAL_FW_V4=(10.0.0.0/8) PORTAL_FW_V6=(fd00::/64)
        ipt_portal_rules ip6tables_fake')
    check "firewall: ip6tables admits the portal's IPv6 networks" contains "$out" \
        "-w -A VPN_INPUT -p tcp --dport 8444 -s fd00::/64 -j ACCEPT"
    check "firewall: ip6tables leaves out the portal's IPv4 networks" lacks "$out" "10.0.0.0/8"
    out=$(lib_run -- 'load_settings
        METRICS_FW_PORT=8447 METRICS_FW_V4=(10.0.0.0/8) METRICS_FW_V6=(fd00::/64)
        nft_filter_ruleset')
    check "firewall: the metrics port admits its networks" contains "$out" "tcp dport 8447 ip saddr 10.0.0.0/8 accept"
    check "firewall: the metrics port admits IPv6 networks" contains "$out" "tcp dport 8447 ip6 saddr fd00::/64 accept"
    check "firewall: the metrics port drops the rest" contains "$out" "tcp dport 8447 drop"
    check "firewall: no metrics port gets no rule" lib_run PANEL_ENABLED=true -- '
        ocpanel() { case $1 in metrics-port | metrics-networks) ;; esac; }
        load_settings; read_metrics_exposure
        [[ -z $METRICS_FW_PORT && ${#METRICS_FW_V4[@]} -eq 0 ]]'
    out=$(lib_run PANEL_ENABLED=true -- '
        ocpanel() {
            case $1 in
                metrics-port) printf "8447\n" ;;
                metrics-networks) printf "10.0.0.0/8\nfd00::/64\n" ;;
            esac
        }
        load_settings; read_metrics_exposure
        printf "%s %s %s\n" "$METRICS_FW_PORT" "${METRICS_FW_V4[*]}" "${METRICS_FW_V6[*]}"')
    check "firewall: the metrics port's networks come from ocpanel by family" test "$out" == \
        "8447 10.0.0.0/8 fd00::/64"
    out=$(lib_run -- 'load_settings
        ip6tables_fake() { printf "%s\n" "$*"; }
        METRICS_FW_PORT=8447 METRICS_FW_V4=(10.0.0.0/8) METRICS_FW_V6=(fd00::/64)
        ipt_metrics_rules ip6tables_fake')
    check "firewall: ip6tables admits the metrics port's IPv6 networks" contains "$out" \
        "-w -A VPN_INPUT -p tcp --dport 8447 -s fd00::/64 -j ACCEPT"
    check "firewall: ip6tables closes the metrics port to the rest" contains "$out" \
        "-w -A VPN_INPUT -p tcp --dport 8447 -j DROP"
    check_fails "firewall: a metrics port without the panel stops the start" \
        lib_run METRICS_PORT=8447 METRICS_NETWORKS=10.0.0.0/8 -- 'load_settings'
    out=$(lib_run -- 'load_settings
        PANEL_FW_PORT=8443 PANEL_FW_V4=(127.0.0.0/8)
        BLOCKED_V4=(203.0.113.0/24 198.51.100.7/32) BLOCKED_V6=(2001:db8:4:2::/64)
        nft_filter_ruleset')
    check "firewall: blocked IPv4 networks fill their set" contains "$out" \
        "elements = { 203.0.113.0/24,198.51.100.7/32 }"
    check "firewall: blocked IPv6 networks fill their set" contains "$out" "elements = { 2001:db8:4:2::/64 }"
    check "firewall: blocked networks are dropped before the panel's port" matches "$out" \
        'ip saddr @blocked4 drop.*ip6 saddr @blocked6 drop.*tcp dport 8443'
    check "firewall: loopback is admitted before the blocklist" matches "$out" \
        'iifname "lo" accept.*ip saddr @blocked4 drop'
    out=$(lib_run -- 'load_settings; nft_filter_ruleset')
    check "firewall: an empty blocklist still declares its sets" contains "$out" "set blocked4 {"
    check "firewall: an empty set has no elements line" lacks "$out" "elements"
    check "firewall: the blocklist is split by family" lib_run PANEL_ENABLED=true -- '
        ocpanel() { [[ $1 == blocked-networks ]] && printf "%s\n" 203.0.113.0/24 2001:db8::/64 198.51.100.7/32; }
        load_settings; read_blocklist
        [[ ${BLOCKED_V4[*]} == "203.0.113.0/24 198.51.100.7/32" && ${BLOCKED_V6[*]} == "2001:db8::/64" ]]'
    check_fails "firewall: an unreadable blocklist stops the start" lib_run PANEL_ENABLED=true -- '
        ocpanel() { return 1; }
        load_settings; read_blocklist'
    out=$(lib_run -- 'load_settings
        fake_iptables() { printf "%s\n" "$*"; }
        BLOCKED_V4=(203.0.113.0/24) BLOCKED_V6=(2001:db8::/64)
        ipt_block_rules fake_iptables')
    check "firewall: iptables leaves loopback to the other rules" contains "$out" "-w -A VPN_BLOCK -i lo -j RETURN"
    check "firewall: iptables drops each blocked IPv4 network" contains "$out" \
        "-w -A VPN_BLOCK -s 203.0.113.0/24 -j DROP"
    check "firewall: iptables leaves IPv6 blocks to ip6tables" lacks "$out" "2001:db8::/64"
    out=$(lib_run -- 'load_settings
        ip6tables_fake() { printf "%s\n" "$*"; }
        BLOCKED_V4=(203.0.113.0/24) BLOCKED_V6=(2001:db8::/64)
        ipt_block_rules ip6tables_fake')
    check "firewall: ip6tables drops each blocked IPv6 network" contains "$out" \
        "-w -A VPN_BLOCK -s 2001:db8::/64 -j DROP"
    out=$(lib_run CLIENT_TO_CLIENT=true -- 'load_settings; nft_filter_ruleset')
    check "firewall: client isolation is the policy's, not the ruleset's" lacks "$out" 'oifname "vpns*" accept'
    out=$(lib_run -- 'load_settings; nft_filter_ruleset')
    check "firewall: the policy chain starts empty" contains "$out" "chain firewall_policy {"
    check "firewall: CrowdSec's sets time each ban out" matches "$out" \
        'set crowdsec4 \{[^}]*flags interval, timeout.*set crowdsec6 \{[^}]*flags interval, timeout'
    check "firewall: CrowdSec's bans drop on every port after the blocklist" matches "$out" \
        'ip6 saddr @blocked6 drop.*ip saddr @crowdsec4 drop.*ip6 saddr @crowdsec6 drop.*chain forward'
    check "firewall: published networks have a set per family" contains "$out" "set site_closed6 {"
    check "firewall: the metadata addresses, then closed sites, then the policy" matches "$out" \
        'ip daddr 169\.254\.169\.254 drop.*ip6 daddr fd00:ec2::254 drop.*oifname != "vpns\*" ip saddr @site_closed4 drop.*@site_closed6 drop.*jump firewall_policy'
    check "firewall: no source check unless the kernel offers it" lacks "$out" "fib saddr"
    out=$(lib_run -- 'load_settings; SOURCE_CHECK=true; nft_filter_ruleset')
    check "firewall: forged tunnel sources are dropped before replies are admitted" matches "$out" \
        'ct state invalid drop.*iifname "vpns\*" fib saddr \. iif oif missing drop.*ct state established'
    check "firewall: the site part loads with the firewall, the source check and client isolation" lib_run \
        FW_BACKEND=iptables CLIENT_TO_CLIENT=true -- '
        ocpanel() {
            [[ $1 == site-sync && $PANEL_FIREWALL == iptables && $PANEL_SOURCE_CHECK == false &&
                $PANEL_CLIENT_TO_CLIENT == true && $PANEL_CLIENT_TO_CLIENT_SET == true ]]
        }
        load_settings; load_site_rules'
    check "firewall: a stored CLIENT_TO_CLIENT seeds the isolation rule while the environment is silent" lib_run \
        FW_BACKEND=iptables -- '
        ocpanel() { [[ $PANEL_CLIENT_TO_CLIENT == true && $PANEL_CLIENT_TO_CLIENT_SET == false ]]; }
        load_settings; STORED_CLIENT_TO_CLIENT=true; load_site_rules'
    check_fails "firewall: a site part that cannot load stops the start" lib_run FW_BACKEND=nftables -- '
        ocpanel() { return 1; }
        load_settings; load_site_rules'
    check "firewall: the country rules guard the VPN's, the panel's and the portal's ports" lib_run \
        FW_BACKEND=nftables COUNTRY_RULE=Block "COUNTRIES=cn, ru" PANEL_LAN_NETWORKS=192.0.2.0/24 -- '
        ocpanel() {
            local -a ports
            read -ra ports <<<"$COUNTRY_PORTS"
            [[ $1 == country-sync && $COUNTRY_RULE == block && $COUNTRIES == "cn, ru" &&
                $COUNTRY_EXEMPT == 192.0.2.0/24 && ${ports[*]} == "4443 4443 8443 8444" ]]
        }
        load_settings; PANEL_FW_PORT=8443 PORTAL_FW_PORT=8444; load_country_rules'
    check "firewall: without COUNTRY_RULE ocpanel loads the panel's country rules" lib_run \
        FW_BACKEND=nftables -- '
        ocpanel() { [[ $1 == country-sync && -z ${COUNTRY_RULE:-} ]]; }
        load_settings; load_country_rules'
    check_fails "firewall: country rules that cannot load stop the start" lib_run \
        FW_BACKEND=nftables COUNTRY_RULE=block COUNTRIES=CN -- '
        ocpanel() { return 1; }
        load_settings; load_country_rules'
    out=$(lib_run FW_BACKEND=iptables COUNTRY_RULE=allow COUNTRIES=US -- '
        ocpanel() { echo "the country rules need nftables"; }
        load_settings; load_country_rules' 2>&1)
    check "firewall: what ocpanel says of country rules it cannot load is a warning" matches "$out" \
        '\[warn\] the country rules need nftables'
    out=$(lib_run -- '
        ocpanel() { [[ $1 == geoip-update ]] && echo "downloaded MaxMind GeoLite2 Country"; }
        load_settings; update_geoip' 2>&1)
    check "firewall: a GeoLite2 download at start is logged" matches "$out" \
        '\[info\] downloaded MaxMind GeoLite2 Country'
    out=$(lib_run -- '
        ocpanel() { echo "MaxMind GeoLite2 was not downloaded"; return 1; }
        load_settings; update_geoip' 2>&1)
    check "firewall: a GeoLite2 download that fails is a warning, not a stop" matches "$out" \
        '\[warn\] MaxMind GeoLite2 was not downloaded'
    check_fails "settings: a MaxMind license key without an account stops the start" lib_run \
        MAXMIND_LICENSE_KEY=abc_DEF_123 -- 'load_settings'
    : >"$T/client-ca.pem"
    check "settings: CLIENT_CA_CERT and CLIENT_CA_KEY as readable files load" lib_run \
        "CLIENT_CA_CERT=$T/client-ca.pem" "CLIENT_CA_KEY=$T/client-ca.pem" -- 'load_settings'
    check_fails "settings: CLIENT_CA_CERT without CLIENT_CA_KEY stops the start" lib_run \
        "CLIENT_CA_CERT=$T/client-ca.pem" -- 'load_settings'
    check_fails "settings: an unreadable CLIENT_CA_KEY stops the start" lib_run \
        "CLIENT_CA_CERT=$T/client-ca.pem" CLIENT_CA_KEY=/nonexistent/client-ca-key.pem -- 'load_settings'
    check_fails "settings: a directory as CLIENT_CA_CERT stops the start" lib_run \
        "CLIENT_CA_CERT=$T" "CLIENT_CA_KEY=$T/client-ca.pem" -- 'load_settings'
    out=$(lib_run MAXMIND_ACCOUNT_ID=123456 MAXMIND_LICENSE_KEY='not valid!' -- 'load_settings' 2>&1) || true
    check "settings: a refused MaxMind license key is not echoed" lacks "$out" "not valid!"
    check "settings: a CrowdSec bouncer with a machine login loads" lib_run \
        CROWDSEC_LAPI_URL=http://crowdsec:8080 CROWDSEC_BOUNCER_KEY=abc123 CROWDSEC_MACHINE_ID=vpn \
        CROWDSEC_MACHINE_PASSWORD=machine-secret-1 CROWDSEC_POLL_SECONDS=5 -- 'load_settings'
    check_fails "settings: a CrowdSec LAPI address without http:// stops the start" lib_run \
        CROWDSEC_LAPI_URL=crowdsec:8080 -- 'load_settings'
    check_fails "settings: a CrowdSec machine without its password stops the start" lib_run \
        CROWDSEC_MACHINE_ID=vpn -- 'load_settings'
    check_fails "settings: CrowdSec pulls at least every second" lib_run \
        CROWDSEC_POLL_SECONDS=0 -- 'load_settings'
    out=$(lib_run CROWDSEC_BOUNCER_KEY='abc 123' -- 'load_settings' 2>&1) || true
    check "settings: a refused CrowdSec bouncer key is not echoed" lacks "$out" "abc 123"
    check_fails "settings: a CrowdSec CA file outside the config directory stops the start" lib_run \
        CROWDSEC_CA_FILE=/etc/ssl/cert.pem -- 'load_settings'
    check "settings: a mail server with TLS and a sign-in loads" lib_run \
        PANEL_SMTP_HOST=smtp.example.com PANEL_SMTP_SECURITY=TLS PANEL_SMTP_PORT=465 \
        PANEL_SMTP_USER=alerts@example.com PANEL_SMTP_PASSWORD=mail-secret-1 \
        PANEL_SMTP_FROM=alerts@example.com -- 'load_settings'
    check "settings: a plain relay without a password loads" lib_run \
        PANEL_SMTP_HOST=192.168.1.2 PANEL_SMTP_SECURITY=plain PANEL_SMTP_FROM=alerts@example.com \
        -- 'load_settings'
    check_fails "settings: a mail server variable without PANEL_SMTP_HOST stops the start" lib_run \
        PANEL_SMTP_FROM=alerts@example.com -- 'load_settings'
    check_fails "settings: a mail server without a From address stops the start" lib_run \
        PANEL_SMTP_HOST=smtp.example.com -- 'load_settings'
    check_fails "settings: an unknown mail server encryption stops the start" lib_run \
        PANEL_SMTP_HOST=smtp.example.com PANEL_SMTP_FROM=alerts@example.com \
        PANEL_SMTP_SECURITY=ssl -- 'load_settings'
    check_fails "settings: a mail server password without a user name stops the start" lib_run \
        PANEL_SMTP_HOST=smtp.example.com PANEL_SMTP_FROM=alerts@example.com \
        PANEL_SMTP_PASSWORD=mail-secret-1 -- 'load_settings'
    check_fails "settings: a mail server password over a plain connection stops the start" lib_run \
        PANEL_SMTP_HOST=192.168.1.2 PANEL_SMTP_SECURITY=plain PANEL_SMTP_FROM=alerts@example.com \
        PANEL_SMTP_USER=alerts PANEL_SMTP_PASSWORD=mail-secret-2 -- 'load_settings'
    out=$(lib_run PANEL_SMTP_HOST=192.168.1.2 PANEL_SMTP_SECURITY=plain \
        PANEL_SMTP_FROM=alerts@example.com PANEL_SMTP_USER=alerts PANEL_SMTP_PASSWORD=mail-secret-2 \
        -- 'load_settings' 2>&1) || true
    check "settings: a refused mail server password is not echoed" lacks "$out" "mail-secret-2"
    check_fails "settings: an unknown country rule stops the start" lib_run COUNTRY_RULE=deny -- 'load_settings'
    check_fails "settings: a country that is not a two-letter code stops the start" lib_run \
        COUNTRY_RULE=block COUNTRIES=CHN -- 'load_settings'
    check "settings: location checks turned on with the panel load" lib_run \
        PANEL_ENABLED=true LOCATION_CHECKS=Yes LOCATION_REFRESH_HOURS=012 -- '
        load_settings; [[ $LOCATION_CHECKS == true ]]'
    check "settings: location checks turned off load without the panel" lib_run \
        LOCATION_CHECKS=off -- 'load_settings; [[ $LOCATION_CHECKS == false ]]'
    check_fails "settings: location checks without the admin panel stop the start" lib_run \
        LOCATION_CHECKS=true -- 'load_settings'
    check_fails "settings: an unknown location checks value stops the start" lib_run \
        PANEL_ENABLED=true LOCATION_CHECKS=maybe -- 'load_settings'
    check_fails "settings: a location refresh beyond 168 hours stops the start" lib_run \
        LOCATION_REFRESH_HOURS=169 -- 'load_settings'
    check_fails "settings: a location refresh of no hours stops the start" lib_run \
        LOCATION_REFRESH_HOURS=0 -- 'load_settings'
    check_fails "settings: a location refresh with a unit stops the start" lib_run \
        LOCATION_REFRESH_HOURS=6h -- 'load_settings'
    check "settings: failover is off by default" lib_run -- '
        load_settings; [[ $FAILOVER_ENABLED == false ]]'
    check "settings: failover turned on with the panel takes its default ports" lib_run \
        PANEL_ENABLED=true FAILOVER_ENABLED=yes -- '
        load_settings; [[ $FAILOVER_ENABLED == true && $FAILOVER_PORT == 8445 &&
            $FAILOVER_STATUS_PORT == 8446 ]]'
    check_fails "settings: failover without the admin panel stops the start" lib_run \
        FAILOVER_ENABLED=true -- 'load_settings'
    check_fails "settings: a failover port that is not a port stops the start" lib_run \
        PANEL_ENABLED=true FAILOVER_ENABLED=true FAILOVER_PORT=70000 -- 'load_settings'
    check_fails "settings: a join token without failover stops the start" lib_run \
        FAILOVER_JOIN_TOKEN=ocj1.a.b -- 'load_settings'
    check_fails "settings: a failover name without failover stops the start" lib_run \
        FAILOVER_NAME=alpha -- 'load_settings'
    check_fails "settings: a failback delay without failover stops the start" lib_run \
        FAILOVER_FAILBACK_MINUTES=0 -- 'load_settings'
    out=$(lib_run -- 'load_settings
        fake_iptables() { printf "%s\n" "$*"; }
        GROUP_POOLS=(); ipt_family_rules fake_iptables icmp 192.168.255.0/24')
    check "firewall: iptables sends tunnel traffic through the policy" contains "$out" \
        "-w -A VPN_FORWARD -i vpns+ -j VPN_POLICY"
    check "firewall: iptables drops the metadata address, then closed sites, then the policy" matches "$out" \
        '-i vpns\+ -d 169\.254\.169\.254 -j DROP.*-i vpns\+ ! -o vpns\+ -j VPN_SITES_CLOSED.*-i vpns\+ -j VPN_POLICY'
    check "firewall: iptables lets nothing from a tunnel pass on its own" lacks "$out" \
        "-w -A VPN_FORWARD -i vpns+ -j ACCEPT"
    check "firewall: iptables translates the sites let out" contains "$out" \
        "-w -t nat -A VPN_NAT -j VPN_SITES_NAT"
    check "firewall: iptables loads with each chain's jump put in" lib_run IPT_LOG="$T/fw-iptables.log" -- '
        load_settings
        fake_iptables() { printf "%s\n" "$*" >>"$IPT_LOG"; [[ " $* " != *" -C "* ]]; }
        GROUP_POOLS=(); ipt_family_rules fake_iptables icmp 192.168.255.0/24'
    out=$(cat "$T/fw-iptables.log" 2>&1)
    check "firewall: iptables drops CrowdSec's bans after the blocklist and before the input rules" \
        matches "$out" 'INPUT 1 -j VPN_INPUT.*INPUT 1 -j VPN_CROWDSEC.*INPUT 1 -j VPN_BLOCK'
    check "firewall: iptables narrows restricted clients before the policy" \
        matches "$out" 'FORWARD 1 -j VPN_FORWARD.*FORWARD 1 -j VPN_ROUTES'
    out=$(lib_run -- 'load_settings
        fake_iptables() { printf "%s\n" "$*"; }
        ipt_source_check fake_iptables')
    check "firewall: iptables drops forged tunnel sources" contains "$out" \
        "-w -t raw -A VPN_SPOOF -i vpns+ -m rpfilter --invert -j DROP"
    out=$(lib_run -- 'load_settings; nft_nat_ruleset ip 192.168.255.0/24')
    check "firewall: IPv4 masquerade" contains "$out" 'ip saddr 192.168.255.0/24 oifname != "vpns*" masquerade'
    check "firewall: sites let out are translated" contains "$out" \
        'ip saddr @site_egress oifname != "vpns*" masquerade'
    out=$(lib_run -- 'load_settings; nft_nat_ruleset ip6 fd3e:7a0c:5b19::/48')
    check "firewall: the IPv6 egress set contains IPv6 networks" matches "$out" \
        'set site_egress \{[^}]*type ipv6_addr'
    out=$(lib_run NAT=false -- 'load_settings; nft_nat_ruleset ip 192.168.255.0/24')
    check "firewall: NAT off" lacks "$out" "masquerade"
    out=$(lib_run -- 'load_settings; nft_nat_ruleset ip6 ""')
    check "firewall: no IPv6 NAT without an IPv6 pool" lacks "$out" "masquerade"
    check "firewall: auto restriction in split mode" lib_run TUNNEL_MODE=split-include TUNNEL_ROUTES=10.0.0.0/8 FW_BACKEND=nftables -- '
        load_settings; resolve_route_restriction; [[ $RESTRICT_ENABLED == true ]]'
    check "firewall: no auto restriction in full tunnel" lib_run FW_BACKEND=nftables -- '
        load_settings; resolve_route_restriction; [[ $RESTRICT_ENABLED == false ]]'
    check "firewall: restriction runs on legacy iptables through its own script" lib_run \
        RESTRICT_TO_ROUTES=true FW_BACKEND=iptables -- '
        load_settings; resolve_route_restriction
        [[ $RESTRICT_ENABLED == true && $OCSERV_FW_SCRIPT == /usr/local/libexec/ocserv-docker/route-restriction ]]'
    check "firewall: auto restriction in split mode on legacy iptables" lib_run TUNNEL_MODE=split-include \
        TUNNEL_ROUTES=10.0.0.0/8 FW_BACKEND=iptables -- 'load_settings; resolve_route_restriction; [[ $RESTRICT_ENABLED == true ]]'
    check "firewall: nftables keeps ocserv's own firewall script" lib_run FW_BACKEND=nftables -- '
        load_settings; resolve_route_restriction; [[ -z ${OCSERV_FW_SCRIPT:-} ]]'
    unit_route_restriction
}

# unit_route_restriction runs the route-restriction script with fake
# iptables-legacy and ip6tables-legacy commands, which log their arguments
# and list no chain.
unit_route_restriction() {
    local bin=$T/route-bin log script=$LIB/../../libexec/ocserv-docker/route-restriction
    mkdir -p "$bin"
    printf '%s\n' '#!/bin/bash' 'printf "%s %s\n" "${0##*/}" "$*" >>"$ROUTE_LOG"' >"$bin/iptables-legacy"
    cp "$bin/iptables-legacy" "$bin/ip6tables-legacy"
    chmod +x "$bin/iptables-legacy" "$bin/ip6tables-legacy"
    : >"$T/route.log"
    ROUTE_LOG=$T/route.log PATH="$bin:$PATH" REASON=connect DEVICE=vpns0 OCSERV_RESTRICT_TO_ROUTES=1 \
        OCSERV_ROUTES=10.0.0.0/255.0.0.0 OCSERV_ROUTES4=10.0.0.0/255.0.0.0 \
        OCSERV_NO_ROUTES4=10.9.0.0/255.255.0.0 OCSERV_DNS4=10.0.0.53 bash "$script" >/dev/null 2>&1
    log=$(cat "$T/route.log")
    check "route restriction: a connect makes the client's chain" contains "$log" \
        "iptables-legacy -w -N VPN_RR_vpns0"
    check "route restriction: DNS goes on to the policy" contains "$log" \
        "-A VPN_RR_vpns0 -d 10.0.0.53 -p udp --dport 53 -m conntrack --ctstate NEW -j RETURN"
    check "route restriction: no-routes are rejected, routes go on to the policy, the rest is rejected" \
        matches "$log" 'VPN_RR_vpns0 -d 10\.9\.0\.0/255\.255\.0\.0 -j REJECT.*VPN_RR_vpns0 -d 10\.0\.0\.0/255\.0\.0\.0 -j RETURN.*iptables-legacy -w -A VPN_RR_vpns0 -j REJECT'
    check "route restriction: the client's traffic jumps to its chain" contains "$log" \
        "iptables-legacy -w -A VPN_ROUTES -i vpns0 -j VPN_RR_vpns0"
    : >"$T/route.log"
    ROUTE_LOG=$T/route.log PATH="$bin:$PATH" REASON=connect DEVICE=vpns1 \
        OCSERV_ALLOW_PORTS="tcp 443 icmp all" bash "$script" >/dev/null 2>&1
    log=$(cat "$T/route.log")
    check "route restriction: allowed ports go through the route chain and the rest is rejected" matches "$log" \
        'VPN_RR_vpns1 -p tcp --dport 443 -j VPN_RT_vpns1.*VPN_RR_vpns1 -p icmp -j VPN_RT_vpns1.*iptables-legacy -w -A VPN_RR_vpns1 -j REJECT'
    check "route restriction: IPv4's icmp stays out of IPv6's rules" lacks "$log" \
        "ip6tables-legacy -w -A VPN_RR_vpns1 -p icmp"
    printf '%s\n' 'touch "$NEXT_RAN"' >"$T/route-next.sh"
    check "route restriction: a disconnect ends" env ROUTE_LOG="$T/route.log" PATH="$bin:$PATH" \
        REASON=disconnect DEVICE=vpns0 OCSERV_NEXT_SCRIPT="$T/route-next.sh" NEXT_RAN="$T/route-next.ran" \
        bash "$script"
    check "route restriction: a disconnect runs ocserv's next script" test -e "$T/route-next.ran"
    check_fails "route restriction: an unknown reason is refused" env PATH="$bin:$PATH" REASON=reload \
        DEVICE=vpns0 bash "$script"
}

unit_ids() {
    local out s=$T/ids-settings
    check "ids: the IDS is off by default" lib_run -- 'load_settings; [[ $IDS_ENABLED == false ]]'
    check "ids: the alert filters take their defaults" lib_run -- '
        load_settings; [[ $IDS_ALERT_PRIORITY == 1 && $IDS_GROUP_MINUTES == 10 && -z ${IDS_SKIP_FAMILIES:-} ]]'
    lib_run STATE="$s" -- 'load_settings; write_settings_state "$STATE"'
    check "ids: turning the IDS on waits for the next start" has_line "$s" $'IDS_ENABLED\tstart\tdefault\tfalse'
    check "ids: the alert filters change with a reload, from their defaults" has_line "$s" \
        $'IDS_GROUP_MINUTES\treload\tdefault\t10'
    check "ids: alert filters set with the panel load" lib_run PANEL_ENABLED=true IDS_ALERT_PRIORITY=2 \
        IDS_SKIP_FAMILIES='ET INFO, gpl attack_response' IDS_GROUP_MINUTES=0 -- 'load_panel_settings; load_settings'
    check "ids: the longest grouping window loads" lib_run PANEL_ENABLED=true \
        IDS_GROUP_MINUTES=18446744073709551615 -- 'load_settings'
    check_fails "ids: a grouping window past 64 bits stops the start" lib_run PANEL_ENABLED=true \
        IDS_GROUP_MINUTES=18446744073709551616 -- 'load_settings'
    check_fails "ids: a grouping window with a unit stops the start" lib_run PANEL_ENABLED=true \
        IDS_GROUP_MINUTES=10m -- 'load_settings'
    check_fails "ids: a priority past 4 stops the start" lib_run PANEL_ENABLED=true \
        IDS_ALERT_PRIORITY=5 -- 'load_settings'
    check_fails "ids: a family of one word stops the start" lib_run PANEL_ENABLED=true \
        IDS_SKIP_FAMILIES=ET -- 'load_settings'
    check_fails "ids: a family of three words stops the start" lib_run PANEL_ENABLED=true \
        IDS_SKIP_FAMILIES='ET INFO extra' -- 'load_settings'
    check_fails "ids: alert filters set without the panel stop the start" lib_run \
        IDS_ALERT_PRIORITY=2 -- 'load_panel_settings; load_settings'
    check "ids: alert filters the panel stored load while the panel is off" lib_run \
        CONFIG_DIR="$T/ids-config" -- '
        mkdir -p "$CONFIG_DIR/panel"; printf "IDS_GROUP_MINUTES=5\n" >"$CONFIG_DIR/panel/settings.env"
        load_panel_settings; load_settings; [[ $IDS_GROUP_MINUTES == 5 ]]'
    out=$(lib_run IDS_ENABLED=true -- 'load_settings
        fake_iptables() { printf "%s\n" "$*"; }
        ipt_ids_rules fake_iptables')
    check "ids: iptables copies each packet from a tunnel" contains "$out" \
        "-w -t raw -A VPN_IDS_IN -i vpns+ -j NFLOG --nflog-group 8"
    check "ids: iptables marks each packet from a tunnel" contains "$out" \
        "-w -t mangle -A VPN_IDS_MARK -i vpns+ -j MARK --or-mark 0x8000000"
    check "ids: iptables copies each packet to a tunnel that no tunnel sent" contains "$out" \
        "-w -t mangle -A VPN_IDS_OUT -o vpns+ -m mark ! --mark 0x8000000/0x8000000 -j NFLOG --nflog-group 8"
    out=$(lib_run -- 'load_settings
        fake_iptables() { printf "%s\n" "$*"; }
        ipt_ids_rules fake_iptables')
    check "ids: iptables copies no packet while the IDS is off" lacks "$out" "NFLOG"
    # The fake IPv4 command writes to a file, since apply_iptables discards
    # the source check's output, and fails each -C so each chain's jump goes
    # in; the IPv6 one writes nothing, so the order seen is one family's.
    check "ids: the iptables rules load with the IDS on" lib_run IDS_ENABLED=true \
        CONF_V4_NET=192.168.255.0/24 CONF_V6_NET= PANEL_FW_PORT= PORTAL_FW_PORT= METRICS_FW_PORT= \
        IPT_LOG="$T/ids-iptables.log" -- 'load_settings
        iptables-legacy() { printf "%s\n" "$*" >>"$IPT_LOG"; [[ " $* " != *" -C "* ]]; }
        ip6tables-legacy() { :; }
        GROUP_POOLS=(); apply_iptables'
    out=$(cat "$T/ids-iptables.log" 2>&1)
    check "ids: iptables copies a packet from a tunnel before the source check can drop it" matches "$out" \
        'raw -I PREROUTING 1 -j VPN_SPOOF.*raw -I PREROUTING 1 -j VPN_IDS_IN'
    out=$(lib_run IDS_ENABLED=true -- 'load_settings; nft_filter_ruleset')
    check "ids: each packet from a tunnel is copied before any rule drops it" contains "$out" \
        $'type filter hook prerouting priority raw; policy accept;\n        iifname "vpns*" log group 8'
    check "ids: a packet between two clients is copied once" contains "$out" \
        'oifname "vpns*" iifname != "vpns*" log group 8'
    out=$(lib_run -- 'load_settings; nft_filter_ruleset')
    check "ids: no packet is copied while the IDS is off" lacks "$out" "log group 8"
    out=$(lib_run IDS_RUNTIME_DIR=/run/ocserv/suricata CONF_V4_NET=192.168.255.0/24 \
        CONF_V6_NET=fd3e:7a0c:5b19::/48 -- 'GROUP_POOLS=(10.20.0.0/24); suricata_config')
    check "ids: the VPN pools are Suricata's home network" contains "$out" \
        'HOME_NET: "[192.168.255.0/24,fd3e:7a0c:5b19::/48,10.20.0.0/24]"'
    check "ids: everything else is the external network" contains "$out" 'EXTERNAL_NET: "!$HOME_NET"'
    check "ids: Suricata reads NFLOG group 8" contains "$out" $'nflog:\n  - group: 8'
    check "ids: alerts go to the socket in the runtime directory" contains "$out" \
        'filename: /run/ocserv/suricata/alerts/alerts.sock'
    check "ids: the rules come from the runtime directory" contains "$out" \
        'default-rule-path: /run/ocserv/suricata/rules'
    check "ids: Suricata opens no command socket" contains "$out" $'unix-command:\n  enabled: no'
    check "ids: each connection is inspected whole, within the memory caps" contains "$out" \
        $'  memcap: 64 MiB\n  checksum-validation: yes\n  reassembly:\n    memcap: 256 MiB\n    depth: 0\n'
    check "ids: each HTTP body is inspected whole" contains "$out" \
        $'request-body-limit: 0\n          response-body-limit: 0\n'
    out=$(lib_run IDS_RUNTIME_DIR=/run/ocserv/suricata CONF_V4_NET=192.168.255.0/24 CONF_V6_NET= -- '
        GROUP_POOLS=(); suricata_config')
    check "ids: without IPv6 the home network is the IPv4 pool" contains "$out" 'HOME_NET: "[192.168.255.0/24]"'
    # Suricata's version, and install without the owners and modes, which
    # the test's account cannot always give; the smoke test runs the real
    # ones.
    local stubs='
        suricata() { printf "This is Suricata version 8.0.8 RELEASE\n"; }
        install() {
            local -a kept=()
            while (($# > 0)); do
                case $1 in -o | -g | -m) shift 2 ;; *) kept+=("$1"); shift ;; esac
            done
            command install "${kept[@]}"
        }
        GROUP_POOLS=()'
    out=$(lib_run IDS_ENABLED=true CONF_V4_NET=192.168.255.0/24 RUNTIME_DIR="$T/ids-run" -- "$stubs"'
        ocpanel() { [[ $1 == ids-unpack ]] && return 3; }
        load_settings; prepare_dirs; prepare_ids
        printf "version %s\n" "$SURICATA_VERSION"
        [[ -f $IDS_RUNTIME_DIR/suricata.yaml && -d $IDS_RUNTIME_DIR/alerts && -d $IDS_RUNTIME_DIR/log ]]
        printf "rules %s bytes\n" "$(wc -c <"$IDS_RUNTIME_DIR/rules/emerging-all.rules")"' 2>&1)
    check "ids: the start reads Suricata's version" contains "$out" "version 8.0.8"
    check "ids: a first start leaves Suricata an empty rules file" contains "$out" "rules 0 bytes"
    check "ids: a first start says Suricata waits for its rules" contains "$out" \
        "Suricata starts without rules until the first download"
    out=$(lib_run IDS_ENABLED=true CONF_V4_NET=192.168.255.0/24 RUNTIME_DIR="$T/ids-run-broken" -- \
        "$stubs"'
        ocpanel() { return 1; }
        load_settings; prepare_dirs; prepare_ids' 2>&1) && out="started: $out"
    check "ids: rules that cannot be unpacked stop the start" contains "$out" \
        "rules kept in $T/config/ids could not be unpacked"
}

unit_networks() {
    check "networks: 1.x netmask form" lib_run CONF="$FIXTURES/ocserv.conf" -- '
        read_tunnel_networks "$CONF"; [[ $CONF_V4_NET == 192.168.255.0/24 && -z $CONF_V6_NET ]]'
    render "$T/net.conf" IPV6_ENABLED=true
    check "networks: rendered CIDR form" lib_run CONF="$T/net.conf" -- '
        read_tunnel_networks "$CONF"; [[ $CONF_V4_NET == 192.168.255.0/24 && $CONF_V6_NET == fd3e:7a0c:5b19::/48 ]]'
}

unit_legacy() {
    local d=$T/legacy i
    mkdir -p "$d"

    cp "$FIXTURES/ocserv.conf" "$d/rewritten.conf"
    printf '%s\n' 'dns = 8.8.8.8' 'route=192.168.1.0/255.255.255.0' 'split-dns = example.com' >>"$d/rewritten.conf"
    check "legacy: stock file plus rewritten lines is stock" lib_run F="$d/rewritten.conf" -- 'legacy_is_stock ocserv.conf "$F"'

    copy_crlf "$FIXTURES/ocserv.conf" "$d/crlf.conf"
    check "legacy: CRLF copy is stock" lib_run F="$d/crlf.conf" -- 'legacy_is_stock ocserv.conf "$F"'

    for i in 1 2 3; do printf 'tcp-port = 443\n'; done >"$d/mangled.conf"
    printf 'dns = 8.8.8.8\n' >>"$d/mangled.conf"
    check "legacy: file the 1.x port rewrite emptied is stock" lib_run F="$d/mangled.conf" -- 'legacy_is_stock ocserv.conf "$F"'

    replace_line "$FIXTURES/ocserv.conf" "$d/edited.conf" "max-clients = 0" "max-clients = 7"
    check_fails "legacy: edited file is not stock" lib_run F="$d/edited.conf" -- 'legacy_is_stock ocserv.conf "$F"'

    check "legacy: stock connect script" lib_run F="$FIXTURES/connect.sh" -- 'legacy_is_stock connect.sh "$F"'
    check_fails "legacy: kinds are not interchangeable" lib_run F="$FIXTURES/connect.sh" -- 'legacy_is_stock disconnect.sh "$F"'

    mkdir -p "$d/stock"
    cp "$FIXTURES/ocserv.conf" "$FIXTURES/connect.sh" "$d/stock/"
    printf '%s\n' '#!/bin/bash' 'logger custom' >"$d/stock/disconnect.sh"
    check "legacy: stock files retired, edited script kept" lib_run CONFIG_DIR="$d/stock" -- '
        load_settings; handle_legacy_files >/dev/null 2>&1
        [[ $LEGACY_CONFIG == false && -f $CONFIG_DIR/ocserv.conf.legacy && ! -e $CONFIG_DIR/ocserv.conf ]]
        [[ -f $CONFIG_DIR/connect.sh.legacy && -f $CONFIG_DIR/disconnect.sh ]]'

    mkdir -p "$d/edited"
    cp "$d/edited.conf" "$d/edited/ocserv.conf"
    cp "$FIXTURES/connect.sh" "$d/edited/"
    check "legacy: edited config honored and scripts left for it" lib_run CONFIG_DIR="$d/edited" -- '
        load_settings; handle_legacy_files >/dev/null 2>&1
        [[ $LEGACY_CONFIG == true && -f $CONFIG_DIR/ocserv.conf && -f $CONFIG_DIR/connect.sh ]]'

    mkdir -p "$d/power"
    cp "$FIXTURES/ocserv.conf" "$d/power/"
    check "legacy: POWER_USER leaves files alone" lib_run CONFIG_DIR="$d/power" POWER_USER=true -- '
        load_settings; handle_legacy_files; [[ -f $CONFIG_DIR/ocserv.conf && ! -e $CONFIG_DIR/ocserv.conf.legacy ]]'

    printf 'a\n' >"$d/twice"
    printf 'b\n' >"$d/twice.legacy"
    check "legacy: retire keeps an existing .legacy file" lib_run F="$d/twice" -- '
        legacy_retire "$F" >/dev/null; [[ -f $F.legacy.1 && $(<"$F.legacy") == b ]]'
}

# The session hook refuses a connecting client the admin panel's blocklist
# holds, and one whose address cannot be checked, before it logs the
# connection; without the panel it checks nothing. A stand-in ocpanel on
# PATH answers for the blocklist.
unit_session_hook() {
    local hook=$REPO/rootfs/usr/local/libexec/ocserv-docker/session-hook bin=$T/hook-bin out
    mkdir -p "$bin" "$T/hook-events"
    printf '%s\n' '#!/bin/sh' \
        'if [ "$1" = check-address ]; then' \
        '    case $2 in' \
        '        192.0.2.1) exit 0 ;;' \
        '        203.0.113.9) printf "%s\n" "203.0.113.0/24 is on the admin panel'"'"'s blocklist"; exit 1 ;;' \
        '    esac' \
        '    printf "%s\n" "ocpanel: the blocklist cannot be read" >&2' \
        '    exit 2' \
        'fi' \
        'if [ "$1" = check-user ] && [ "$2" = riley ]; then' \
        '    printf "%s\n" "riley is locked"' \
        '    exit 1' \
        'fi' \
        'if [ "$1" = check-location ]; then' \
        '    case $USERNAME in' \
        '        far) printf "%s\n" "the location checks scored the sign-in 80 of 100: a session is open 900 km away"; exit 1 ;;' \
        '        odd) printf "%s\n" "unusual for the location checks, scored 50 of 100: a network not used before (AS64500)" ;;' \
        '        broken) printf "%s\n" "the helper panicked" >&2; exit 101 ;;' \
        '    esac' \
        '    exit 0' \
        'fi' \
        'if [ "$1" = site-sync ]; then' \
        '    printf "%s\n" "$2" >>"$SYNC_LOG"' \
        '    [ -z "${SYNC_FAILS:-}" ]' \
        '    exit' \
        'fi' \
        'exit 0' >"$bin/ocpanel"
    chmod +x "$bin/ocpanel"
    local -a run=(env -i "PATH=$bin:$PATH" "CONFIG_DIR=$T/config" "PANEL_EVENTS_DIR=$T/hook-events"
        "SYNC_LOG=$T/hook-sync" REASON=connect USERNAME=alex)
    : >"$T/hook-sync"
    out=$("${run[@]}" IP_REAL=192.0.2.1 sh "$hook" 2>&1)
    check "session hook: an address off the blocklist connects" contains "$out" \
        "user alex connected from 192.0.2.1"
    check "session hook: a connect brings the firewall policy up to date" has_line "$T/hook-sync" connect
    check "session hook: a disconnect passes" "${run[@]}" REASON=disconnect sh "$hook"
    check "session hook: a disconnect brings the firewall policy up to date" has_line "$T/hook-sync" disconnect
    check_fails "session hook: a failed policy sync at connect refuses the session" \
        "${run[@]}" SYNC_FAILS=1 IP_REAL=192.0.2.1 sh "$hook"
    out=$("${run[@]}" SYNC_FAILS=1 IP_REAL=192.0.2.1 sh "$hook" 2>&1) || true
    check "session hook: a refused session says why" contains "$out" \
        "the firewall policy could not take in this session, so it is refused"
    check "session hook: a failed policy sync at disconnect is only logged" \
        "${run[@]}" SYNC_FAILS=1 REASON=disconnect sh "$hook"
    : >"$T/hook-sync"
    check_fails "session hook: an address on the blocklist is refused" \
        "${run[@]}" IP_REAL=203.0.113.9 sh "$hook"
    check "session hook: a refused client gets no site rules" lacks_line "$T/hook-sync" connect
    out=$("${run[@]}" IP_REAL=203.0.113.9 sh "$hook" 2>&1) || true
    check "session hook: the refusal names the block" contains "$out" \
        "refused user alex from 203.0.113.9: 203.0.113.0/24 is on the admin panel's blocklist"
    check "session hook: a refused client is not logged as connected" lacks "$out" "connected from"
    check_fails "session hook: an address that cannot be checked is refused" \
        "${run[@]}" IP_REAL=198.51.100.7 sh "$hook"
    out=$("${run[@]}" USERNAME=riley IP_REAL=192.0.2.1 sh "$hook" 2>&1) || true
    check "session hook: a user the panel refuses is refused" contains "$out" \
        "refused user riley from 192.0.2.1: riley is locked"
    check_fails "session hook: a sign-in the location checks refuse is refused" \
        "${run[@]}" USERNAME=far IP_REAL=192.0.2.1 sh "$hook"
    out=$("${run[@]}" USERNAME=far IP_REAL=192.0.2.1 sh "$hook" 2>&1) || true
    check "session hook: the location refusal is logged with its reasons" contains "$out" \
        "refused user far from 192.0.2.1: the location checks scored the sign-in 80 of 100"
    check "session hook: a location refusal is not logged as connected" lacks "$out" \
        "connected from"
    out=$("${run[@]}" USERNAME=odd IP_REAL=192.0.2.1 sh "$hook" 2>&1)
    check "session hook: an unusual sign-in connects" contains "$out" \
        "user odd connected from 192.0.2.1"
    check "session hook: an unusual sign-in is logged with its reasons" contains "$out" \
        "user odd from 192.0.2.1: unusual for the location checks, scored 50 of 100"
    out=$("${run[@]}" USERNAME=broken IP_REAL=192.0.2.1 sh "$hook" 2>&1)
    check "session hook: a location check that fails lets the client in" contains "$out" \
        "user broken connected from 192.0.2.1"
    check "session hook: a location check that fails is logged" contains "$out" \
        "user broken from 192.0.2.1 was let in without a location check, which failed: the helper panicked"
    check "session hook: without the panel nothing is checked" env -i "PATH=$bin:$PATH" \
        "CONFIG_DIR=$T/config" REASON=connect USERNAME=alex IP_REAL=198.51.100.7 sh "$hook"
    rm -rf -- "$bin" "$T/hook-events"
}

run_unit() {
    local unit
    note "unit tests with $(bash --version | head -n 1)"
    for unit in unit_render_defaults unit_render_ipv6 unit_render_split unit_render_profile \
        unit_render_radius unit_render_oidc unit_render_overrides unit_render_auth \
        unit_render_extra_config unit_render_quotas \
        unit_panel_settings unit_group_pools \
        unit_session_hook unit_validation unit_helpers unit_firewall unit_ids unit_networks unit_legacy; do
        section "$unit"
    done
}

readonly CLIENT_IMAGE=alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
readonly DEBIAN_CLIENT_IMAGE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
# The published 2.1.0 image, which the upgrade across versions starts from.
readonly PREVIOUS_IMAGE=docker.io/markusmcnugen/openconnect@sha256:be407d9e7a6b8985e7cf65b3f865f3983a103517fc9d48f8195819cb45483bbb
# The scanners the security mode runs, each pinned to the image checked with.
readonly TRIVY_IMAGE=docker.io/aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb
readonly ZAP_IMAGE=ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c
readonly TESTSSL_IMAGE=docker.io/drwetter/testssl.sh:3.2@sha256:4d416222ad11e88e16c715e99ebb159a8f535e2f052dd722099e0a3955202e82
# The security mode's network takes a private range no smoke network takes.
readonly SECURITY_SUBNET=10.89.91.0/24
# testssl.sh findings a test instance has by design: its certificates come
# from the image's own CA, which no client trusts unaided and which offers no
# revocation list or OCSP responder, and that caps the grade; the panel and
# the portal answer / with a redirect to their sign-in pages.
readonly TESTSSL_ACCEPTED="cert_chain_of_trust cert_revocation overall_grade HTTP_status_code"
readonly SMOKE_ID=ocsmoke$$
readonly SMOKE_NET=$SMOKE_ID-net
readonly SECURITY_NET=$SMOKE_ID-security
# A documentation range of RFC 5737, which belongs to no country and to no
# private range, for a client the country rules judge. docker-sftp's tests
# take 198.51.100.0/24 on the same test host, and podman lets one network
# hold a subnet at a time.
readonly FAR_NET=$SMOKE_ID-far
readonly FAR_SUBNET=203.0.113.0/24
# The last documentation range, for the failover cluster's network, whose
# members and floating address take fixed addresses.
readonly FAILOVER_NET=$SMOKE_ID-failover
readonly FAILOVER_SUBNET=192.0.2.0/24
readonly SMOKE_USER=smoke
readonly SMOKE_PASS=smoke-password-1
readonly VPN_ADDRESS_RE='^192\.168\.255\.[0-9]+$'

select_engine() {
    if [[ -n ${CONTAINER_ENGINE:-} ]]; then
        ENGINE=$CONTAINER_ENGINE
    elif command -v podman >/dev/null 2>&1; then
        ENGINE=podman
    else
        ENGINE=docker
    fi
    command -v "$ENGINE" >/dev/null 2>&1 || {
        printf 'no container engine: %s not found\n' "$ENGINE" >&2
        exit 2
    }
}

# The flags docker-compose.yml uses, so the smoke test runs the documented
# hardened configuration. podman mounts tmpfs on /run and /tmp itself when
# the root file system is read-only.
server_flags() {
    SERVER_FLAGS=(
        --cap-drop ALL
        --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add KILL
        --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE --cap-add NET_RAW
        --cap-add SETGID --cap-add SETUID
        --security-opt no-new-privileges:true
        --read-only
        --device /dev/net/tun
        --sysctl net.ipv4.ip_forward=1
        --sysctl net.ipv6.conf.all.forwarding=1
        --sysctl net.ipv6.conf.all.disable_ipv6=0
        --sysctl net.ipv6.conf.default.disable_ipv6=0
    )
    if [[ $ENGINE != podman ]]; then
        SERVER_FLAGS+=(--tmpfs /run --tmpfs /tmp)
    fi
}

smoke_cleanup() {
    local name
    # podman refuses to remove a server while a keepalived sidecar shares its
    # network, so the sidecars go first.
    for name in $("$ENGINE" ps -a --format '{{.Names}}' 2>/dev/null); do
        [[ $name == "$SMOKE_ID"-ka-* ]] && "$ENGINE" rm -f "$name" >/dev/null 2>&1
    done
    for name in $("$ENGINE" ps -a --format '{{.Names}}' 2>/dev/null); do
        [[ $name == "$SMOKE_ID"-* ]] && "$ENGINE" rm -f "$name" >/dev/null 2>&1
    done
    for name in $("$ENGINE" volume ls --format '{{.Name}}' 2>/dev/null); do
        [[ $name == "$SMOKE_ID"-* ]] && "$ENGINE" volume rm -f "$name" >/dev/null 2>&1
    done
    "$ENGINE" network rm "$SMOKE_NET" >/dev/null 2>&1
    "$ENGINE" network inspect "$FAR_NET" >/dev/null 2>&1 && "$ENGINE" network rm "$FAR_NET" >/dev/null 2>&1
    "$ENGINE" network inspect "$FAILOVER_NET" >/dev/null 2>&1 &&
        "$ENGINE" network rm "$FAILOVER_NET" >/dev/null 2>&1
    return 0
}

# start_server <name> [<var>=<value>...] starts the image on a fresh config
# volume, unless the volume <name>-config already exists, which is then reused.
# The container joins ON_NET when that is set, else SMOKE_NET, at the address
# AT_IP when that is set, and mounts MOUNT, as -v takes it, when that is set.
start_server() {
    local name=$SMOKE_ID-$1 var
    local -a envs=(-e "SRV_CN=$name") at=() mount=()
    shift
    for var in "$@"; do
        envs+=(-e "$var")
    done
    [[ -n ${AT_IP:-} ]] && at=(--ip "$AT_IP")
    [[ -n ${MOUNT:-} ]] && mount=(-v "$MOUNT")
    "$ENGINE" volume inspect "$name-config" >/dev/null 2>&1 || "$ENGINE" volume create "$name-config" >/dev/null
    "$ENGINE" run -d --name "$name" --hostname "$name" --network "${ON_NET:-$SMOKE_NET}" "${at[@]}" \
        "${SERVER_FLAGS[@]}" -v "$name-config:/config" "${mount[@]}" "${envs[@]}" "$IMAGE" >/dev/null
}

stop_server() {
    "$ENGINE" rm -f "$SMOKE_ID-$1" >/dev/null 2>&1
    return 0
}

# Waits until occtl reaches the server, printing progress every 10 seconds.
wait_ready() {
    local name=$SMOKE_ID-$1 i state
    for i in $(seq 1 90); do
        if "$ENGINE" exec "$name" occtl show status >/dev/null 2>&1; then
            return 0
        fi
        state=$("$ENGINE" inspect -f '{{.State.Status}}' "$name" 2>/dev/null || printf 'missing')
        if [[ $state != running ]]; then
            printf 'container %s is %s\n' "$name" "$state"
            "$ENGINE" logs "$name" 2>&1
            return 1
        fi
        ((i % 10 == 0)) && note "waiting for $name: ${i} s, state $state" >&2
        sleep 1
    done
    printf '%s did not answer occtl within 90 s\n' "$name"
    "$ENGINE" logs "$name" 2>&1
    return 1
}

server_logs() { "$ENGINE" logs "$SMOKE_ID-$1" 2>&1; }

server_exec() {
    local name=$SMOKE_ID-$1
    shift
    "$ENGINE" exec "$name" "$@"
}

# add_user <server> creates the test user through ocpasswd's standard input.
add_user() {
    printf '%s\n' "$SMOKE_PASS" | "$ENGINE" exec -i "$SMOKE_ID-$1" ocpasswd -c /config/ocpasswd "$SMOKE_USER"
}

# add_named_user <server> <name> [<group>] creates a user with the test
# password, in the group when one is given.
add_named_user() {
    local -a group=()
    [[ -n ${3:-} ]] && group=(-g "$3")
    printf '%s\n' "$SMOKE_PASS" | "$ENGINE" exec -i "$SMOKE_ID-$1" ocpasswd -c /config/ocpasswd "${group[@]}" "$2"
}

# start_client <name> [debian] starts a client container: Alpine, whose
# openconnect is built with OpenSSL, or Debian, whose openconnect is built with
# GnuTLS like most distributions' packages. It joins ON_NET and takes AT_IP as
# start_server does.
start_client() {
    local name=$SMOKE_ID-$1 kind=${2:-alpine} image=$CLIENT_IMAGE
    local -a at=()
    [[ $kind == debian ]] && image=$DEBIAN_CLIENT_IMAGE
    [[ -n ${AT_IP:-} ]] && at=(--ip "$AT_IP")
    "$ENGINE" run -d --name "$name" --network "${ON_NET:-$SMOKE_NET}" "${at[@]}" --cap-add NET_ADMIN \
        --device /dev/net/tun --sysctl net.ipv6.conf.all.disable_ipv6=0 \
        --sysctl net.ipv6.conf.default.disable_ipv6=0 "$image" sleep 3600 >/dev/null
    if [[ $kind == debian ]]; then
        "$ENGINE" exec -e DEBIAN_FRONTEND=noninteractive "$name" sh -c \
            'apt-get update -qq && apt-get install -y -qq --no-install-recommends openconnect openssl iproute2 procps ca-certificates >/dev/null'
    else
        "$ENGINE" exec "$name" apk add --no-cache --quiet openconnect openssl curl iproute2 oath-toolkit-oathtool
    fi
}

client_exec() {
    local name=$SMOKE_ID-$1
    shift
    "$ENGINE" exec "$name" "$@"
}

# start_far_client <name> <address> starts an Alpine client at the address on
# FAR_NET, which it creates when missing.
start_far_client() {
    local name=$SMOKE_ID-$1
    "$ENGINE" network inspect "$FAR_NET" >/dev/null 2>&1 ||
        "$ENGINE" network create --subnet "$FAR_SUBNET" "$FAR_NET" >/dev/null || return 1
    "$ENGINE" run -d --name "$name" --network "$FAR_NET" --ip "$2" --cap-add NET_ADMIN \
        --device /dev/net/tun "$CLIENT_IMAGE" sleep 3600 >/dev/null || return 1
    "$ENGINE" exec "$name" apk add --no-cache --quiet openconnect openssl curl iproute2
}

# attach_far <server> <address> attaches a running server to FAR_NET at the
# address.
attach_far() {
    "$ENGINE" network connect --ip "$2" "$FAR_NET" "$SMOKE_ID-$1"
}

# pin_of <server> <client> prints the server key's pin-sha256 value, computed
# by the client with openssl from the server's certificate.
pin_of() {
    "$ENGINE" exec "$SMOKE_ID-$1" cat /config/certs/server-cert.pem \
        | "$ENGINE" exec -i "$SMOKE_ID-$2" sh -c \
            'openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64'
}

# Prints a server container's address on the smoke network, or on ON_NET when
# that is set. Clients connect by address, so the checks do not depend on the
# engine's container DNS.
server_ip() {
    "$ENGINE" inspect -f "{{(index .NetworkSettings.Networks \"${ON_NET:-$SMOKE_NET}\").IPAddress}}" "$SMOKE_ID-$1"
}

# connect <client> <server> [<url suffix> [<totp secret> [<user> [<password>]]]]
# starts openconnect in the client with the server's key pin, and prints the
# tunnel's IPv4 address once tun0 has one. With a secret, in hex or as
# "--base32 <key>", the client computes the current code with oathtool and
# sends it after the password. openconnect runs as a detached exec writing
# /tmp/openconnect.log, which is printed on failure. The client dials VIA
# when it is set, such as a load balancer in front of the server, and the
# tunnel's address must match ADDRESS_RE when it is set, else the pool's.
# With CLIENT_CERT set, the client presents CLIENT_CERT-cert.pem and its key
# CLIENT_CERT-key.pem; CLIENT_OPTIONS adds openconnect options as they stand.
# With COOKIE set, the client presents that session cookie, as a finished
# browser sign-in returns it, instead of a password.
connect() {
    local client=$1 server=$2 suffix=${3:-} secret=${4:-} user=${5:-$SMOKE_USER} pass=${6:-$SMOKE_PASS}
    local pin ip i line addr input pattern=${ADDRESS_RE:-$VPN_ADDRESS_RE} cert=""
    local sign_in="--passwd-on-stdin --user='$user'"
    pin=$(pin_of "$server" "$client")
    ip=${VIA:-$(server_ip "$server")}
    input="printf '%s\n' '$pass'"
    if [[ -n $secret ]]; then
        input="printf '%s\n%s\n' '$pass' \"\$(oathtool --totp $secret)\""
    fi
    if [[ -n ${COOKIE:-} ]]; then
        input="printf '%s\n' '$COOKIE'"
        sign_in=--cookie-on-stdin
    fi
    if [[ -n ${CLIENT_CERT:-} ]]; then
        cert="--certificate='$CLIENT_CERT-cert.pem' --sslkey='$CLIENT_CERT-key.pem'"
    fi
    "$ENGINE" exec -d "$SMOKE_ID-$client" sh -c "$input | openconnect $sign_in \
        --servercert='pin-sha256:$pin' --interface=tun0 $cert ${CLIENT_OPTIONS:-} \
        'https://$ip:4443/$suffix' >/tmp/openconnect.log 2>&1" >/dev/null
    for i in $(seq 1 30); do
        if line=$(client_exec "$client" ip -4 -o addr show dev tun0 2>/dev/null) && [[ -n $line ]]; then
            read -r _ _ _ addr _ <<<"$line"
            addr=${addr%/*}
            if [[ $addr =~ $pattern ]]; then
                printf '%s\n' "$addr"
                return 0
            fi
        fi
        if ! client_exec "$client" pgrep -x openconnect >/dev/null 2>&1 && ((i > 2)); then
            break
        fi
        sleep 1
    done
    printf 'no tunnel to %s (%s) after %s s. openconnect log:\n' "$server" "$ip" "$i"
    client_exec "$client" cat /tmp/openconnect.log 2>&1
    return 1
}

# connect_expecting <pattern> <client> <server> connects the client to the
# server as connect does, waiting for a tunnel address that matches the
# pattern, such as one from a group's own pool.
connect_expecting() {
    local ADDRESS_RE=$1
    shift
    connect "$@"
}

# connect_with_cert <prefix> <client> <server> [...] connects as connect does,
# presenting the client's <prefix>-cert.pem and <prefix>-key.pem.
connect_with_cert() {
    local CLIENT_CERT=$1
    shift
    connect "$@"
}

# connect_with_options <options> <client> <server> [...] connects as connect
# does, with more openconnect options, such as a key file and its passphrase.
connect_with_options() {
    local CLIENT_OPTIONS=$1
    shift
    connect "$@"
}

# connect_with_cookie <cookie> <client> <server> [...] connects as connect
# does, presenting the session cookie instead of a password.
connect_with_cookie() {
    local COOKIE=$1
    shift
    connect "$@"
}

# issue_client_cert <server> <client> <user> <prefix> issues a certificate for
# the user from the server's client CA with certtool in the server, keeps it
# as the server's /tmp/<user>-cert.pem, and copies it and its key into the
# client as <prefix>-cert.pem and <prefix>-key.pem.
issue_client_cert() {
    local server=$1 client=$2 user=$3 prefix=$4 part
    server_exec "$server" sh -c '
        set -e
        certtool --generate-privkey --key-type=ecdsa --curve=secp256r1 --outfile "/tmp/$0-key.pem" 2>/dev/null
        printf "uid = \"%s\"\ncn = \"%s\"\nexpiration_days = 1\nsigning_key\ntls_www_client\n" "$0" "$0" >"/tmp/$0.tmpl"
        certtool --generate-certificate --load-privkey "/tmp/$0-key.pem" \
            --load-ca-certificate /config/certs/client-ca.pem \
            --load-ca-privkey /config/certs/client-ca-key.pem \
            --template "/tmp/$0.tmpl" --outfile "/tmp/$0-cert.pem" >/dev/null 2>&1' "$user" || return 1
    for part in cert key; do
        server_exec "$server" cat "/tmp/$user-$part.pem" |
            "$ENGINE" exec -i "$SMOKE_ID-$client" sh -c "cat > '$prefix-$part.pem'" || return 1
    done
}

# revoke_client_cert <server> <user> revokes the certificate issue_client_cert
# last made for the user, writes the revocation list again and has ocserv
# load it.
revoke_client_cert() {
    server_exec "$1" sh -c 'cp "/tmp/$0-cert.pem" "/config/certs/client-revoked/$0.pem" &&
        /usr/local/libexec/ocserv-docker/client-crl /config/certs && occtl reload' "$2"
}

# connect_via <address> <client> <server> connects the client to the server
# through the address, as connect does.
connect_via() {
    local VIA=$1
    shift
    connect "$@"
}

# Ends the client's session and waits up to 20 s for tun0 to go away.
disconnect() {
    client_exec "$1" sh -c '
        pkill -x openconnect
        i=0
        while [ -e /sys/class/net/tun0 ] && [ "$i" -lt 20 ]; do sleep 1; i=$((i + 1)); done
        [ ! -e /sys/class/net/tun0 ]'
}

# guess_until_banned <client> <server> signs in from the client with wrong
# passwords, up to 10 times, until the server's ban list holds the client's
# address. Each sign-in gives a wrong password at all three of ocserv's
# prompts, so ocserv refuses it and logs the refusal; a client that gives up
# after one wrong password adds ban points but leaves no line in the log.
guess_until_banned() {
    local client=$1 server=$2 pin ip address i bans
    pin=$(pin_of "$server" "$client")
    ip=$(server_ip "$server")
    address=$(server_ip "$client")
    for i in $(seq 1 10); do
        if client_exec "$client" sh -c "printf '%s\n' wrong-1 wrong-2 wrong-3 | timeout 20 openconnect \
            --passwd-on-stdin --user='$SMOKE_USER' --servercert='pin-sha256:$pin' \
            'https://$ip:4443/' >/dev/null 2>&1"; then
            printf 'a wrong password connected on attempt %s\n' "$i"
            return 1
        fi
        bans=$(server_exec "$server" occtl --json show ip bans 2>&1)
        if [[ $bans == *"\"$address\""* ]]; then
            return 0
        fi
    done
    printf 'no ban for %s after %s wrong passwords; occtl lists:\n%s\n' "$address" "$i" "$bans"
    return 1
}

# dtls_cipher <server> <vpn address> prints the DTLS cipher occtl reports for
# the session with that address, which is "(no-dtls)" while it has none.
dtls_cipher() {
    local vpn_ip cipher
    while read -r _ _ _ _ vpn_ip _ _ cipher _; do
        if [[ $vpn_ip == "$2" ]]; then
            printf '%s\n' "$cipher"
            return 0
        fi
    done < <(server_exec "$1" occtl show users 2>&1)
    printf 'no session with VPN address %s\n' "$2"
    return 1
}

# has_dtls <server> <vpn address> waits up to 20 s for the session to report
# a DTLS cipher, and prints it.
has_dtls() {
    local i cipher=""
    for i in $(seq 1 20); do
        if cipher=$(dtls_cipher "$1" "$2") && [[ $cipher != "(no-dtls)" ]]; then
            printf '%s\n' "$cipher"
            return 0
        fi
        sleep 1
    done
    printf 'no DTLS cipher after 20 s (last: %s)\n' "$cipher"
    server_exec "$1" occtl show users 2>&1
    return 1
}

# Prints how many lines of the text equal the wanted line.
count_lines() {
    local line n=0
    while IFS= read -r line; do
        [[ $line == "$2" ]] && n=$((n + 1))
    done <<<"$1"
    printf '%s\n' "$n"
}

# print_sample <title> <command>... prints the command's output, each line
# marked, for copying real output into the documentation.
print_sample() {
    local title=$1 line
    shift
    printf 'sample> %s\n' "$title"
    while IFS= read -r line; do
        printf 'sample| %s\n' "$line"
    done < <("$@" 2>&1)
}

route_dev() {
    local client=$1 family=$2 address=$3
    client_exec "$client" ip "$family" route get "$address" 2>&1
}

# holds_address <text> <address> passes when the text holds the address as a
# whole, not as the start of a longer one.
holds_address() {
    local whole="(^|[^0-9.])${2//./\\.}([^0-9]|$)"
    [[ $1 =~ $whole ]] || {
        printf 'no address %s in: %s\n' "$2" "$1"
        return 1
    }
}

smoke_tunnel() {
    local addr1 addr2 addr3 out
    start_server main
    check "server: starts with the hardened flags" wait_ready main
    check "server: ocpasswd adds a user from standard input" add_user main
    out=$(server_logs main)
    check "server: IPv6 leak protection on" contains "$out" "IPv6 on (fd3e:7a0c:5b19::/48)"
    check "server: nftables firewall" contains "$out" "firewall: nftables"
    out=$(server_exec main nft list table inet vpn_gateway 2>&1)
    check "server: forward policy drop loaded" contains "$out" "policy drop"
    out=$(server_exec main ocpanel check-config 2>&1)
    check "panel: passkeys bind to the server name" contains "$out" \
        "passkeys: available, bound to $SMOKE_ID-main"
    check_fails "panel: off by default, no ocpanel process" server_exec main pgrep -x ocpanel
    out=$(server_exec main cat /usr/local/lib/ocserv-docker/settings.sh 2>&1)
    out=${out#*"readonly PANEL_SETTINGS='"}
    check "panel: its Settings page changes the entrypoint's panel settings" same_lines \
        "$(server_exec main ocpanel panel-settings 2>&1)" "$(awk 'NF {print $1}' <<<"${out%%\'*}")"
    out=$(<"$REPO/patches/ocserv-session-auth-method.patch")
    out=${out#*'auth_method_name(unsigned int type)'}
    check "panel: it names each sign-in method ocserv's patch reports" same_lines \
        "$(server_exec main ocpanel sign-in-methods 2>&1)" \
        "$(grep -o '"[^"]*"' <<<"${out%%$'\n+}'*}" | tr -d '"' | grep -v -x unknown)"

    start_client c1
    start_client c2
    if addr1=$(connect c1 main); then
        pass "client: connects with a key pin"
    else
        fail "client: connects with a key pin" "$addr1$(printf '\n')$(server_logs main)"
        return 1
    fi
    check "client: VPN address from the pool" matches "$addr1" "$VPN_ADDRESS_RE"
    check "server: logs the key pin the client computes" contains "$(server_logs main)" \
        "server key pin for clients: pin-sha256:$(pin_of main c1)"
    out=$(client_exec c1 ip -6 -o addr show dev tun0 2>&1)
    check "client: IPv6 tunnel address" contains "$out" "fd3e:7a0c:5b19:"
    check "client: IPv4 internet routed into the tunnel" contains "$(route_dev c1 -4 1.1.1.1)" "dev tun0"
    check "client: IPv6 internet routed into the tunnel" contains "$(route_dev c1 -6 2606:4700:4700::1111)" "dev tun0"
    check "client: server tunnel address replies to ping" client_exec c1 ping -c 2 -W 3 192.168.255.1
    out=$(server_exec main occtl show user "$SMOKE_USER" 2>&1)
    check "server: pushes Quad9 DNS" contains "$out" "9.9.9.9"
    check "server: logs the connection" contains "$(server_logs main)" "user $SMOKE_USER connected"
    if [[ ${SMOKE_INTERNET:-1} == 1 ]]; then
        check "client: HTTPS through the tunnel" client_exec c1 curl -fsS -m 20 -o /dev/null https://1.1.1.1/
        check "client: DNS through the tunnel" client_exec c1 nslookup example.com 9.9.9.9
    fi
    note "OpenSSL-built client's DTLS cipher: $(dtls_cipher main "$addr1" 2>&1)"

    if addr2=$(connect c2 main); then
        pass "client: second session for the same user"
    else
        fail "client: second session for the same user" "$addr2"
        return 1
    fi
    check "client: second session's VPN address from the pool" matches "$addr2" "$VPN_ADDRESS_RE"
    check "isolation: control, second client reaches the server" client_exec c2 ping -c 2 -W 3 192.168.255.1
    if [[ $addr1 =~ $VPN_ADDRESS_RE && $addr1 != "$addr2" ]]; then
        check_fails "isolation: second client cannot reach the first" client_exec c2 ping -c 2 -W 3 "$addr1"
    else
        fail "isolation: second client cannot reach the first" "no distinct VPN address to probe: '$addr1' and '$addr2'"
    fi

    start_client c3 debian
    if addr3=$(connect c3 main); then
        pass "client: GnuTLS-built openconnect connects"
        check "client: GnuTLS-built openconnect gets the UDP channel" has_dtls main "$addr3"
    else
        fail "client: GnuTLS-built openconnect connects" "$addr3"
    fi
    check "server: every worker sets up its signal stack" lacks "$(server_logs main)" "sigaltstack"
    check_fails "server: the image holds no package manager" server_exec main sh -c 'command -v apk'
    # IMAGE_OIDC=true names the image built with single sign-on, which keeps
    # OpenSSL's libraries for cjose and libcurl.
    out=$(server_exec main ocserv --version 2>&1)
    if [[ ${IMAGE_OIDC:-false} == true ]]; then
        check "server: ocserv is built with single sign-on" contains "$out" "oidc_auth"
    else
        check "server: ocserv is built without single sign-on" lacks "$out" "oidc_auth"
        check_fails "server: the image holds no OpenSSL" server_exec main sh -c \
            'test -e /usr/lib/libssl.so.3 || test -e /usr/lib/libcrypto.so.3'
    fi

    if [[ ${SMOKE_SAMPLES:-0} == 1 ]]; then
        print_sample "server log" server_logs main
        print_sample "occtl show status" server_exec main occtl show status
        print_sample "occtl show users" server_exec main occtl show users
        print_sample "occtl show user" server_exec main occtl show user "$SMOKE_USER"
        print_sample "occtl --json show users" server_exec main occtl --json show users
        print_sample "occtl show ip bans" server_exec main occtl show ip bans
    fi

    disconnect c3 >/dev/null 2>&1
    disconnect c2 >/dev/null
    sleep 2
    check "server: logs the disconnection" contains "$(server_logs main)" "user $SMOKE_USER disconnected after"
    disconnect c1 >/dev/null

    local before after
    before=$(server_exec main sha256sum /config/certs/server-cert.pem)
    "$ENGINE" restart "$SMOKE_ID-main" >/dev/null
    check "restart: server comes back" wait_ready main
    after=$(server_exec main sha256sum /config/certs/server-cert.pem)
    check "restart: certificate kept" test "$before" == "$after"
    out=$(server_exec main nft list tables 2>&1)
    check "restart: firewall table loaded once" test "$(count_lines "$out" "table inet vpn_gateway")" == 1

    # renew_daily, which the entrypoint runs once a day, here runs at once
    # over a marker that says the certificate expires tomorrow.
    local pin
    pin=$(pin_of main c1)
    before=$(server_exec main sha256sum /config/certs/server-cert.pem)
    out=$(server_exec main bash -c '
        for module in common settings certs; do
            source "/usr/local/lib/ocserv-docker/$module.sh"
        done
        load_settings
        marker=$CONFIG_DIR/certs/.generated
        awk -v soon="$(($(date +%s) + 86400))" "/^expires=/ { print \"expires=\" soon; next } { print }" \
            "$marker" >"$marker.next" && mv "$marker.next" "$marker" && renew_daily' 2>&1)
    after=$(server_exec main sha256sum /config/certs/server-cert.pem)
    check "renewal: a day's check reissues the certificate it issued near expiry" test "$before" != "$after"
    check "renewal: the reissued certificate keeps the key pin" test "$(pin_of main c1)" == "$pin"
    check "renewal: the reissue is logged" contains "$out" \
        "reissued the self-signed server certificate because it expires within 30 days"
    stop_server main
}

smoke_split() {
    local out pin ip line cookie=
    start_server split TUNNEL_MODE=split-include TUNNEL_ROUTES=10.99.0.0/16 \
        'PROXY_PAC_URL=http://proxy.example.com/%{U}.pac' \
        'BACKUP_SERVERS=backup.example.net[Backup office]'
    check "split: server starts" wait_ready split || return 1
    check "split: user added" add_user split
    if out=$(CLIENT_OPTIONS=-v connect c1 split); then
        pass "split: client connects"
    else
        fail "split: client connects" "$out"
        return 1
    fi
    out=$(client_exec c1 cat /tmp/openconnect.log 2>&1)
    check "split: the client gets the proxy auto-config URL with its user's name" contains "$out" \
        "X-CSTP-MSIE-Proxy-Pac-URL: http://proxy.example.com/$SMOKE_USER.pac"
    check "split: listed route goes into the tunnel" contains "$(route_dev c1 -4 10.99.1.1)" "dev tun0"
    check "split: DNS servers go into the tunnel" contains "$(route_dev c1 -4 9.9.9.9)" "dev tun0"
    check "split: other traffic stays outside" lacks "$(route_dev c1 -4 203.0.113.1)" "dev tun0"
    disconnect c1 >/dev/null
    # ocserv serves the AnyConnect profile to signed-in clients only, from
    # the file the image writes for BACKUP_SERVERS.
    pin=$(pin_of split c1)
    ip=$(server_ip split)
    out=$(client_exec c1 sh -c "printf '%s\n' '$SMOKE_PASS' | timeout 20 openconnect --authenticate \
        --passwd-on-stdin --user='$SMOKE_USER' --servercert='pin-sha256:$pin' 'https://$ip:4443/' \
        2>&1")
    while IFS= read -r line; do
        if [[ $line =~ ^COOKIE=\'?([^\']+)\'?$ ]]; then
            cookie=${BASH_REMATCH[1]}
        fi
    done <<<"$out"
    # openconnect built with HPKE prints its reconnect key ahead of the
    # session cookie, as "openconnect_strapkey=...; webvpn=...", and ocserv
    # reads the webvpn value alone.
    if [[ $cookie == *"webvpn="* ]]; then
        cookie=${cookie##*webvpn=}
        cookie=${cookie%%;*}
    fi
    if [[ -z $cookie ]]; then
        fail "split: a signed-in client gets the profile listing the backup server" \
            "openconnect --authenticate printed no cookie: $out"
    else
        out=$(client_exec c1 curl -sS -k --pinnedpubkey "sha256//$pin" --cookie "webvpn=$cookie" \
            -w '\nHTTP %{http_code}' "https://$ip:4443/profiles/servers.xml" 2>&1)
        if [[ $out == *"<HostName>Backup office</HostName>"* ]]; then
            pass "split: a signed-in client gets the profile listing the backup server"
        else
            fail "split: a signed-in client gets the profile listing the backup server" \
                "$out$(printf '\ncookie of %s characters; the server log ends:\n' "${#cookie}")$(server_logs split | tail -n 30)"
        fi
    fi
    out=$(client_exec c1 curl -s -k --pinnedpubkey "sha256//$pin" \
        "https://$ip:4443/profiles/servers.xml" 2>&1)
    check "split: the profile is not served without a session" lacks "$out" "<HostName>"
    stop_server split
    split_restriction splitrr nftables
}

# split_restriction <server> <firewall> starts <server> in split-tunnel mode
# on the firewall named, nftables or iptables, which restricts clients to
# their routes by default, with a far web host's address among the routes.
# A client connects, which puts its rules in the firewall and still runs the
# session hook, and reaches the far host through the tunnel. What it sends
# through the tunnel to an address outside its routes, which no host holds,
# the server rejects: the client sees a refused connection, where a forward
# would have ended unreachable. The disconnect takes the rules out.
split_restriction() {
    local out server=$1 firewall=$2 label="split restriction ($2)" mark=VPN_RR_vpns
    local far_ip=203.0.113.40 outside=203.0.113.41 server_far=203.0.113.16
    local -a rules=(iptables-legacy -w -S)
    if [[ $firewall == nftables ]]; then
        rules=(nft list tables)
        mark=ocserv_vpns
    fi
    check "$label: the far web host starts" start_far_client "$server-far" "$far_ip" || return 1
    "$ENGINE" exec -d "$SMOKE_ID-$server-far" sh -c 'while true; do
        printf "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nfar page\n" | nc -l -p 80
        done'
    start_server "$server" "FIREWALL_BACKEND=$firewall" TUNNEL_MODE=split-include \
        "TUNNEL_ROUTES=10.99.0.0/16,$far_ip/32"
    check "$label: server starts" wait_ready "$server" || return 1
    check "$label: the server joins the far network" attach_far "$server" "$server_far" || return 1
    check "$label: a connect hook logs how each session signs in" log_sign_ins "$server"
    check "$label: user added" add_user "$server"
    if out=$(connect c1 "$server"); then
        pass "$label: a client restricted to its routes connects"
    else
        fail "$label: a client restricted to its routes connects" \
            "$out$(printf '\nthe server log ends:\n')$(server_logs "$server" | tail -n 30)"
        return 1
    fi
    check "$label: the session hook runs behind the restriction" \
        within 10 logged "$server" "hook: $SMOKE_USER signed in by"
    out=$(server_exec "$server" "${rules[@]}" 2>&1)
    check "$label: the client's rules are in the firewall" contains "$out" "$mark"
    out=$(client_exec c1 curl -sS -m 20 "http://$far_ip/" 2>&1)
    check "$label: the client reaches its route through the tunnel" contains "$out" "far page"
    check "$label: the client sends an address outside its routes into the tunnel" \
        client_exec c1 ip route add "$outside/32" dev tun0
    out=$(client_exec c1 curl -sS -v -m 20 "http://$outside/" 2>&1)
    check "$label: the server rejects what the client sends outside its routes" \
        contains "$out" "Connection refused"
    disconnect c1 >/dev/null 2>&1
    check "$label: the disconnect takes the client's rules out" within 10 server_exec "$server" \
        sh -c 'listed=$("$@") && ! printf "%s\n" "$listed" | grep -F -e "$0"' "$mark" "${rules[@]}"
    stop_server "$server"
    "$ENGINE" rm -f "$SMOKE_ID-$server-far" >/dev/null 2>&1
    "$ENGINE" network inspect "$FAR_NET" >/dev/null 2>&1 && "$ENGINE" network rm "$FAR_NET" >/dev/null 2>&1
    return 0
}

smoke_camouflage() {
    local code out
    start_server hidden CAMOUFLAGE_SECRET=smokesecret
    check "camouflage: server starts" wait_ready hidden || return 1
    check "camouflage: user added" add_user hidden
    code=$(client_exec c1 curl -sk -o /dev/null -w '%{http_code}' "https://$(server_ip hidden):4443/" 2>&1)
    check "camouflage: returns 404 without the secret" test "$code" == 404
    out=$(client_exec c1 curl -sk -D - -o /dev/null "https://$(server_ip hidden):4443/" 2>&1)
    check "camouflage: the 404 names its content type" contains "$out" "Content-Type: text/html; charset=utf-8"
    check "camouflage: the 404 sends strict transport security" contains "$out" \
        "Strict-Transport-Security: max-age=31536000"
    check "camouflage: the 404 sends the resource policy" contains "$out" "Cross-Origin-Resource-Policy: same-origin"
    if out=$(connect c1 hidden "?smokesecret"); then
        pass "camouflage: client with the secret connects"
    else
        fail "camouflage: client with the secret connects" "$out"
    fi
    disconnect c1 >/dev/null
    stop_server hidden
}

# seed_volume <name> copies the files in the seed folder into the server's
# config volume.
seed_volume() {
    local volume=$SMOKE_ID-$1-config
    "$ENGINE" volume create "$volume" >/dev/null
    "$ENGINE" run --rm -v "$volume:/config" -v "$T/seed:/seed:ro" "$CLIENT_IMAGE" \
        sh -c 'cp /seed/* /config/' >/dev/null
}

smoke_upgrades() {
    local out
    mkdir -p "$T/seed"
    cp "$FIXTURES/ocserv.conf" "$FIXTURES/connect.sh" "$FIXTURES/disconnect.sh" "$T/seed/"
    printf '%s\n' 'dns = 8.8.8.8' 'dns = 8.8.4.4' >>"$T/seed/ocserv.conf"
    seed_volume stock
    start_server stock
    check "upgrade: stock 1.x config starts" wait_ready stock
    out=$(server_exec stock ls /config 2>&1)
    check "upgrade: stock ocserv.conf renamed" contains "$out" "ocserv.conf.legacy"
    check "upgrade: stock connect.sh renamed" contains "$out" "connect.sh.legacy"
    check "upgrade: environment configuration in use" contains "$(server_logs stock)" "configuration: /run/ocserv/ocserv.conf"
    stop_server stock

    rm -f -- "$T/seed/"*
    replace_line "$FIXTURES/ocserv.conf" "$T/seed/ocserv.conf" "max-clients = 0" "max-clients = 7"
    cp "$FIXTURES/connect.sh" "$FIXTURES/disconnect.sh" "$T/seed/"
    seed_volume edited
    start_server edited
    check "upgrade: hand-edited 1.x config starts" wait_ready edited
    out=$(server_logs edited)
    check "upgrade: hand-edited config used as it stands" contains "$out" "configuration: /config/ocserv.conf"
    check "upgrade: hand-edited config warned about" contains "$out" "edited by hand"
    stop_server edited

    start_server power POWER_USER=true
    check "upgrade: POWER_USER without a config starts" wait_ready power
    out=$(server_exec power head -n 1 /config/ocserv.conf 2>&1)
    check "upgrade: POWER_USER config written once" contains "$out" "POWER_USER=true"
    stop_server power
}

smoke_otp() {
    local out secret=3132333435363738393031323334353637383930
    mkdir -p "$T/seed"
    rm -f -- "$T/seed/"*
    printf 'HOTP/T30 %s - %s\n' "$SMOKE_USER" "$secret" >"$T/seed/users.oath"
    seed_volume otp
    start_server otp
    check "otp: server starts" wait_ready otp || return 1
    check "otp: user added" add_user otp
    out=$(server_exec otp cat /run/ocserv/ocserv.conf 2>&1)
    check "otp: one-time-password file in the login" contains "$out" "otp=/config/users.oath"
    check_fails "otp: a code from the wrong secret is refused" connect c1 otp "" 00112233445566778899aabbccddeeff00112233
    check "otp: the refusal came from the code check" contains "$(server_logs otp)" "OTP auth failed for '$SMOKE_USER'"
    disconnect c1 >/dev/null 2>&1
    if out=$(connect c1 otp "" "$secret"); then
        pass "otp: password and code accepted"
        disconnect c1 >/dev/null
    else
        fail "otp: password and code accepted" "$out"
    fi
    stop_server otp
}

# The panel while ocserv asks every user for a code: a user added there gets
# an authenticator key on the onboarding kit and connects with the password
# and a code from it, and resetting the key in the panel makes the old key
# fail and the new one work. The panel changes the one-time password file the
# way liboath does, so the file ocserv rewrites after each sign-in stays whole.
smoke_panel_codes() {
    local out i once csrf generated key old_key ip admitted base=https://$SMOKE_ID-codes:8443
    local new_password=smoke-codes-password-1 secret=3132333435363738393031323334353637383930
    admitted=$(server_ip c1)
    mkdir -p "$T/seed"
    rm -f -- "$T/seed/"*
    printf 'HOTP/T30 %s - %s\n' "$SMOKE_USER" "$secret" >"$T/seed/users.oath"
    seed_volume codes
    start_server codes PANEL_ENABLED=true "PANEL_LAN_NETWORKS=$admitted/32"
    check "codes: server starts with the panel on" wait_ready codes || return 1
    for i in $(seq 1 20); do
        out=$(server_logs codes)
        [[ $out == *"panel: serving https on port 8443"* ]] && break
        sleep 1
    done
    once=${out##*one-time password: }
    once=${once%% *}
    ip=$(server_ip codes)
    local -a web=(client_exec c1 curl -sS -m 20 --cacert /tmp/codes-ca.pem
        --resolve "$SMOKE_ID-codes:8443:$ip" -b /tmp/codes.jar -c /tmp/codes.jar)
    server_exec codes cat /config/certs/ca.pem | "$ENGINE" exec -i "$SMOKE_ID-c1" sh -c 'cat > /tmp/codes-ca.pem'
    client_exec c1 cp /dev/null /tmp/codes.jar
    "${web[@]}" -o /dev/null -H "Origin: $base" --data-urlencode name=admin \
        --data-urlencode "password=$once" "$base/login" >/dev/null 2>&1
    out=$("${web[@]}" "$base/password" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    "${web[@]}" -o /dev/null -H "Origin: $base" --data-urlencode "csrf=$csrf" \
        --data-urlencode "current=$once" --data-urlencode "new=$new_password" \
        --data-urlencode "repeat=$new_password" "$base/password" >/dev/null 2>&1
    out=$("${web[@]}" "$base/users" 2>&1)
    check "codes: the VPN users page says new users get a key" contains "$out" \
        "The new user also gets an authenticator key."
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -H "Origin: $base" --data-urlencode "csrf=$csrf" --data-urlencode change=add \
        --data-urlencode name=kit-user --data-urlencode password_choice=generate \
        --data-urlencode groups= "$base/users/change" 2>&1)
    check "codes: the kit gives a new user an authenticator key" contains "$out" "Or type this key"
    generated=${out#*id=\"kit-password\">}
    generated=${generated%%<*}
    key=${out#*class=\"mono key-text\">}
    key=${key%%<*}
    key=${key// /}
    if out=$(connect c1 codes "" "--base32 $key" kit-user "$generated"); then
        pass "codes: the new user connects with the password and a code from the kit's key"
    else
        fail "codes: the new user connects with the password and a code from the kit's key" "$out"
    fi
    disconnect c1 >/dev/null 2>&1
    out=$("${web[@]}" -H "Origin: $base" --data-urlencode "csrf=$csrf" --data-urlencode change=reset_otp \
        --data-urlencode name=kit-user "$base/users/change" 2>&1)
    old_key=$key
    key=${out#*class=\"mono key-text\">}
    key=${key%%<*}
    key=${key// /}
    check "codes: resetting the authenticator gives a new key" test "$key" != "$old_key"
    check_fails "codes: the replaced key is refused" connect c1 codes "" "--base32 $old_key" kit-user "$generated"
    disconnect c1 >/dev/null 2>&1
    if out=$(connect c1 codes "" "--base32 $key" kit-user "$generated"); then
        pass "codes: the new key connects"
    else
        fail "codes: the new key connects" "$out"
    fi
    disconnect c1 >/dev/null 2>&1
    out=$(server_exec codes sh -c 'stat -c "%a" /config/users.oath; cat /config/users.oath; ls -A /config' 2>&1)
    check "codes: the one-time password file stays private" matches "$out" '^600'
    check "codes: the file keeps the other user's secret" contains "$out" "HOTP/T30 $SMOKE_USER - $secret"
    check "codes: no lock or half-written copy is left" lacks "$out" "users.oath."
    out=$(server_exec codes cat /config/panel/audit.log 2>&1)
    check "codes: audit log records the new key" contains "$out" "gave kit-user a new authenticator key"
    stop_server codes
}

# panel_json <server> <client> <path> prints the panel's answer to the
# signed-in client's request for <path>, with the client's cookie jar and CA
# from panel_sign_in.
panel_json() {
    client_exec "$2" curl -sS -m 20 --cacert "/tmp/$1-ca.pem" \
        --resolve "$SMOKE_ID-$1:8443:$(server_ip "$1")" -b "/tmp/$1.jar" \
        "https://$SMOKE_ID-$1:8443$3"
}

# panel_json_holds <server> <client> <path> <text> passes when the panel's
# answer for <path> holds <text>, and else prints the answer.
panel_json_holds() {
    local out
    out=$(panel_json "$1" "$2" "$3" 2>&1)
    [[ $out == *"$4"* ]] && return 0
    printf '%s\n' "$out"
    return 1
}

# The panel across a restart: the dashboard's first sample and a Live event
# from before the container stops are there after it starts again, the
# helper says it saved them as the container stopped and how many it kept at
# the start, and the saved file is root's alone.
smoke_panel_restart() {
    local out admin first event password=smoke-restart-password-1
    admin=$(server_ip c1)
    start_server prestart PANEL_ENABLED=true "PANEL_LAN_NETWORKS=$admin/32" PANEL_SAMPLE_SECONDS=2
    check "panel restart: server starts with the panel on" wait_ready prestart || return 1
    check "panel restart: user added" add_user prestart
    check "panel restart: the panel serves" within 30 logged prestart "panel: serving https on port 8443" ||
        return 1
    check "panel restart: the first owner sets a password" panel_sign_in prestart c1 "$password" || return 1
    if out=$(connect c2 prestart); then
        pass "panel restart: a client connects"
    else
        fail "panel restart: a client connects" "$out"
        return 1
    fi
    disconnect c2 >/dev/null 2>&1
    check "panel restart: Live events shows the connection" within 30 \
        panel_json_holds prestart c1 /api/events '"kind":"connection"' || return 1
    out=$(panel_json prestart c1 /api/events 2>&1)
    event=$(grep -o '"number":[0-9]*,"kind":"connection"' <<<"$out" | head -n 1)
    out=$(panel_json prestart c1 /api/history 2>&1)
    first=$(grep -o '"time":\[[0-9]*' <<<"$out")
    if [[ -z $event || -z $first ]]; then
        fail "panel restart: the dashboard has a sample and Live events a connection" "$out"
        return 1
    fi
    "$ENGINE" restart "$SMOKE_ID-prestart" >/dev/null
    check "panel restart: the helper saved the dashboard and Live events as the container stopped" \
        logged prestart "the dashboard and Live events are saved for the next start"
    check "panel restart: server starts again" wait_ready prestart || return 1
    check "panel restart: the start kept them" within 30 \
        logged prestart "Live events from before the last stop"
    check "panel restart: the owner signs in again" panel_sign_in prestart c1 "$password" || return 1
    out=$(panel_json prestart c1 /api/events 2>&1)
    check "panel restart: Live events keeps the connection from before the restart" contains "$out" "$event"
    out=$(panel_json prestart c1 /api/history 2>&1)
    check "panel restart: the dashboard keeps its first sample from before the restart" contains "$out" "$first"
    out=$(server_exec prestart stat -c '%U %a' /config/panel/history.json 2>&1)
    check "panel restart: the saved history is root's alone" test "$out" == "root 600"
    stop_server prestart
}

# The VPN user portal while ocserv asks every user for a code: a user with a
# key signs in with the password and a code and sees how to connect; a user
# without one signs in to a session that can only set up a key, sets one up
# with a code from it, and connects to the VPN with it. Wrong passwords from
# an address lock it out of the portal.
smoke_portal() {
    local out i ip csrf key code base=https://$SMOKE_ID-portal:8444
    local secret=3132333435363738393031323334353637383930
    local new_user=portal-new new_pass=portal-new-password-1 changed_pass=smoke-portal-password-2
    mkdir -p "$T/seed"
    rm -f -- "$T/seed/"*
    printf 'HOTP/T30 %s - %s\n' "$SMOKE_USER" "$secret" >"$T/seed/users.oath"
    seed_volume portal
    start_server portal PANEL_ENABLED=true PANEL_PORTAL_ENABLED=true PANEL_LOGIN_MAX_FAILURES=3
    check "portal: server starts with the portal on" wait_ready portal || return 1
    for i in $(seq 1 20); do
        out=$(server_logs portal)
        [[ $out == *"panel: serving the VPN user portal on port 8444"* ]] && break
        sleep 1
    done
    check "portal: the web process serves the portal" contains "$out" \
        "panel: serving the VPN user portal on port 8444"
    check "portal: user added" add_user portal
    check "portal: ocpasswd stores a SHA-256-crypt hash" contains \
        "$(server_exec portal cat /config/ocpasswd 2>&1)" "$SMOKE_USER:*:\$5\$"
    printf '%s\n' "$new_pass" | "$ENGINE" exec -i "$SMOKE_ID-portal" ocpasswd -c /config/ocpasswd "$new_user"
    ip=$(server_ip portal)
    local -a web=(client_exec c1 curl -sS -m 20 --cacert /tmp/portal-ca.pem
        --resolve "$SMOKE_ID-portal:8444:$ip" -b /tmp/portal.jar -c /tmp/portal.jar)
    server_exec portal cat /config/certs/ca.pem | "$ENGINE" exec -i "$SMOKE_ID-c1" sh -c 'cat > /tmp/portal-ca.pem'
    client_exec c1 cp /dev/null /tmp/portal.jar
    out=$("${web[@]}" "$base/login" 2>&1)
    check "portal: sign-in page served over verified https" contains "$out" \
        "Sign in with your VPN user name and password."
    out=$("${web[@]}" -o /dev/null -w '%{http_code}' -H "Host: elsewhere.example" "$base/login" 2>&1)
    check "portal: another host name refused" test "$out" == 421
    out=$("${web[@]}" -o /dev/null -w '%{http_code}' -H "Origin: https://elsewhere.example" \
        --data-urlencode "name=$SMOKE_USER" --data-urlencode "password=$SMOKE_PASS" "$base/login" 2>&1)
    check "portal: a sign-in posted from another site refused" test "$out" == 403
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "name=$SMOKE_USER" --data-urlencode "password=$SMOKE_PASS" "$base/login" 2>&1)
    check "portal: the password of a user with a key asks for a code" test "$out" == "303 $base/code"
    code=$(client_exec c1 oathtool --totp 00112233445566778899aabbccddeeff00112233)
    out=$("${web[@]}" -H "Origin: $base" --data-urlencode "code=$code" "$base/code" 2>&1)
    check "portal: a wrong code sends the user back to the password" contains "$out" \
        "That code did not sign in. Sign in again with your password."
    "${web[@]}" -o /dev/null -H "Origin: $base" --data-urlencode "name=$SMOKE_USER" \
        --data-urlencode "password=$SMOKE_PASS" "$base/login" >/dev/null 2>&1
    code=$(client_exec c1 oathtool --totp "$secret")
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "code=$code" "$base/code" 2>&1)
    check "portal: the password and a code sign in" test "$out" == "303 $base/"
    out=$("${web[@]}" "$base/" 2>&1)
    check "portal: the home page shows how to connect" contains "$out" "Connect to the VPN"
    check "portal: the home page gives the server key's pin" contains "$out" "pin-sha256:$(pin_of portal c1)"
    out=$("${web[@]}" "$base/account" 2>&1)
    check "portal: the account page offers a password change" contains "$out" "Change password"
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -H "Origin: $base" --data-urlencode "csrf=$csrf" \
        --data-urlencode "current=$SMOKE_PASS" --data-urlencode "new=short-pass" \
        --data-urlencode "repeat=short-pass" "$base/account/password" 2>&1)
    check "portal: a short new password is refused" contains "$out" "at least 12 characters"
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode "current=$SMOKE_PASS" \
        --data-urlencode "new=$changed_pass" --data-urlencode "repeat=$changed_pass" \
        "$base/account/password" 2>&1)
    check "portal: the user changes their password" test "$out" == "303 $base/account?done=password"
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" -d '' "$base/logout" 2>&1)
    check "portal: a sign-out without the session's token is sent to the sign-in page" \
        test "$out" == "303 $base/login"
    out=$("${web[@]}" "$base/account" 2>&1)
    check "portal: which leaves the session open" contains "$out" "Change password"
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" "$base/logout" 2>&1)
    check "portal: sign out" test "$out" == "303 $base/login"
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' "$base/" 2>&1)
    check "portal: signed out, the home page sends to the sign-in page" test "$out" == "303 $base/login"
    out=$("${web[@]}" -H "Origin: $base" --data-urlencode "name=$SMOKE_USER" \
        --data-urlencode "password=$SMOKE_PASS" "$base/login" 2>&1)
    check "portal: the old password no longer signs in" contains "$out" \
        "That user name and password did not sign in."
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "name=$SMOKE_USER" --data-urlencode "password=$changed_pass" "$base/login" 2>&1)
    check "portal: the new password signs in" test "$out" == "303 $base/code"
    out=$(server_exec portal cat /config/panel/audit.log 2>&1)
    check "portal: audit log records the password change" contains "$out" \
        '"action":"portal.password","result":"allowed"'
    check "portal: the new password kept out of the audit log" lacks "$out" "$changed_pass"

    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "name=$new_user" --data-urlencode "password=$new_pass" "$base/login" 2>&1)
    check "portal: a user without a key signs in with the password alone" test "$out" == "303 $base/"
    out=$("${web[@]}" "$base/" 2>&1)
    check "portal: that session offers to set up a key" contains "$out" "Show the QR code"
    check "portal: that session shows no connection details" lacks "$out" "pin-sha256:"
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -H "Origin: $base" --data-urlencode "csrf=$csrf" "$base/key" 2>&1)
    check "portal: a key is issued" contains "$out" "Or type this key"
    key=${out#*class=\"mono key-text\">}
    key=${key%%<*}
    key=${key// /}
    code=$(client_exec c1 oathtool --totp --base32 "$key")
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode "code=$code" "$base/key/confirm" 2>&1)
    check "portal: a code from the new key saves it" test "$out" == "303 $base/?done=key"
    out=$("${web[@]}" "$base/?done=key" 2>&1)
    check "portal: the session then shows how to connect" contains "$out" "Your authenticator app is set up."
    if out=$(connect c1 portal "" "--base32 $key" "$new_user" "$new_pass"); then
        pass "portal: the user connects to the VPN with the key set up in the portal"
    else
        fail "portal: the user connects to the VPN with the key set up in the portal" "$out"
    fi
    disconnect c1 >/dev/null 2>&1
    out=$(server_exec portal sh -c 'stat -c "%a" /config/users.oath; cat /config/users.oath; ls -A /config' 2>&1)
    check "portal: the one-time password file stays private" matches "$out" '^600'
    # liboath rewrites the lines it records a code in with tabs between fields.
    check "portal: the file keeps the other user's key" matches "$out" \
        "HOTP/T30[[:space:]]+${SMOKE_USER}[[:space:]]+-[[:space:]]+$secret"
    check "portal: the file contains the new user's key" matches "$out" \
        "HOTP/T30[[:space:]]+${new_user}[[:space:]]+-[[:space:]]+[0-9a-f]{40}"
    check "portal: no lock or half-written copy is left" lacks "$out" "users.oath."
    out=$(server_exec portal cat /config/panel/audit.log 2>&1)
    check "portal: audit log records the key set up in the portal" contains "$out" \
        '"action":"portal.key.confirm","result":"allowed"'
    check "portal: VPN passwords kept out of the audit log" lacks "$out" "$new_pass"

    # c2 guesses passwords until its address is locked out of the portal.
    local -a other=(client_exec c2 curl -sS -m 20 --cacert /tmp/portal-ca.pem
        --resolve "$SMOKE_ID-portal:8444:$ip" -b /tmp/portal.jar -c /tmp/portal.jar)
    server_exec portal cat /config/certs/ca.pem | "$ENGINE" exec -i "$SMOKE_ID-c2" sh -c 'cat > /tmp/portal-ca.pem'
    client_exec c2 cp /dev/null /tmp/portal.jar
    for i in 1 2 3; do
        "${other[@]}" -o /dev/null -H "Origin: $base" --data-urlencode "name=$new_user" \
            --data-urlencode "password=wrong-$i" "$base/login" >/dev/null 2>&1
    done
    out=$("${other[@]}" -H "Origin: $base" --data-urlencode "name=$new_user" \
        --data-urlencode "password=$new_pass" "$base/login" 2>&1)
    check "portal: wrong passwords lock the portal for a while" contains "$out" "Too many failed sign-ins."
    stop_server portal
}

# Onboarding by email. The owner adds a VPN user with a setup link, which the
# panel emails through a mail server in a container that keeps each message
# it takes as a mail client shows it, decoded. Opening the emailed link shows
# whose it is and leaves it working; Continue uses it, the user chooses a
# password, signs in to the portal and connects to the VPN with it, and the
# used link then fails. A link sent for a new password stops the current one
# at once and ends the user's portal sessions. The audit log, the files under
# /config and the server's log keep neither the tokens nor the password.
smoke_onboarding() {
    local out ip relay mail token second csrf admitted user=onboard-user address=onboard-user@example.com
    local base=https://$SMOKE_ID-onboard:8444 panel=https://$SMOKE_ID-onboard:8443
    local password=smoke-onboard-password-1 chosen=onboard-chosen-password-1
    admitted=$(server_ip c1)
    "$ENGINE" run -d --name "$SMOKE_ID-mail" --network "$SMOKE_NET" "$CLIENT_IMAGE" sleep 3600 \
        >/dev/null || return 1
    check "onboarding: the mail server's tools are installed" \
        client_exec mail apk add --no-cache --quiet python3 || return 1
    printf '%s\n' \
        'import email, email.policy, itertools, socketserver' \
        'numbers = itertools.count(1)' \
        'class Mail(socketserver.StreamRequestHandler):' \
        '    def handle(self):' \
        '        self.wfile.write(b"220 mail.example.com ESMTP\r\n")' \
        '        data = None' \
        '        while True:' \
        '            line = self.rfile.readline()' \
        '            if not line:' \
        '                return' \
        '            if data is not None:' \
        '                if line == b".\r\n":' \
        '                    message = email.message_from_bytes(b"".join(data), policy=email.policy.default)' \
        '                    with open("/tmp/mail-%d.txt" % next(numbers), "w") as kept:' \
        '                        kept.write("From: %s\nTo: %s\nSubject: %s\n\n%s" % (message["From"],' \
        '                            message["To"], message["Subject"], message.get_content()))' \
        '                    data = None' \
        '                    self.wfile.write(b"250 queued\r\n")' \
        '                else:' \
        '                    data.append(line[1:] if line.startswith(b".") else line)' \
        '                continue' \
        '            verb = line[:4].upper()' \
        '            if verb == b"EHLO":' \
        '                self.wfile.write(b"250-mail.example.com\r\n250 8BITMIME\r\n")' \
        '            elif verb == b"DATA":' \
        '                data = []' \
        '                self.wfile.write(b"354 go ahead\r\n")' \
        '            elif verb == b"QUIT":' \
        '                self.wfile.write(b"221 bye\r\n")' \
        '                return' \
        '            else:' \
        '                self.wfile.write(b"250 ok\r\n")' \
        'socketserver.ThreadingTCPServer.allow_reuse_address = True' \
        'socketserver.ThreadingTCPServer(("0.0.0.0", 2525), Mail).serve_forever()' |
        "$ENGINE" exec -i "$SMOKE_ID-mail" sh -c 'cat > /tmp/mail.py' || return 1
    "$ENGINE" exec -d "$SMOKE_ID-mail" sh -c 'python3 /tmp/mail.py >/tmp/mail.log 2>&1'
    check "onboarding: the mail server listens" within 20 client_exec mail sh -c 'netstat -ltn | grep -q ":2525 "' ||
        return 1
    relay=$(server_ip mail)
    start_server onboard PANEL_ENABLED=true PANEL_PORTAL_ENABLED=true "PANEL_LAN_NETWORKS=$admitted/32" \
        "PANEL_SMTP_HOST=$relay" PANEL_SMTP_PORT=2525 PANEL_SMTP_SECURITY=plain PANEL_SMTP_FROM=vpn@example.com
    check "onboarding: server starts with the portal and a mail server" wait_ready onboard || return 1
    check "onboarding: the panel serves" within 30 logged onboard "panel: serving https on port 8443" || return 1
    check "onboarding: the portal serves" within 30 logged onboard \
        "panel: serving the VPN user portal on port 8444" || return 1
    check "onboarding: the owner signs in" panel_sign_in onboard c1 "$password" || return 1
    ip=$(server_ip onboard)
    local -a admin=(client_exec c1 curl -sS -m 20 --cacert /tmp/onboard-ca.pem
        --resolve "$SMOKE_ID-onboard:8443:$ip" -b /tmp/onboard.jar -c /tmp/onboard.jar)
    local -a web=(client_exec c1 curl -sS -m 20 --cacert /tmp/onboard-ca.pem
        --resolve "$SMOKE_ID-onboard:8444:$ip" -b /tmp/onboard-portal.jar -c /tmp/onboard-portal.jar)
    client_exec c1 cp /dev/null /tmp/onboard-portal.jar
    out=$("${admin[@]}" "$panel/users" 2>&1)
    check "onboarding: adding a user offers a setup link" contains "$out" "Email a setup link"
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${admin[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $panel" \
        --data-urlencode "csrf=$csrf" --data-urlencode change=add --data-urlencode "name=$user" \
        --data-urlencode groups= --data-urlencode password_choice=link --data-urlencode "email=$address" \
        "$panel/users/change" 2>&1)
    check "onboarding: the owner adds a user with a setup link" test "$out" == "303 $panel/users?done=link"
    out=$("${admin[@]}" "$panel/users?done=link" 2>&1)
    check "onboarding: the panel says it emailed the link" contains "$out" "Emailed the setup link."
    mail=$(client_exec mail cat /tmp/mail-1.txt 2>&1)
    check "onboarding: the mail server took the email" contains "$mail" "To: $address"
    check "onboarding: it comes from PANEL_SMTP_FROM" contains "$mail" "From: vpn@example.com"
    check "onboarding: its subject says to set up the account" contains "$mail" \
        "Subject: Set up your VPN account"
    check "onboarding: it names the user" contains "$mail" "made you an account with the user name $user."
    check "onboarding: it links the portal's setup page" contains "$mail" "$base/setup/" || return 1
    token=${mail#*"$base/setup/"}
    token=${token%%[[:space:]]*}
    check "onboarding: the link contains a 256-bit token" matches "$token" '^[A-Za-z0-9_-]{43}$' || return 1
    out=$("${web[@]}" "$base/setup/$token" 2>&1)
    check "onboarding: the link opens a page naming the user" contains "$out" "Your user name is $user."
    out=$("${web[@]}" "$base/setup/$token" 2>&1)
    check "onboarding: opening it again leaves it working, as a mail scanner's visit must" \
        contains "$out" "Continue to choose your password."
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "token=$token" "$base/setup" 2>&1)
    check "onboarding: Continue uses the link and opens a session" test "$out" == "303 $base/"
    out=$("${web[@]}" "$base/" 2>&1)
    check "onboarding: the session asks the user to choose a password" contains "$out" "Choose your password"
    check "onboarding: and shows no connection details" lacks "$out" "pin-sha256:"
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -H "Origin: $base" --data-urlencode "csrf=$csrf" --data-urlencode new=short-pass \
        --data-urlencode repeat=short-pass "$base/setup/password" 2>&1)
    check "onboarding: a short password is refused" contains "$out" "must be at least 12 characters long"
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode "new=$chosen" --data-urlencode "repeat=$chosen" \
        "$base/setup/password" 2>&1)
    check "onboarding: the user chooses a password" test "$out" == "303 $base/?done=password"
    out=$("${web[@]}" "$base/?done=password" 2>&1)
    check "onboarding: the portal then says the password is set" contains "$out" "Your password is set."
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    check "onboarding: and shows how to connect, with the server key's pin" contains "$out" \
        "pin-sha256:$(pin_of onboard c1)"
    if out=$(connect c1 onboard "" "" "$user" "$chosen"); then
        pass "onboarding: the user connects to the VPN with the password they chose"
    else
        fail "onboarding: the user connects to the VPN with the password they chose" "$out"
    fi
    disconnect c1 >/dev/null 2>&1
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" "$base/logout" 2>&1)
    check "onboarding: sign out of the portal" test "$out" == "303 $base/login"
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "name=$user" --data-urlencode "password=$chosen" "$base/login" 2>&1)
    check "onboarding: the chosen password signs in to the portal" test "$out" == "303 $base/"
    out=$("${web[@]}" "$base/setup/$token" 2>&1)
    check "onboarding: the used link opens a page saying it does not work" contains "$out" \
        "This link does not work"
    out=$("${web[@]}" -H "Origin: $base" --data-urlencode "token=$token" "$base/setup" 2>&1)
    check "onboarding: and Continue with it is refused" contains "$out" "This link does not work"

    out=$("${admin[@]}" "$panel/users" 2>&1)
    check "onboarding: the user's new password form offers their email" contains "$out" "value=\"$address\""
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${admin[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $panel" \
        --data-urlencode "csrf=$csrf" --data-urlencode change=password --data-urlencode "name=$user" \
        --data-urlencode password_choice=link --data-urlencode "email=$address" "$panel/users/change" 2>&1)
    check "onboarding: the owner emails the user a link for a new password" test "$out" == \
        "303 $panel/users?done=link"
    mail=$(client_exec mail cat /tmp/mail-2.txt 2>&1)
    check "onboarding: that email's subject says to choose a new password" contains "$mail" \
        "Subject: Choose a new VPN password"
    check "onboarding: it says the password stopped" contains "$mail" \
        "stopped the password of your account, $user."
    check "onboarding: it links a setup page" contains "$mail" "$base/setup/" || return 1
    second=${mail#*"$base/setup/"}
    second=${second%%[[:space:]]*}
    check "onboarding: with a new token" test "$second" != "$token"
    check_fails "onboarding: the chosen password stops at once" connect c1 onboard "" "" "$user" "$chosen"
    disconnect c1 >/dev/null 2>&1
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' "$base/" 2>&1)
    check "onboarding: and the user's portal session ends" test "$out" == "303 $base/login"
    out=$("${web[@]}" "$base/setup/$second" 2>&1)
    check "onboarding: the new link opens" contains "$out" "Your user name is $user."

    out=$(server_exec onboard cat /config/panel/audit.log 2>&1)
    check "onboarding: audit log records the emailed link" contains "$out" \
        "emailed the setup link of $user to $address"
    check "onboarding: and its use at the portal" contains "$out" '"action":"portal.setup","result":"allowed"'
    check "onboarding: and the password chosen through it" contains "$out" "password set through the setup link"
    check "onboarding: and the link for a new password" contains "$out" "stopped the password of $user"
    check "onboarding: the chosen password kept out of the audit log" lacks "$out" "$chosen"
    check "onboarding: the tokens kept out of the audit log" lacks "$out" "$token"
    check "onboarding: both of them" lacks "$out" "$second"
    out=$(server_exec onboard sh -c 'grep -rlF -e "$0" -e "$1" /config; echo "grep exit $?"' \
        "$token" "$second" 2>&1)
    check "onboarding: no file under /config contains a token" contains "$out" "grep exit 1"
    out=$(server_logs onboard)
    check "onboarding: nor the server's log" lacks "$out" "$token"
    check "onboarding: either of them" lacks "$out" "$second"
    stop_server onboard
    "$ENGINE" rm -f "$SMOKE_ID-mail" >/dev/null 2>&1
    return 0
}

# tun_gone <client> waits up to 20 s for the client's tunnel to go away.
tun_gone() {
    client_exec "$1" sh -c '
        i=0
        while [ -e /sys/class/net/tun0 ] && [ "$i" -lt 20 ]; do sleep 1; i=$((i + 1)); done
        [ ! -e /sys/class/net/tun0 ]'
}

# The firewall blocklist: an admin blocks a connected client's address on the
# Bans page, its tunnel ends, and the VPN's port and the panel's port refuse
# it; the block survives the container being recreated on its config volume,
# and lifting it lets the client connect again.
smoke_blocklist() {
    local out i once csrf ip admitted blocked base=https://$SMOKE_ID-block:8443
    local new_password=smoke-block-password-1
    admitted=$(server_ip c1)
    blocked=$(server_ip c2)
    start_server block PANEL_ENABLED=true "PANEL_LAN_NETWORKS=$admitted/32" \
        "PANEL_ALLOWED_NETWORKS=$blocked/32"
    check "block: server starts with the panel on" wait_ready block || return 1
    for i in $(seq 1 20); do
        out=$(server_logs block)
        [[ $out == *"panel: serving https on port 8443"* ]] && break
        sleep 1
    done
    check "block: user added" add_user block
    if out=$(connect c2 block); then
        pass "block: c2 connects before the block"
    else
        fail "block: c2 connects before the block" "$out"
    fi
    once=$(server_logs block)
    once=${once##*one-time password: }
    once=${once%% *}
    ip=$(server_ip block)
    local -a web=(client_exec c1 curl -sS -m 20 --cacert /tmp/block-ca.pem
        --resolve "$SMOKE_ID-block:8443:$ip" -b /tmp/block.jar -c /tmp/block.jar)
    server_exec block cat /config/certs/ca.pem | "$ENGINE" exec -i "$SMOKE_ID-c1" sh -c 'cat > /tmp/block-ca.pem'
    client_exec c1 cp /dev/null /tmp/block.jar
    "${web[@]}" -o /dev/null -H "Origin: $base" --data-urlencode name=admin \
        --data-urlencode "password=$once" "$base/login" >/dev/null 2>&1
    out=$("${web[@]}" "$base/password" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    "${web[@]}" -o /dev/null -H "Origin: $base" --data-urlencode "csrf=$csrf" \
        --data-urlencode "current=$once" --data-urlencode "new=$new_password" \
        --data-urlencode "repeat=$new_password" "$base/password" >/dev/null 2>&1
    out=$("${web[@]}" "$base/bans" 2>&1)
    check "block: the Bans page explains automatic blocks" contains "$out" \
        "An address the VPN server bans 3 times within 1 day is blocked at the firewall for 1 day"
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode "network=$admitted" \
        --data-urlencode duration=24 "$base/bans/block" 2>&1)
    check "block: an admin cannot block their own address" test "$out" == "200 "
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode "network=$blocked" \
        --data-urlencode duration=lifted "$base/bans/block" 2>&1)
    check "block: an admin blocks c2 until lifted" test "$out" == "303 $base/bans?done=2"
    check "block: c2's tunnel ends" tun_gone c2
    disconnect c2 >/dev/null 2>&1
    out=$(server_exec block nft list set inet vpn_gateway blocked4 2>&1)
    check "block: the firewall's set contains c2" contains "$out" "$blocked"
    check_fails "block: the VPN refuses c2" connect c2 block
    disconnect c2 >/dev/null 2>&1
    check_fails "block: the panel refuses c2" client_exec c2 curl -sk -m 5 -o /dev/null "https://$ip:8443/login"
    out=$("${web[@]}" "$base/bans" 2>&1)
    check "block: the Bans page lists the block" contains "$out" "$blocked/32"

    stop_server block
    start_server block PANEL_ENABLED=true "PANEL_LAN_NETWORKS=$admitted/32" \
        "PANEL_ALLOWED_NETWORKS=$blocked/32"
    check "block: server starts again on its volume" wait_ready block || return 1
    for i in $(seq 1 20); do
        out=$(server_logs block)
        [[ $out == *"panel: serving https on port 8443"* ]] && break
        sleep 1
    done
    ip=$(server_ip block)
    local -a web=(client_exec c1 curl -sS -m 20 --cacert /tmp/block-ca.pem
        --resolve "$SMOKE_ID-block:8443:$ip" -b /tmp/block.jar -c /tmp/block.jar)
    out=$(server_exec block nft list set inet vpn_gateway blocked4 2>&1)
    check "block: the block survives the container being recreated" contains "$out" "$blocked"
    check_fails "block: the VPN still refuses c2" connect c2 block
    disconnect c2 >/dev/null 2>&1
    client_exec c1 cp /dev/null /tmp/block.jar
    "${web[@]}" -o /dev/null -H "Origin: $base" --data-urlencode name=admin \
        --data-urlencode "password=$new_password" "$base/login" >/dev/null 2>&1
    out=$("${web[@]}" "$base/bans" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode "network=$blocked/32" "$base/bans/unblock" 2>&1)
    check "block: an admin lifts the block" test "$out" == "303 $base/bans?done=3"
    if out=$(connect c2 block); then
        pass "block: c2 connects again once the block is lifted"
    else
        fail "block: c2 connects again once the block is lifted" "$out"
    fi
    disconnect c2 >/dev/null 2>&1
    out=$(server_exec block cat /config/panel/audit.log 2>&1)
    check "block: audit log records the block" contains "$out" "blocked $blocked/32 until lifted"
    check "block: audit log records the lifted block" contains "$out" "lifted the block of $blocked/32"
    stop_server block
}

# start_mock_lapi <decisions> starts a mock of the CrowdSec service the
# bouncer pulls bans from, as the client lapi on the smoke network, on port
# 8080. A startup pull with the bouncer key smoke-bouncer-key gets the list
# of decisions given, and each pull after it /tmp/delta.json once when it is
# there; the machine smoke-vpn signs in with smoke-machine-password, and
# each alert it posts goes on a line of /tmp/alerts.json.
start_mock_lapi() {
    "$ENGINE" run -d --name "$SMOKE_ID-lapi" --network "$SMOKE_NET" "$CLIENT_IMAGE" sleep 3600 \
        >/dev/null || return 1
    check "mock lapi: its tools are installed" \
        client_exec lapi apk add --no-cache --quiet python3 || return 1
    printf '%s\n' \
        'import json, os, http.server' \
        'def read(name, default):' \
        '    try:' \
        '        with open(name) as kept:' \
        '            return json.load(kept)' \
        '    except FileNotFoundError:' \
        '        return default' \
        'class Lapi(http.server.BaseHTTPRequestHandler):' \
        '    def answer(self, code, body):' \
        '        data = json.dumps(body).encode()' \
        '        self.send_response(code)' \
        '        self.send_header("Content-Type", "application/json")' \
        '        self.send_header("Content-Length", str(len(data)))' \
        '        self.end_headers()' \
        '        self.wfile.write(data)' \
        '    def do_GET(self):' \
        '        if not self.path.startswith("/v1/decisions/stream"):' \
        '            return self.answer(404, {"message": "no such page"})' \
        '        if self.headers.get("X-Api-Key") != "smoke-bouncer-key":' \
        '            return self.answer(403, {"message": "access forbidden"})' \
        '        if "startup=true" in self.path:' \
        '            return self.answer(200, {"new": read("/tmp/startup.json", []), "deleted": []})' \
        '        delta = read("/tmp/delta.json", {"new": [], "deleted": []})' \
        '        if os.path.exists("/tmp/delta.json"):' \
        '            os.remove("/tmp/delta.json")' \
        '        self.answer(200, delta)' \
        '    def do_POST(self):' \
        '        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))' \
        '        if self.path == "/v1/watchers/login":' \
        '            if body.get("machine_id") == "smoke-vpn" and body.get("password") == "smoke-machine-password":' \
        '                return self.answer(200, {"code": 200, "expire": "2099-01-01T00:00:00Z", "token": "smoke-token"})' \
        '            return self.answer(403, {"message": "incorrect Username or Password"})' \
        '        if self.headers.get("Authorization") != "Bearer smoke-token":' \
        '            return self.answer(401, {"message": "cookie token is empty"})' \
        '        if self.path == "/v1/allowlists/check":' \
        '            return self.answer(200, {"results": []})' \
        '        if self.path == "/v1/alerts":' \
        '            with open("/tmp/alerts.json", "a") as kept:' \
        '                kept.write(json.dumps(body) + "\n")' \
        '            return self.answer(201, ["1"])' \
        '        self.answer(404, {"message": "no such page"})' \
        'http.server.ThreadingHTTPServer(("0.0.0.0", 8080), Lapi).serve_forever()' |
        "$ENGINE" exec -i "$SMOKE_ID-lapi" sh -c 'cat > /tmp/lapi.py' || return 1
    printf '%s\n' "$1" | "$ENGINE" exec -i "$SMOKE_ID-lapi" sh -c 'cat > /tmp/startup.json' || return 1
    "$ENGINE" exec -d "$SMOKE_ID-lapi" sh -c 'python3 /tmp/lapi.py >/tmp/lapi.log 2>&1'
    check "mock lapi: it listens" within 20 client_exec lapi sh -c 'netstat -ltn | grep -q ":8080 "'
}

# CrowdSec: the panel pulls a mock LAPI's bans into the firewall's sets, so
# the VPN's port drops a banned client, leaves out a decision that is not a
# ban, lifts a ban the LAPI deletes, reports an automatic block as an alert
# carrying a ban, and keeps the bouncer key out of /config.
smoke_crowdsec() {
    local out admitted banned failing lapi base=https://$SMOKE_ID-cs:8443 password=smoke-cs-password-1
    admitted=$(server_ip c1)
    banned=$(server_ip c2)
    failing=$(server_ip c3)
    start_mock_lapi "$(printf '[%s,%s,%s]' \
        "{\"id\":1,\"origin\":\"cscli\",\"type\":\"ban\",\"scope\":\"Ip\",\"value\":\"$banned\",\"duration\":\"1h0m0s\",\"scenario\":\"smoke ban\"}" \
        '{"id":2,"origin":"lists","type":"ban","scope":"Range","value":"203.0.113.0/28","duration":"1h0m0s","scenario":"smoke list"}' \
        '{"id":3,"origin":"cscli","type":"captcha","scope":"Ip","value":"198.51.100.99","duration":"1h0m0s","scenario":"smoke captcha"}')" ||
        return 1
    lapi=$(server_ip lapi)
    # A ban score of 20 bans c3 after two wrong passwords, and one ban makes an
    # automatic block, which the bouncer reports.
    start_server cs PANEL_ENABLED=true "PANEL_LAN_NETWORKS=$admitted/32" MAX_BAN_SCORE=20 \
        PANEL_BLOCK_AFTER_BANS=1 "CROWDSEC_LAPI_URL=http://$lapi:8080" CROWDSEC_BOUNCER_KEY=smoke-bouncer-key \
        CROWDSEC_MACHINE_ID=smoke-vpn CROWDSEC_MACHINE_PASSWORD=smoke-machine-password CROWDSEC_POLL_SECONDS=2
    check "crowdsec: server starts with the bouncer set" wait_ready cs || return 1
    check "crowdsec: the panel serves" within 30 logged cs "panel: serving https on port 8443" || return 1
    check "crowdsec: user added" add_user cs
    check "crowdsec: the bouncer loads the LAPI's address ban" within 30 \
        server_exec cs sh -c "nft list set inet vpn_gateway crowdsec4 | grep -q '$banned'"
    out=$(server_exec cs nft list set inet vpn_gateway crowdsec4 2>&1)
    check "crowdsec: the bouncer loads the LAPI's range ban" contains "$out" "203.0.113.0/28"
    check "crowdsec: each ban carries a timeout" matches "$out" "$banned timeout"
    check "crowdsec: a decision that is not a ban stays out" lacks "$out" "198.51.100.99"
    check_fails "crowdsec: the VPN refuses the banned c2" connect c2 cs
    disconnect c2 >/dev/null 2>&1
    printf '%s\n' \
        "{\"new\":[],\"deleted\":[{\"id\":1,\"origin\":\"cscli\",\"type\":\"ban\",\"scope\":\"Ip\",\"value\":\"$banned\",\"duration\":\"-1s\",\"scenario\":\"smoke ban\"}]}" |
        "$ENGINE" exec -i "$SMOKE_ID-lapi" sh -c 'cat > /tmp/delta.json'
    check "crowdsec: a ban the LAPI deletes is lifted" within 30 \
        server_exec cs sh -c "! nft list set inet vpn_gateway crowdsec4 | grep -q '$banned'"
    if out=$(connect c2 cs); then
        pass "crowdsec: c2 connects once its ban is lifted"
    else
        fail "crowdsec: c2 connects once its ban is lifted" "$out"
    fi
    disconnect c2 >/dev/null 2>&1
    check_fails "crowdsec: a wrong password is refused" connect c3 cs "" "" "$SMOKE_USER" wrong-password-1
    disconnect c3 >/dev/null 2>&1
    check_fails "crowdsec: a second wrong password is refused" connect c3 cs "" "" "$SMOKE_USER" wrong-password-2
    disconnect c3 >/dev/null 2>&1
    check "crowdsec: the automatic block is reported to the LAPI" within 60 \
        client_exec lapi sh -c "grep -q 'ocpanel/vpn-sign-in-bans' /tmp/alerts.json && grep -q '$failing' /tmp/alerts.json"
    out=$(client_exec lapi cat /tmp/alerts.json 2>&1)
    check "crowdsec: the report carries a ban of the block's length" contains "$out" '"duration": "86400s"'
    check "crowdsec: server signs the admin in" panel_sign_in cs c1 "$password"
    out=$(client_exec c1 curl -sS -m 20 --cacert /tmp/cs-ca.pem --resolve "$SMOKE_ID-cs:8443:$(server_ip cs)" \
        -b /tmp/cs.jar "$base/bans" 2>&1)
    check "crowdsec: the Bans page shows the bouncer" contains "$out" \
        "Pulls bans from http://$lapi:8080 every 2 s. Reports automatic blocks as machine smoke-vpn."
    check "crowdsec: the Bans page reports the block it sent" contains "$out" "Reported the block of $failing"
    check_fails "crowdsec: no file under /config holds the bouncer key" \
        server_exec cs grep -rq smoke-bouncer-key /config
    stop_server cs
    "$ENGINE" rm -f "$SMOKE_ID-lapi" >/dev/null 2>&1
}

# ids_events_hold <server> <client> <text> passes when the panel's Live events
# data, as the page's script reads it, holds the text.
ids_events_hold() {
    local out
    out=$(client_exec "$2" curl -sS -m 20 --cacert "/tmp/$1-ca.pem" \
        --resolve "$SMOKE_ID-$1:8443:$(server_ip "$1")" -b "/tmp/$1.jar" \
        "https://$SMOKE_ID-$1:8443/api/events" 2>&1)
    contains "$out" "$3"
}

# Intrusion detection: with IDS_ENABLED the server downloads ET Open at start
# and Suricata, running as its own account, loads it. c2 fetches a page
# reading uid=0(root) from a host on the far network through the tunnel,
# which ET Open's sid 2100498, of priority 2, matches: the alert shows on
# Live events with the VPN user and, with IDS_ALERT_PRIORITY=2 and every
# alert sent alone, reaches an owner's webhook, until the owner mutes the
# signature. Without the panel the alert reaches the container log as one
# line. smoke_iptables runs the same alert through legacy iptables.
smoke_ids() {
    local out csrf ip admin pid base=https://$SMOKE_ID-ids:8443 password=smoke-ids-password-1
    local far_ip=203.0.113.31 token=smoke-ids-hook-4q2r
    local signature="GPL ATTACK_RESPONSE id check returned root"
    admin=$(server_ip c1)
    check "ids: the far web host starts" start_far_client idsfar "$far_ip" || return 1
    "$ENGINE" exec -d "$SMOKE_ID-idsfar" sh -c 'while true; do
        printf "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 39\r\nConnection: close\r\n\r\nuid=0(root) gid=0(root) groups=0(root)\n" | nc -l -p 80
        done'
    start_server ids PANEL_ENABLED=true "PANEL_LAN_NETWORKS=$admin/32" IDS_ENABLED=true \
        IDS_ALERT_PRIORITY=2 IDS_GROUP_MINUTES=0
    check "ids: server starts with intrusion detection on" wait_ready ids || return 1
    check "ids: the server joins the far network" attach_far ids 203.0.113.13 || return 1
    check "ids: the panel serves" within 30 logged ids "panel: serving https on port 8443" || return 1
    check "ids: the server downloads and checks ET Open" within 300 logged ids "downloaded and checked" ||
        return 1
    check "ids: Suricata loads the rules" within 300 logged ids "rule reload complete" || return 1
    pid=$(server_exec ids cat /run/ocserv/suricata/suricata.pid 2>&1)
    out=$(server_exec ids cat "/proc/$pid/status" 2>&1)
    check "ids: Suricata runs as its own account" matches "$out" $'Uid:\t[1-9][0-9]*\t'
    check "ids: Suricata keeps only NET_ADMIN" matches "$out" $'CapEff:\t0000000000001000'
    note "ids: Suricata's memory with the rules loaded: $(grep -E '^Vm(RSS|HWM)' <<<"$out" | tr -s '\t\n' '  ')"
    note "ids: the container's memory: $(server_exec ids cat /sys/fs/cgroup/memory.current 2>&1) bytes"
    check "ids: the rules archive is kept in /config" server_exec ids test -s /config/ids/emerging-all.rules.tar.gz
    check "ids: the first owner sets a password" panel_sign_in ids c1 "$password" || return 1
    check "ids: user added" add_user ids
    ip=$(server_ip ids)
    local -a web=(client_exec c1 curl -sS -m 30 --cacert /tmp/ids-ca.pem
        --resolve "$SMOKE_ID-ids:8443:$ip" -b /tmp/ids.jar -c /tmp/ids.jar)
    "$ENGINE" exec -d "$SMOKE_ID-c1" sh -c \
        '(sleep 3; printf "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") | nc -l -p 8099 >/tmp/ids-hook.txt 2>&1'
    out=$("${web[@]}" "$base/alerts" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode kind=webhook \
        --data-urlencode "url=http://$admin:8099/hook/$token" "$base/alerts/channels" 2>&1)
    check "ids: an owner adds a webhook" test "$out" == "303 $base/alerts?done=added"
    if out=$(connect c2 ids); then
        pass "ids: c2 connects"
    else
        fail "ids: c2 connects" "$out"
        return 1
    fi
    out=$(client_exec c2 curl -sS -m 20 "http://$far_ip/" 2>&1)
    check "ids: c2 fetches the page through the tunnel" contains "$out" "uid=0(root)"
    check "ids: Live events shows the alert" within 30 ids_events_hold ids c1 "$signature"
    out=$("${web[@]}" "$base/api/events" 2>&1)
    check "ids: the alert names the VPN user" matches "$out" "\"kind\":\"intrusion\"[^}]*\"name\":\"$SMOKE_USER\""
    check "ids: the alert names its signature ID" contains "$out" "Signature 2100498"
    check "ids: the webhook gets the alert" within 60 client_exec c1 grep -q "Priority 2: $SMOKE_USER" \
        /tmp/ids-hook.txt
    out=$(client_exec c1 cat /tmp/ids-hook.txt 2>&1)
    check "ids: the alert names its signature" contains "$out" "$signature"
    check "ids: the alert's subject names it an intrusion alert" contains "$out" ": intrusion alert"
    out=$("${web[@]}" "$base/events?kind=intrusion" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode sid=2100498 --data-urlencode kind=intrusion \
        "$base/events/mute" 2>&1)
    check "ids: an owner mutes the signature" test "$out" == "303 $base/events?kind=intrusion&done=muted"
    out=$("${web[@]}" "$base/events?kind=intrusion" 2>&1)
    check "ids: Live events hides the muted alert" lacks "$out" "Signature 2100498"
    out=$("${web[@]}" "$base/events?kind=intrusion&muted=show" 2>&1)
    check "ids: Live events shows it on request, marked muted" contains "$out" ">Muted</span>"
    "$ENGINE" exec -d "$SMOKE_ID-c1" sh -c \
        '(sleep 3; printf "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") | nc -l -p 8099 >/tmp/ids-hook-2.txt 2>&1'
    client_exec c2 curl -sS -m 20 -o /dev/null "http://$far_ip/" >/dev/null 2>&1
    check "ids: a muted alert still reaches Live events" within 30 ids_alerts_at_least ids c1 2
    sleep 15
    out=$(client_exec c1 cat /tmp/ids-hook-2.txt 2>&1)
    check "ids: a muted alert stays off the alert channels" lacks "$out" "$signature"
    # A request of its own ends the listener no alert reached, freeing c1's
    # port 8099 for the sections after this one.
    client_exec c1 curl -sS -m 10 -o /dev/null "http://127.0.0.1:8099/" >/dev/null 2>&1
    out=$(server_exec ids cat /config/panel/audit.log 2>&1)
    check "ids: the mute is audited" contains "$out" "muted signature 2100498, $signature"
    disconnect c2 >/dev/null 2>&1
    stop_server ids
    start_server idslog IDS_ENABLED=true
    check "ids: a server without the panel starts with intrusion detection on" wait_ready idslog || return 1
    check "ids: it joins the far network" attach_far idslog 203.0.113.14 || return 1
    check "ids: without the panel Suricata loads the rules" within 300 logged idslog "rule reload complete" ||
        return 1
    check "ids: user added without the panel" add_user idslog
    if out=$(connect c2 idslog); then
        pass "ids: c2 connects without the panel"
    else
        fail "ids: c2 connects without the panel" "$out"
        return 1
    fi
    client_exec c2 curl -sS -m 20 -o /dev/null "http://$far_ip/" >/dev/null 2>&1
    check "ids: without the panel the alert reaches the container log" within 30 logged idslog \
        "ids: alert, priority 2, signature 2100498: $signature (Potentially Bad Traffic); TCP $far_ip:80 -> "
    disconnect c2 >/dev/null 2>&1
    stop_server idslog
    "$ENGINE" rm -f "$SMOKE_ID-idsfar" >/dev/null 2>&1
    "$ENGINE" network inspect "$FAR_NET" >/dev/null 2>&1 && "$ENGINE" network rm "$FAR_NET" >/dev/null 2>&1
    return 0
}

# ids_alerts_at_least <server> <client> <count> passes when the panel's Live
# events data holds at least that many alerts of sid 2100498.
ids_alerts_at_least() {
    local out
    out=$(client_exec "$2" curl -sS -m 20 --cacert "/tmp/$1-ca.pem" \
        --resolve "$SMOKE_ID-$1:8443:$(server_ip "$1")" -b "/tmp/$1.jar" \
        "https://$SMOKE_ID-$1:8443/api/events" 2>&1)
    (($(grep -o 'Signature 2100498' <<<"$out" | wc -l) >= $3))
}

# Legacy iptables, which the container falls back to on kernels without
# nf_tables, forced here: c2, banned by a mock CrowdSec service, is refused
# while the bouncer's ipset set holds it and connects once the ban is
# deleted, a country rule allowing only US drops the far host, in no
# country, and counts it, and Suricata, given the tunnels' packets by the
# firewall's log copies, alerts on the far host's page reading
# uid=0(root). Then a site rule written by hand puts its destination in
# the policy's ipset set, through which a client reaches the site, and a
# split-tunnel client restricted to its routes reaches them and is refused
# the rest. The host must have loaded the kernel modules the fallback
# needs, since rootless podman cannot load them.
smoke_iptables() {
    local out tried module admin banned lapi far_ip=203.0.113.32 password=smoke-ipt-password-1
    local signature="GPL ATTACK_RESPONSE id check returned root"
    out=$(client_exec c1 cat /proc/modules 2>&1)
    for module in iptable_mangle iptable_raw ip6table_filter ip6table_nat ip6table_mangle ip6table_raw \
        xt_TCPMSS xt_NFLOG xt_multiport xt_set ip_set_hash_net; do
        check "iptables: the host has loaded $module" contains "$out" "$module " || return 1
    done
    admin=$(server_ip c1)
    banned=$(server_ip c2)
    start_mock_lapi "[{\"id\":1,\"origin\":\"cscli\",\"type\":\"ban\",\"scope\":\"Ip\",\"value\":\"$banned\",\"duration\":\"1h0m0s\",\"scenario\":\"smoke ban\"}]" ||
        return 1
    lapi=$(server_ip lapi)
    check "iptables: the far web host starts" start_far_client iptfar "$far_ip" || return 1
    "$ENGINE" exec -d "$SMOKE_ID-iptfar" sh -c 'while true; do
        printf "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 39\r\nConnection: close\r\n\r\nuid=0(root) gid=0(root) groups=0(root)\n" | nc -l -p 80
        done'
    start_server ipt FIREWALL_BACKEND=iptables PANEL_ENABLED=true "PANEL_LAN_NETWORKS=$admin/32" IDS_ENABLED=true \
        "CROWDSEC_LAPI_URL=http://$lapi:8080" CROWDSEC_BOUNCER_KEY=smoke-bouncer-key CROWDSEC_POLL_SECONDS=2 \
        COUNTRY_RULE=allow COUNTRIES=US
    check "iptables: server starts with legacy iptables" wait_ready ipt || return 1
    check "iptables: the server joins the far network" attach_far ipt 203.0.113.15 || return 1
    check "iptables: user added" add_user ipt
    check "iptables: the bouncer loads the ban into its ipset set" within 30 \
        server_exec ipt sh -c "ipset list crowdsec4 | grep -q '^$banned timeout '"
    out=$(server_exec ipt iptables-legacy -w -S VPN_CROWDSEC 2>&1)
    check "iptables: the CrowdSec chain drops the set's sources" contains "$out" \
        "-A VPN_CROWDSEC -m set --match-set crowdsec4 src -j DROP"
    check_fails "iptables: the VPN refuses the banned c2" connect c2 ipt
    disconnect c2 >/dev/null 2>&1
    out=$(server_exec ipt iptables-legacy -w -S VPN_COUNTRIES 2>&1)
    check "iptables: an allow rule returns the listed countries" contains "$out" \
        "-A VPN_COUNTRIES -m set --match-set countries-listed4 src -j RETURN"
    if tried=$(connect_via 203.0.113.15 iptfar ipt 2>&1); then
        fail "iptables: an allow rule drops an address in no country" "$tried"
    else
        pass "iptables: an allow rule drops an address in no country"
    fi
    disconnect iptfar >/dev/null 2>&1
    out=$(server_exec ipt iptables-legacy -w -L VPN_COUNTRY_DROP -v -x -n 2>&1)
    if [[ $out =~ [[:space:]][1-9][0-9]*[[:space:]]+[1-9][0-9]*[[:space:]]+DROP ]]; then
        pass "iptables: the drop chain counts what the country rules drop"
    else
        fail "iptables: the drop chain counts what the country rules drop" "$out"
    fi
    printf '%s\n' \
        "{\"new\":[],\"deleted\":[{\"id\":1,\"origin\":\"cscli\",\"type\":\"ban\",\"scope\":\"Ip\",\"value\":\"$banned\",\"duration\":\"-1s\",\"scenario\":\"smoke ban\"}]}" |
        "$ENGINE" exec -i "$SMOKE_ID-lapi" sh -c 'cat > /tmp/delta.json'
    check "iptables: a ban the mock service deletes leaves the set" within 30 \
        server_exec ipt sh -c "! ipset list crowdsec4 | grep -q '^$banned '"
    check "iptables: Suricata loads the rules" within 300 logged ipt "rule reload complete" || return 1
    if out=$(connect c2 ipt); then
        pass "iptables: c2 connects once its ban is lifted"
    else
        fail "iptables: c2 connects once its ban is lifted" "$out"
        return 1
    fi
    out=$(client_exec c2 curl -sS -m 20 "http://$far_ip/" 2>&1)
    check "iptables: c2 fetches the far page through the tunnel" contains "$out" "uid=0(root)"
    check "iptables: the first owner sets a password" panel_sign_in ipt c1 "$password" || return 1
    check "iptables: Suricata alerts on the page from the firewall's copy" within 30 \
        ids_events_hold ipt c1 "$signature"
    disconnect c2 >/dev/null 2>&1
    stop_server ipt
    sites_by_hand siteshandipt iptables
    split_restriction splitrript iptables
    "$ENGINE" rm -f "$SMOKE_ID-lapi" "$SMOKE_ID-iptfar" >/dev/null 2>&1
    "$ENGINE" network inspect "$FAR_NET" >/dev/null 2>&1 && "$ENGINE" network rm "$FAR_NET" >/dev/null 2>&1
    return 0
}

# panel_sign_in <server> <client> <password> signs the panel's first admin in
# from the client: with the password once it is set, else with the one-time
# password in the server's log, which it replaces with the password. Each
# step must redirect where a signed-in admin goes, not back to the sign-in
# page. The cookie jar is the client's /tmp/<server>.jar and the CA
# /tmp/<server>-ca.pem.
panel_sign_in() {
    local server=$1 client=$2 password=$3 once out csrf ip base
    base=https://$SMOKE_ID-$server:8443
    ip=$(server_ip "$server")
    local -a web=(client_exec "$client" curl -sS -m 20 --cacert "/tmp/$server-ca.pem"
        --resolve "$SMOKE_ID-$server:8443:$ip" -b "/tmp/$server.jar" -c "/tmp/$server.jar")
    server_exec "$server" cat /config/certs/ca.pem |
        "$ENGINE" exec -i "$SMOKE_ID-$client" sh -c "cat > /tmp/$server-ca.pem"
    client_exec "$client" cp /dev/null "/tmp/$server.jar"
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode name=admin --data-urlencode "password=$password" "$base/login" 2>&1)
    [[ $out == "303 $base/" ]] && return 0
    once=$(server_logs "$server")
    if [[ $once != *"one-time password: "* ]]; then
        printf 'the password signed nobody in (%s), and the log holds no one-time password\n' "$out"
        return 1
    fi
    once=${once##*one-time password: }
    once=${once%% *}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode name=admin --data-urlencode "password=$once" "$base/login" 2>&1)
    if [[ $out != "303 $base/password" ]]; then
        printf 'the one-time password sign-in answered %s\n' "$out"
        return 1
    fi
    out=$("${web[@]}" "$base/password" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode "current=$once" \
        --data-urlencode "new=$password" --data-urlencode "repeat=$password" "$base/password" 2>&1)
    if [[ $out != "303 $base/" ]]; then
        printf 'the password change answered %s\n' "$out"
        return 1
    fi
}

# Country rules, from the environment and from the panel, in the firewall's
# own table. The far client sits on FAR_NET, in no country and in no private
# range, so a block rule lets it in and an allow rule drops it, while c1's
# private address always passes.
smoke_countries() {
    local out csrf ip admin i base=https://$SMOKE_ID-countries:8443
    local far_ip=203.0.113.20 server_far=203.0.113.10 password=smoke-countries-password-1
    admin=$(server_ip c1)
    local -a envs=(PANEL_ENABLED=true "PANEL_LAN_NETWORKS=$admin/32")
    start_server countries "${envs[@]}" COUNTRY_RULE=Block "COUNTRIES=cn, RU"
    check "countries: server starts blocking the environment's countries" wait_ready countries || return 1
    check "countries: user added" add_user countries
    for i in $(seq 1 20); do
        [[ $(server_logs countries) == *"panel: serving https on port 8443"* ]] && break
        sleep 1
    done
    check "countries: the first owner sets a password" panel_sign_in countries c1 "$password" || return 1
    out=$(server_exec countries nft list set inet vpn_countries a_ports 2>&1)
    check "countries: the rules guard the VPN's port and the panel's" matches "$out" \
        'elements = \{ [^}]*4443[^}]*8443|elements = \{ [^}]*8443[^}]*4443'
    out=$(server_exec countries nft list set inet vpn_countries a_exempt4 2>&1)
    check "countries: the private ranges always pass" contains "$out" "10.0.0.0/8"
    out=$(server_exec countries nft list set inet vpn_countries a_listed4_0 2>&1)
    check "countries: the listed countries' networks are loaded" contains "$out" "elements = {"
    check "countries: the far client starts" start_far_client far "$far_ip" || return 1
    check "countries: the server joins the far network" attach_far countries "$server_far" || return 1
    if out=$(connect_via "$server_far" far countries); then
        pass "countries: a block rule lets in an address in no country"
    else
        fail "countries: a block rule lets in an address in no country" "$out"
    fi
    disconnect far >/dev/null 2>&1

    stop_server countries
    start_server countries "${envs[@]}" COUNTRY_RULE=allow COUNTRIES=US
    check "countries: server starts allowing only the environment's country" wait_ready countries || return 1
    check "countries: the server joins the far network again" attach_far countries "$server_far"
    # The far client's neighbor entry for this address still names the
    # replaced container's hardware address; flushed, the client asks again.
    check "countries: the far client forgets the replaced server's address" \
        client_exec far ip neigh flush to "$server_far"
    out=$(server_exec countries nft list chain inet vpn_countries input 2>&1)
    check "countries: an allow rule drops what no listed set accepts" matches "$out" \
        'ip saddr @a_listed4_0 accept.*th dport @a_ports counter name "dropped" drop'
    local tried
    if tried=$(connect_via "$server_far" far countries 2>&1); then
        fail "countries: an allow rule drops an address in no country" "$tried"
    else
        pass "countries: an allow rule drops an address in no country"
    fi
    disconnect far >/dev/null 2>&1
    out=$(server_exec countries nft list counter inet vpn_countries dropped 2>&1)
    if [[ $out =~ packets\ [1-9][0-9]*\ bytes\ [1-9] ]]; then
        pass "countries: the drop counter counts what the rules drop"
    else
        fail "countries: the drop counter counts what the rules drop" \
            "$out"$'\n'"the far client's attempt: $tried"$'\n'"the far client's neighbor entry: $(client_exec \
                far ip neigh show "$server_far" 2>&1)"$'\n'"the server's MAC on the far network: $("$ENGINE" \
                inspect -f "{{(index .NetworkSettings.Networks \"$FAR_NET\").MacAddress}}" \
                "$SMOKE_ID-countries" 2>&1)"$'\n'"$(server_exec countries \
                nft list ruleset 2>&1 | awk '/^table|hook input|drop/')"
    fi
    if out=$(connect c1 countries); then
        pass "countries: a private address passes an allow rule"
    else
        fail "countries: a private address passes an allow rule" "$out"
    fi
    disconnect c1 >/dev/null 2>&1

    stop_server countries
    start_server countries "${envs[@]}"
    check "countries: server starts with the rules left to the panel" wait_ready countries || return 1
    attach_far countries "$server_far"
    check_fails "countries: with the panel's rule off there is no table" \
        server_exec countries nft list table inet vpn_countries
    for i in $(seq 1 20); do
        [[ $(server_logs countries) == *"panel: serving https on port 8443"* ]] && break
        sleep 1
    done
    check "countries: the owner signs in on the recreated container" \
        panel_sign_in countries c1 "$password" || return 1
    ip=$(server_ip countries)
    local -a web=(client_exec c1 curl -sS -m 30 --cacert /tmp/countries-ca.pem
        --resolve "$SMOKE_ID-countries:8443:$ip" -b /tmp/countries.jar -c /tmp/countries.jar)
    out=$("${web[@]}" "$base/bans" 2>&1)
    check "countries: the Bans page credits DB-IP" contains "$out" "IP Geolocation by DB-IP"
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode list=1 --data-urlencode rule=allow \
        --data-urlencode country=US "$base/bans/countries" 2>&1)
    check "countries: an owner allows only the US from the panel" test "$out" == "303 $base/bans?done=5"
    check_fails "countries: the panel's allow rule drops an address in no country" \
        connect_via "$server_far" far countries
    disconnect far >/dev/null 2>&1
    out=$(server_exec countries cat /config/panel/country-rules.json 2>&1)
    check "countries: the panel keeps its rule" contains "$out" '"allow"'

    stop_server countries
    start_server countries "${envs[@]}"
    check "countries: server starts again on its volume" wait_ready countries || return 1
    attach_far countries "$server_far"
    check "countries: the panel's rule loads at start" server_exec countries nft list table inet vpn_countries
    check_fails "countries: the panel's rule still drops an address in no country" \
        connect_via "$server_far" far countries
    disconnect far >/dev/null 2>&1
    for i in $(seq 1 20); do
        [[ $(server_logs countries) == *"panel: serving https on port 8443"* ]] && break
        sleep 1
    done
    check "countries: the owner signs in again" panel_sign_in countries c1 "$password" || return 1
    ip=$(server_ip countries)
    local -a web=(client_exec c1 curl -sS -m 30 --cacert /tmp/countries-ca.pem
        --resolve "$SMOKE_ID-countries:8443:$ip" -b /tmp/countries.jar -c /tmp/countries.jar)
    out=$("${web[@]}" "$base/bans" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode list=1 --data-urlencode rule=off \
        "$base/bans/countries" 2>&1)
    check "countries: an owner turns the rule off" test "$out" == "303 $base/bans?done=5"
    check_fails "countries: the table goes with the rule" \
        server_exec countries nft list table inet vpn_countries
    if out=$(connect_via "$server_far" far countries); then
        pass "countries: the far client connects once the rule is off"
    else
        fail "countries: the far client connects once the rule is off" "$out"
    fi
    disconnect far >/dev/null 2>&1
    out=$(server_exec countries cat /config/panel/audit.log 2>&1)
    check "countries: the changes are audited" matches "$out" \
        'countries.change.*allowed only United States at the firewall.*countries.change.*turned the country rules off'
    stop_server countries
    "$ENGINE" rm -f "$SMOKE_ID-far" >/dev/null 2>&1
    "$ENGINE" network inspect "$FAR_NET" >/dev/null 2>&1 && "$ENGINE" network rm "$FAR_NET" >/dev/null 2>&1
    return 0
}

# Metrics: the panel's port serves none until an owner makes a token, shown
# once and kept as its digest; a scrape without it is refused with a bearer
# challenge, and with it reads the server's figures, a connected session
# counted and, with METRICS_PER_USER, counted under its user's name. A
# revoked token leaves no token, so the metrics are off again.
smoke_metrics() {
    local out csrf ip admin i token base=https://$SMOKE_ID-metrics:8443
    local password=smoke-metrics-password-1
    admin=$(server_ip c1)
    start_server metrics PANEL_ENABLED=true "PANEL_LAN_NETWORKS=$admin/32" METRICS_PER_USER=true \
        METRICS_PORT=8447 "METRICS_NETWORKS=$admin/32"
    check "metrics: server starts" wait_ready metrics || return 1
    for i in $(seq 1 20); do
        [[ $(server_logs metrics) == *"panel: serving https on port 8443"* ]] && break
        sleep 1
    done
    check "metrics: the first owner sets a password" panel_sign_in metrics c1 "$password" || return 1
    ip=$(server_ip metrics)
    local -a web=(client_exec c1 curl -sS -m 30 --cacert /tmp/metrics-ca.pem
        --resolve "$SMOKE_ID-metrics:8443:$ip" -b /tmp/metrics.jar -c /tmp/metrics.jar)
    local -a scrape=(client_exec c1 curl -sS -m 30 --cacert /tmp/metrics-ca.pem
        --resolve "$SMOKE_ID-metrics:8443:$ip")
    out=$("${scrape[@]}" -o /dev/null -w '%{http_code}' "$base/metrics" 2>&1)
    check "metrics: the panel's port serves none before a token exists" test "$out" == 404
    out=$("${web[@]}" "$base/settings/metrics" 2>&1)
    check "metrics: the Metrics tab lists no token yet" contains "$out" "No tokens yet."
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -H "Origin: $base" --data-urlencode "csrf=$csrf" \
        --data-urlencode name=Prometheus "$base/settings/metrics/tokens" 2>&1)
    token=${out#*id=\"made-token\">}
    token=${token%%<*}
    check "metrics: an owner makes a token, shown once" matches "$token" '^[A-Za-z0-9_-]{43}$'
    out=$("${scrape[@]}" -D - -o /dev/null "$base/metrics" 2>&1)
    check "metrics: a scrape without the token is refused" contains "$out" "HTTP/1.1 401"
    check "metrics: the refusal requires a bearer token" contains "$out" \
        'www-authenticate: Bearer realm="metrics"'
    check "metrics: user added" add_user metrics
    if out=$(connect c1 metrics); then
        pass "metrics: client connects"
    else
        fail "metrics: client connects" "$out"
        return 1
    fi
    out=$("${scrape[@]}" -D - -H "Authorization: Bearer $token" "$base/metrics" 2>&1)
    check "metrics: the token reads the metrics" contains "$out" \
        "content-type: text/plain; version=0.0.4"
    check "metrics: the server is up" contains "$out" $'\nocserv_up 1\n'
    check "metrics: the connected session is counted" contains "$out" $'\nocserv_sessions 1\n'
    check "metrics: the session is counted under its user's name" contains "$out" \
        "ocserv_user_sessions{user=\"$SMOKE_USER\"} 1"
    check "metrics: the statistics period is there" contains "$out" "ocserv_period_sessions_closed "
    out=$(client_exec c1 curl -sS -m 20 "http://$ip:8447/metrics" 2>&1)
    check "metrics: the plain port serves a listed network without a token" contains "$out" \
        $'\nocserv_sessions 1\n'
    out=$(client_exec c1 curl -sS -m 20 -o /dev/null -w '%{http_code}' -H "Host: elsewhere.example" \
        "http://$ip:8447/metrics" 2>&1)
    check "metrics: the plain port refuses a host name not the panel's" test "$out" == 421
    out=$(client_exec c1 curl -sS -m 20 -o /dev/null -w '%{http_code}' "http://$ip:8447/" 2>&1)
    check "metrics: the plain port serves nothing else" test "$out" == 404
    check_fails "metrics: the firewall keeps other networks off the plain port" \
        client_exec c2 curl -sS -m 5 -o /dev/null "http://$ip:8447/metrics"
    out=$(server_exec metrics nft list chain inet vpn_gateway input 2>&1)
    check "metrics: the firewall admits the listed network to the plain port" contains "$out" \
        "tcp dport 8447 ip saddr $admin accept"
    disconnect c1 >/dev/null
    out=$(server_exec metrics cat /config/panel/audit.log 2>&1)
    check "metrics: the audit log records the token" contains "$out" "made the metrics token Prometheus"
    check "metrics: the audit log never contains the token" lacks "$out" "$token"
    out=$(server_exec metrics cat /config/panel/metrics-tokens.json 2>&1)
    check "metrics: the panel keeps the token's digest, not the token" lacks "$out" "$token"
    out=$("${web[@]}" "$base/settings/metrics" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode id=1 "$base/settings/metrics/tokens/revoke" 2>&1)
    check "metrics: an owner revokes the token" test "$out" == "303 $base/settings/metrics?done=revoked"
    out=$("${scrape[@]}" -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $token" \
        "$base/metrics" 2>&1)
    check "metrics: with no token left the panel's port serves none again" test "$out" == 404
    stop_server metrics
}

# Backups: an owner downloads an encrypted backup through the panel, and
# `ocpanel backup` writes a plain one. A VPN user added after them is gone
# again once the restore staged through the panel takes effect at the next
# start, which keeps the replaced password file. `ocpanel restore` refuses a
# wrong passphrase, stages a backup from standard input, refuses a second
# while one waits, and the panel cancels the waiting one.
smoke_backups() {
    local out csrf ip admin i base=https://$SMOKE_ID-backups:8443
    local password=smoke-backups-password-1 passphrase=smoke-backups-passphrase-1
    admin=$(server_ip c1)
    start_server backups PANEL_ENABLED=true "PANEL_LAN_NETWORKS=$admin/32" BACKUP_WORK_FACTOR=15
    check "backups: server starts" wait_ready backups || return 1
    for i in $(seq 1 20); do
        [[ $(server_logs backups) == *"panel: serving https on port 8443"* ]] && break
        sleep 1
    done
    check "backups: the first owner sets a password" panel_sign_in backups c1 "$password" || return 1
    check "backups: user added" add_user backups
    ip=$(server_ip backups)
    local -a web=(client_exec c1 curl -sS -m 60 --cacert /tmp/backups-ca.pem
        --resolve "$SMOKE_ID-backups:8443:$ip" -b /tmp/backups.jar -c /tmp/backups.jar)
    out=$("${web[@]}" "$base/settings/backups" 2>&1)
    check "backups: the Backups tab names the secrets a plain backup contains" contains "$out" \
        "the VPN users&#39; password hashes"
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    "${web[@]}" -D /tmp/backup.headers -o /tmp/backup.age -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode "passphrase=$passphrase" \
        "$base/settings/backups/download" >/dev/null 2>&1
    out=$(client_exec c1 cat /tmp/backup.headers 2>&1)
    check "backups: the panel sends a backup as a download" contains "$out" \
        'content-disposition: attachment; filename="openconnect-'
    out=$(client_exec c1 head -c 21 /tmp/backup.age 2>&1)
    check "backups: the backup is an age file" test "$out" == "age-encryption.org/v1"
    check_fails "backups: the encrypted backup shows no user's name" \
        client_exec c1 grep -q "$SMOKE_USER" /tmp/backup.age
    out=$("$ENGINE" exec "$SMOKE_ID-backups" ocpanel backup --plain 2>/dev/null | tar -tzf - 2>&1)
    check "backups: ocpanel backup writes a plain tar.gz of /config" contains "$out" "config/ocpasswd"
    check "backups: a backup leaves out the panel's own working files" lacks "$out" "config/panel/backup"
    check "backups: a second user added after the backup" add_named_user backups later-user
    out=$("${web[@]}" "$base/settings/backups" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --form-string "csrf=$csrf" --form-string "passphrase=$passphrase" \
        --form-string remove_missing=on --form-string keep_replaced=on -F "backup=@/tmp/backup.age" \
        "$base/settings/backups/restore" 2>&1)
    check "backups: the panel checks the upload and stages it" test "$out" == \
        "303 $base/settings/backups?done=restore-staged"
    out=$(server_exec backups cat /config/panel/audit.log 2>&1)
    check "backups: the audit log records the backup" contains "$out" "made an encrypted backup of"
    check "backups: the audit log records the staged restore" contains "$out" "checked the backup made at"
    out=$(server_exec backups cat /config/ocpasswd 2>&1)
    check "backups: nothing changes before the next start" contains "$out" "later-user:"
    "$ENGINE" restart "$SMOKE_ID-backups" >/dev/null 2>&1
    check "backups: server starts again" wait_ready backups || return 1
    out=$(server_logs backups)
    check "backups: the start puts the restore in place" contains "$out" "panel: restored the backup made at"
    out=$(server_exec backups cat /config/ocpasswd 2>&1)
    check "backups: the restore takes away the user added after the backup" lacks "$out" "later-user:"
    check "backups: the restore brings back the user the backup held" contains "$out" "$SMOKE_USER:"
    out=$(server_exec backups sh -c 'cat /config/panel/restore-kept/*/ocpasswd' 2>&1)
    check "backups: the replaced password file is kept" contains "$out" "later-user:"
    for i in $(seq 1 20); do
        out=$(server_exec backups cat /config/panel/audit.log 2>&1)
        [[ $out == *'"action":"backup.restore.apply"'* ]] && break
        sleep 1
    done
    check "backups: the helper records the restore in the audit log" contains "$out" \
        '"action":"backup.restore.apply"'
    out=$(client_exec c1 cat /tmp/backup.age | "$ENGINE" exec -i -e OCPANEL_PASSPHRASE=not-the-passphrase \
        "$SMOKE_ID-backups" ocpanel restore 2>&1)
    check "backups: ocpanel restore refuses a wrong passphrase" contains "$out" "does not open this backup"
    out=$(client_exec c1 cat /tmp/backup.age | OCPANEL_PASSPHRASE=$passphrase "$ENGINE" exec -i \
        -e OCPANEL_PASSPHRASE "$SMOKE_ID-backups" ocpanel restore 2>&1)
    check "backups: ocpanel restore stages a backup from standard input" contains "$out" \
        "restart the container to finish"
    out=$(client_exec c1 cat /tmp/backup.age | OCPANEL_PASSPHRASE=$passphrase "$ENGINE" exec -i \
        -e OCPANEL_PASSPHRASE "$SMOKE_ID-backups" ocpanel restore 2>&1)
    check "backups: a second restore waits behind none" contains "$out" "already waits"
    check "backups: the owner signs in again after the restart" panel_sign_in backups c1 "$password" ||
        return 1
    # A restarted container can come back at another address.
    ip=$(server_ip backups)
    web=(client_exec c1 curl -sS -m 60 --cacert /tmp/backups-ca.pem
        --resolve "$SMOKE_ID-backups:8443:$ip" -b /tmp/backups.jar -c /tmp/backups.jar)
    out=$("${web[@]}" "$base/settings/backups" 2>&1)
    check "backups: the Backups tab shows the waiting restore" contains "$out" \
        "Restore waiting for the next start"
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" "$base/settings/backups/cancel" 2>&1)
    check "backups: an owner cancels the waiting restore" test "$out" == \
        "303 $base/settings/backups?done=restore-cancelled"
    check_fails "backups: no restore waits once cancelled" \
        server_exec backups test -e /config/panel/backup/staged
    stop_server backups
}

# Data allowances: on the users' settings pages an owner gives the VPN user
# an allowance of 0.1 GB a day, and a second user a last day that has
# passed. c1 sends more than the allowance through the tunnel to a listener
# on the far network; the helper counts the session from ocserv's report,
# ends it and lists the user as refused, and the session script refuses the
# next sign-in, and the second user's. OCSERV_CONF_STATS_REPORT_TIME has
# ocserv report every 10 s instead of every minute, so the wait is short.
smoke_quotas() {
    local out csrf ip admin i name allowance last_day yesterday base=https://$SMOKE_ID-quotas:8443
    local far_ip=203.0.113.21 server_far=203.0.113.11 password=smoke-quotas-password-1
    admin=$(server_ip c1)
    yesterday=$(date -u -d "@$(($(date -u +%s) - 86400))" +%F)
    start_server quotas PANEL_ENABLED=true "PANEL_LAN_NETWORKS=$admin/32" \
        OCSERV_CONF_STATS_REPORT_TIME=10
    check "quotas: server starts" wait_ready quotas || return 1
    for i in $(seq 1 20); do
        [[ $(server_logs quotas) == *"panel: serving https on port 8443"* ]] && break
        sleep 1
    done
    check "quotas: the first owner sets a password" panel_sign_in quotas c1 "$password" || return 1
    check "quotas: user added" add_user quotas
    check "quotas: a second user added" add_named_user quotas lapsed-user
    ip=$(server_ip quotas)
    local -a web=(client_exec c1 curl -sS -m 60 --cacert /tmp/quotas-ca.pem
        --resolve "$SMOKE_ID-quotas:8443:$ip" -b /tmp/quotas.jar -c /tmp/quotas.jar)
    for name in "$SMOKE_USER" lapsed-user; do
        allowance=0.1
        last_day=
        if [[ $name == lapsed-user ]]; then
            allowance=
            last_day=$yesterday
        fi
        out=$("${web[@]}" "$base/users/$name/settings" 2>&1)
        csrf=${out#*name=\"csrf\" value=\"}
        csrf=${csrf%%\"*}
        out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
            --data-urlencode "csrf=$csrf" --data-urlencode "allowance=$allowance" \
            --data-urlencode per=day --data-urlencode "last_day=$last_day" \
            "$base/users/$name/limit" 2>&1)
        check "quotas: an owner sets $name's allowance and last day" test "$out" == \
            "303 $base/users/$name/settings?done=limit"
    done
    check "quotas: the far client starts" start_far_client quotafar "$far_ip" || return 1
    check "quotas: the server joins the far network" attach_far quotas "$server_far" || return 1
    "$ENGINE" exec -d "$SMOKE_ID-quotafar" sh -c 'nc -l -p 9000 >/dev/null'
    if out=$(connect c1 quotas); then
        pass "quotas: the user connects within the allowance"
    else
        fail "quotas: the user connects within the allowance" "$out"
        return 1
    fi
    client_exec c1 sh -c "head -c 150000000 /dev/zero | nc -w 3 $far_ip 9000" >/dev/null 2>&1
    for i in $(seq 1 45); do
        out=$(server_exec quotas cat /config/panel/audit.log 2>&1)
        [[ $out == *"ended VPN session"* ]] && break
        sleep 2
    done
    check "quotas: the helper ends the session past the allowance" contains "$out" \
        "of $SMOKE_USER: $SMOKE_USER has used all of 0.1 GB a day, from their own settings"
    out=$(server_exec quotas cat /run/ocpanel/quota-refused.json 2>&1)
    check "quotas: the refused list names the user past the allowance" contains "$out" \
        "\"$SMOKE_USER\""
    check "quotas: the refused list names the user past their last day" contains "$out" \
        '"lapsed-user"'
    check "quotas: the usage is kept" server_exec quotas test -s /config/panel/usage.json
    disconnect c1 >/dev/null 2>&1
    check_fails "quotas: the next sign-in is refused" connect c1 quotas
    check "quotas: the log says why the sign-in was refused" contains "$(server_logs quotas)" \
        "refused user $SMOKE_USER"
    check_fails "quotas: a user whose last day passed is refused" \
        connect c1 quotas "" "" lapsed-user "$SMOKE_PASS"
    check "quotas: the log names the passed last day" contains "$(server_logs quotas)" \
        "lapsed-user's last day, $yesterday, from their own settings, has passed"
    disconnect c1 >/dev/null 2>&1
    stop_server quotas
    "$ENGINE" rm -f "$SMOKE_ID-quotafar" >/dev/null 2>&1
    "$ENGINE" network inspect "$FAR_NET" >/dev/null 2>&1 && "$ENGINE" network rm "$FAR_NET" >/dev/null 2>&1
    return 0
}

# Alerts: an owner adds a webhook at c1's private address, where BusyBox's
# nc stands in for a service, and asks for a test; the helper posts the test
# there as JSON, audits the send without the URL's token, and keeps the URL
# in alerts.json, readable by root only. nc answers a few seconds late, so it
# has read the whole request before its input ends.
smoke_alerts() {
    local out csrf ip admin id i base=https://$SMOKE_ID-alerts:8443 password=smoke-alerts-password-1
    local token=smoke-hook-token-7f3k
    admin=$(server_ip c1)
    start_server alerts PANEL_ENABLED=true "PANEL_LAN_NETWORKS=$admin/32"
    check "alerts: server starts" wait_ready alerts || return 1
    for i in $(seq 1 20); do
        [[ $(server_logs alerts) == *"panel: serving https on port 8443"* ]] && break
        sleep 1
    done
    check "alerts: the first owner sets a password" panel_sign_in alerts c1 "$password" || return 1
    ip=$(server_ip alerts)
    local -a web=(client_exec c1 curl -sS -m 30 --cacert /tmp/alerts-ca.pem
        --resolve "$SMOKE_ID-alerts:8443:$ip" -b /tmp/alerts.jar -c /tmp/alerts.jar)
    "$ENGINE" exec -d "$SMOKE_ID-c1" sh -c \
        '(sleep 3; printf "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") | nc -l -p 8099 >/tmp/hook.txt 2>&1'
    out=$("${web[@]}" "$base/alerts" 2>&1)
    check "alerts: the Alerts page loads" contains "$out" "Where alerts go"
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode kind=webhook \
        --data-urlencode "url=http://$admin:8099/hook/$token" "$base/alerts/channels" 2>&1)
    check "alerts: an owner adds a webhook on a private address" test "$out" == "303 $base/alerts?done=added"
    out=$("${web[@]}" "$base/alerts" 2>&1)
    check "alerts: the page marks the http webhook unencrypted" contains "$out" "Unencrypted"
    check "alerts: the page never shows the webhook's token" lacks "$out" "$token"
    id=${out#*action=\"/alerts/channels/test\"}
    id=${id#*name=\"id\" value=\"}
    id=${id%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode "id=$id" "$base/alerts/channels/test" 2>&1)
    check "alerts: an owner asks for a test message" test "$out" == "303 $base/alerts?done=test"
    for i in $(seq 1 20); do
        out=$(client_exec c1 cat /tmp/hook.txt 2>&1)
        [[ $out == *'"title":'* ]] && break
        sleep 1
    done
    check "alerts: the helper posts to the webhook's path" contains "$out" "POST /hook/$token HTTP/1.1"
    check "alerts: the webhook gets the test message as JSON" matches "$out" '"title":"[^"]*: test message"'
    for i in $(seq 1 20); do
        out=$(server_exec alerts cat /config/panel/audit.log 2>&1)
        [[ $out == *'"alert.send"'* ]] && break
        sleep 1
    done
    check "alerts: the send is audited" contains "$out" "sent 1 alert to admin's webhook channel"
    check "alerts: the audit log never contains the webhook's token" lacks "$out" "$token"
    out=$(server_exec alerts stat -c '%a %U' /config/panel/alerts.json 2>&1)
    check "alerts: alerts.json is readable by root only" test "$out" == "600 root"
    stop_server alerts
    return 0
}

# A group with an address pool of its own: after a start that reads the
# group's settings file, the firewall translates the pool, and a member gets
# an address from it, reaches the server and, through the translation, the
# internet.
smoke_group_pool() {
    local out addr
    start_server gpool
    check "group pool: server starts" wait_ready gpool || return 1
    check "group pool: user added to a group" \
        sh -c 'printf "%s\n" "$1" | "$2" exec -i "$3" ocpasswd -c /config/ocpasswd -g pool-group "$4"' \
        _ "$SMOKE_PASS" "$ENGINE" "$SMOKE_ID-gpool" "$SMOKE_USER"
    server_exec gpool sh -c 'mkdir -p /config/config-per-group &&
        printf "ipv4-network = 10.77.0.0\nipv4-netmask = 255.255.255.0\n" >/config/config-per-group/pool-group'
    stop_server gpool
    start_server gpool
    check "group pool: server starts again with the group's pool" wait_ready gpool || return 1
    out=$(server_exec gpool nft list table ip vpn_gateway 2>&1)
    check "group pool: the firewall translates the group's pool" contains "$out" \
        'ip saddr 10.77.0.0/24 oifname != "vpns*" masquerade'
    if addr=$(connect_expecting '^10\.77\.0\.[0-9]+$' c1 gpool); then
        pass "group pool: a member connects"
    else
        fail "group pool: a member connects" "$addr"
        stop_server gpool
        return 0
    fi
    check "group pool: the member's address is from the group's pool" matches "$addr" '^10\.77\.0\.[0-9]+$'
    check "group pool: the member reaches the server" client_exec c1 ping -c 2 -W 3 10.77.0.1
    if [[ ${SMOKE_INTERNET:-1} == 1 ]]; then
        check "group pool: the member reaches the internet through the translation" \
            client_exec c1 nslookup example.com 9.9.9.9
    fi
    disconnect c1 >/dev/null 2>&1
    stop_server gpool
}

# sign_in_form <client> <server> [<path>] prints the sign-in form ocserv
# answers the first request of a session with, made as openconnect makes it,
# at the server's address plus the path.
sign_in_form() {
    local ip
    ip=$(server_ip "$2")
    client_exec "$1" curl -sk -m 15 -A 'Open AnyConnect VPN Agent v9.12' \
        -H 'X-Aggregate-Auth: 1' -H 'X-Transcend-Version: 1' \
        --data '<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="init" aggregate-auth-version="2"><version who="vpn">v9.12</version><device-id>linux-64</device-id></config-auth>' \
        "https://$ip:4443/${3:-}"
}

# Groups offered at sign-in, from SIGN_IN_GROUPS with GROUP_BY_URL on and
# Cisco client compatibility off: the sign-in form lists both groups under
# the names users see, and only staff at the server's address plus staff; a
# user in both groups signs in to either; a user who asks for a group they
# are not in is refused, and ocserv names the group.
smoke_sign_in_groups() {
    local out
    start_server choose CISCO_COMPAT=false GROUP_BY_URL=true \
        'SIGN_IN_GROUPS=staff[Staff network],guests[Guests]'
    check "sign-in groups: server starts" wait_ready choose || return 1
    out=$(server_exec choose cat /run/ocserv/ocserv.conf 2>&1)
    check "sign-in groups: the configuration offers staff under the name users see" contains "$out" \
        'select-group = "staff[Staff network]"'
    check "sign-in groups: the configuration reaches a group by its address" contains "$out" \
        "select-group-by-url = true"
    check "sign-in groups: a user in both groups added" add_named_user choose "$SMOKE_USER" staff,guests
    check "sign-in groups: a user in staff only added" add_named_user choose smoke-staff staff
    out=$(sign_in_form c1 choose 2>&1)
    check "sign-in groups: the form offers staff under the name users see" contains "$out" \
        '<option value="staff">Staff network</option>'
    check "sign-in groups: the form offers guests" contains "$out" '<option value="guests">Guests</option>'
    out=$(sign_in_form c1 choose staff 2>&1)
    check "sign-in groups: the form at the address plus staff offers staff" contains "$out" \
        '<option value="staff">Staff network</option>'
    check "sign-in groups: the form at the address plus staff offers nothing else" lacks "$out" \
        '<option value="guests">'
    if out=$(connect_with_options --authgroup=guests c1 choose); then
        pass "sign-in groups: the user picks guests at sign-in"
    else
        fail "sign-in groups: the user picks guests at sign-in" "$out"
    fi
    out=$(server_exec choose occtl show user "$SMOKE_USER" 2>&1)
    check "sign-in groups: the session is in guests" contains "$out" "Groupname: guests"
    disconnect c1 >/dev/null 2>&1
    if out=$(connect_with_options --authgroup=staff c1 choose staff); then
        pass "sign-in groups: the user signs in at the address plus staff"
    else
        fail "sign-in groups: the user signs in at the address plus staff" "$out"
    fi
    out=$(server_exec choose occtl show user "$SMOKE_USER" 2>&1)
    check "sign-in groups: that session is in staff" contains "$out" "Groupname: staff"
    disconnect c1 >/dev/null 2>&1
    check_fails "sign-in groups: a user who picks a group they are not in is refused" \
        connect_with_options --authgroup=guests c1 choose "" "" smoke-staff
    disconnect c1 >/dev/null 2>&1
    out=$(server_logs choose)
    check "sign-in groups: ocserv names the group the user is not in" contains "$out" \
        "user 'smoke-staff' requested group 'guests' but is not a member"
    stop_server choose
}

# sites_post <path> <field=value>... posts a form as smoke_sites' signed-in
# admin, with its web client, base address and csrf token, and prints the
# answer's status and the address it leads to.
sites_post() {
    local path=$1 field
    shift
    local -a data=(--data-urlencode "csrf=$csrf")
    for field in "$@"; do
        data+=(--data-urlencode "$field")
    done
    "${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        "${data[@]}" "$base$path" 2>&1
}

# Site-to-site networks and the firewall policy: a user publishes
# 10.88.0.0/24, held by the client it connects from. The policy starts with
# client isolation, so no other client reaches the network until an admin
# adds a rule on the Firewall page and applies it. A rule for one port opens
# only that port and logs the connection on Live events, named for its user;
# a rule from every client lets clients in one way only and
# counts its hits; a rule back to the group staff lets the site reach staff's
# sessions and follows them as they connect and disconnect; a deny rule above
# it keeps staff out until it goes; a session the policy cannot take in is
# refused; the cloud metadata address drops; the network leaves the VPN only
# once its egress is on; and a user an admin puts in staff on the VPN users
# page keeps their password and is reached by the site from their next
# connection.
smoke_sites() {
    local out once csrf ip admin site_vpn alice_vpn bob_vpn i port devices base=https://$SMOKE_ID-sites:8443
    local new_password=smoke-sites-password-1
    admin=$(server_ip c1)
    "$ENGINE" volume create "$SMOKE_ID-sites-config" >/dev/null
    "$ENGINE" run --rm -v "$SMOKE_ID-sites-config:/config" "$CLIENT_IMAGE" sh -c \
        'mkdir -p /config/config-per-user && printf "iroute = 10.88.0.0/24\n" >/config/config-per-user/site1' >/dev/null
    start_server sites PANEL_ENABLED=true "PANEL_LAN_NETWORKS=$admin/32"
    check "sites: server starts with the panel on" wait_ready sites || return 1
    for i in $(seq 1 20); do
        out=$(server_logs sites)
        [[ $out == *"panel: serving https on port 8443"* ]] && break
        sleep 1
    done
    out=$(server_exec sites nft list chain inet vpn_gateway forward 2>&1)
    check "sites: the cloud metadata addresses drop before the policy" matches "$out" \
        'ip daddr 169\.254\.169\.254 drop.*ip6 daddr fd00:ec2::254 drop.*jump firewall_policy'
    check "sites: the site's user added" add_named_user sites site1
    check "sites: a member of staff added" add_named_user sites alice staff
    check "sites: a user outside staff added" add_named_user sites bob
    if site_vpn=$(connect c2 sites "" "" site1); then
        pass "sites: the site's router connects"
    else
        fail "sites: the site's router connects" "$site_vpn"
        stop_server sites
        return 0
    fi
    out=$(server_exec sites ip route show 10.88.0.0/24 2>&1)
    check "sites: the server routes the site's network to its session" contains "$out" "dev vpns"
    check "sites: the site has 10.88.0.1" client_exec c2 ip addr replace 10.88.0.1/32 dev lo
    if alice_vpn=$(connect c1 sites "" "" alice); then
        pass "sites: a member of staff connects"
    else
        fail "sites: a member of staff connects" "$alice_vpn"
        stop_server sites
        return 0
    fi
    check_fails "sites: without a rule a client does not reach the site" \
        client_exec c1 ping -c 2 -W 3 10.88.0.1

    once=$(server_logs sites)
    once=${once##*one-time password: }
    once=${once%% *}
    ip=$(server_ip sites)
    local -a web=(client_exec c1 curl -sS -m 20 --cacert /tmp/sites-ca.pem
        --resolve "$SMOKE_ID-sites:8443:$ip" -b /tmp/sites.jar -c /tmp/sites.jar)
    server_exec sites cat /config/certs/ca.pem | "$ENGINE" exec -i "$SMOKE_ID-c1" sh -c 'cat > /tmp/sites-ca.pem'
    client_exec c1 cp /dev/null /tmp/sites.jar
    "${web[@]}" -o /dev/null -H "Origin: $base" --data-urlencode name=admin \
        --data-urlencode "password=$once" "$base/login" >/dev/null 2>&1
    out=$("${web[@]}" "$base/password" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    "${web[@]}" -o /dev/null -H "Origin: $base" --data-urlencode "csrf=$csrf" \
        --data-urlencode "current=$once" --data-urlencode "new=$new_password" \
        --data-urlencode "repeat=$new_password" "$base/password" >/dev/null 2>&1
    out=$("${web[@]}" "$base/sites" 2>&1)
    check "sites: the Sites page lists the site's network" contains "$out" "10.88.0.0/24"
    out=$("${web[@]}" "$base/firewall" 2>&1)
    check "sites: the Firewall page lists the starting rule" contains "$out" \
        "From every VPN client to anywhere, any service"
    check "sites: the firewall checks where tunnel traffic comes from" \
        lacks "$out" "cannot check where tunnel traffic comes from"
    devices=$("${web[@]}" "$base/firewall?tab=devices" 2>&1)
    check "sites: the Devices tab lists c1, which the server's neighbor table holds" \
        contains "$devices" "<td class=\"mono\">$admin</td>"
    check "sites: the Devices tab lists the connected VPN clients" contains "$devices" "alice"
    check "sites: c1's row on the Devices tab has the id a search hit jumps to" \
        contains "$devices" "id=\"neighbor:$admin\""
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$(sites_post /firewall/scan/start "network=$admin/32")
    check "sites: an owner starts a scan of c1's address" \
        test "$out" == "303 $base/firewall?tab=devices&done=scanning"
    check "sites: the scan finds c1, ready to add to the draft" within 30 \
        panel_json_holds sites c1 "/firewall?tab=devices" "name=\"address\" value=\"$admin\""
    check "sites: a search for c1's address leads to its row on the Devices tab" \
        panel_json_holds sites c1 "/api/search?q=$admin" "\"href\":\"/firewall?tab=devices#neighbor:$admin\""
    check "sites: a search finds the pages by name" \
        panel_json_holds sites c1 "/api/search?q=firewall" "\"title\":\"Firewall\",\"detail\":\"Access\",\"href\":\"/firewall\""

    # The starting policy holds rules 1 and 2, so the rules added here are
    # 3 for one port, 4 for every client, 5 back to staff and 6 the deny.
    for port in 8181 8182; do
        "$ENGINE" exec -d "$SMOKE_ID-c2" sh -c \
            "printf 'HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n' | nc -l -p $port >/dev/null"
    done
    out=$(sites_post /firewall/rules/add action=allow from=clients to=network \
        to_value=10.88.0.0/24 service=entries tcp=8181 when=always place=top log=on)
    check "sites: an admin adds a rule for one port at the site" \
        test "$out" == "303 $base/firewall?done=edited"
    out=$(sites_post /firewall/apply)
    check "sites: an admin applies the port rule" test "$out" == "303 $base/firewall?done=applied"
    check "sites: a client reaches the port the rule opens" \
        client_exec c1 curl -sS -m 10 -o /dev/null http://10.88.0.1:8181/
    check_fails "sites: the port rule keeps the site's other ports closed" \
        client_exec c1 curl -sS -m 5 -o /dev/null http://10.88.0.1:8182/
    for i in $(seq 1 15); do
        out=$("${web[@]}" "$base/events?kind=firewall" 2>&1)
        [[ $out == *"TCP 8181"* ]] && break
        sleep 1
    done
    check "sites: Live events shows the connection the port rule logged" contains "$out" "TCP 8181"
    check "sites: the logged connection names its rule" contains "$out" "Rule 3"
    check "sites: the logged connection names its user" contains "$out" "alice"
    client_exec c2 sh -c 'nc 127.0.0.1 8182 </dev/null >/dev/null' >/dev/null 2>&1
    out=$(sites_post /firewall/rules/add action=allow from=clients to=network \
        to_value=10.88.0.0/24 service=any when=always place=top)
    check "sites: an admin adds a rule letting every client reach the site" \
        test "$out" == "303 $base/firewall?done=edited"
    out=$(sites_post /firewall/apply)
    check "sites: an admin applies the rule" test "$out" == "303 $base/firewall?done=applied"
    check "sites: a client reaches the site" client_exec c1 ping -c 2 -W 3 10.88.0.1
    out=$(server_exec sites nft list counter inet vpn_gateway pol_r4 2>&1)
    check "sites: the rule counts its hits" matches "$out" 'packets [1-9]'
    check_fails "sites: the site does not reach the client without a rule back" \
        client_exec c2 ping -c 2 -W 3 -I 10.88.0.1 "$alice_vpn"
    out=$(sites_post /firewall/rules/add action=allow from=network from_value=10.88.0.0/24 \
        to=group to_value=staff service=any when=always place=top)
    check "sites: an admin adds a rule letting the site reach the group staff" \
        test "$out" == "303 $base/firewall?done=edited"
    out=$(sites_post /firewall/apply)
    check "sites: an admin applies the rule back" test "$out" == "303 $base/firewall?done=applied"
    check "sites: the site reaches a member of staff" \
        client_exec c2 ping -c 2 -W 3 -I 10.88.0.1 "$alice_vpn"
    out=$(server_exec sites nft list table inet vpn_gateway 2>&1)
    check "sites: the firewall has the member's address for the group" holds_address "$out" "$alice_vpn"
    out=$(sites_post /firewall/rules/add action=deny from=group from_value=staff to=network \
        to_value=10.88.0.0/24 service=any when=always place=top)
    check "sites: an admin adds a rule keeping staff from the site" \
        test "$out" == "303 $base/firewall?done=edited"
    out=$(sites_post /firewall/apply)
    check "sites: an admin applies the deny rule" test "$out" == "303 $base/firewall?done=applied"
    check_fails "sites: the deny rule keeps a member of staff from the site" \
        client_exec c1 ping -c 2 -W 3 10.88.0.1
    out=$(sites_post /firewall/rules/change id=6 change=remove)
    check "sites: an admin removes the deny rule" test "$out" == "303 $base/firewall?done=edited"
    out=$(sites_post /firewall/apply)
    check "sites: an admin applies the removal" test "$out" == "303 $base/firewall?done=applied"
    check "sites: the member of staff reaches the site again" client_exec c1 ping -c 2 -W 3 10.88.0.1
    disconnect c1 >/dev/null 2>&1
    for i in $(seq 1 10); do
        out=$(server_exec sites nft list table inet vpn_gateway 2>&1)
        holds_address "$out" "$alice_vpn" >/dev/null || break
        sleep 1
    done
    check_fails "sites: the address leaves the group when the member disconnects" \
        holds_address "$out" "$alice_vpn"
    if bob_vpn=$(connect c1 sites "" "" bob); then
        pass "sites: a user outside staff connects"
        check "sites: a user outside staff reaches the site by the rule for every client" \
            client_exec c1 ping -c 2 -W 3 10.88.0.1
        check_fails "sites: the site does not reach a user outside staff" \
            client_exec c2 ping -c 2 -W 3 -I 10.88.0.1 "$bob_vpn"
    else
        fail "sites: a user outside staff connects" "$bob_vpn"
    fi
    disconnect c1 >/dev/null 2>&1
    server_exec sites cp /config/panel/firewall-policy.json /tmp/firewall-policy.json
    server_exec sites sh -c 'printf "{" >/config/panel/firewall-policy.json'
    check_fails "sites: a session the firewall policy cannot take in is refused" \
        connect c1 sites "" "" bob
    disconnect c1 >/dev/null 2>&1
    out=$(server_logs sites)
    check "sites: the log says why the session was refused" contains "$out" \
        "the firewall policy could not take in this session, so it is refused"
    server_exec sites cp /tmp/firewall-policy.json /config/panel/firewall-policy.json

    out=$(server_exec sites nft list set inet vpn_gateway site_closed4 2>&1)
    check "sites: the site's network stays inside the VPN" contains "$out" "10.88.0.0/24"
    if [[ ${SMOKE_INTERNET:-1} == 1 ]]; then
        check_fails "sites: the site does not reach the internet while its egress is off" \
            client_exec c2 curl -sS -m 10 -o /dev/null --interface 10.88.0.1 https://1.1.1.1/
    fi
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode user=site1 --data-urlencode on=on \
        "$base/sites/egress" 2>&1)
    check "sites: an admin lets the site's networks out" test "$out" == "303 $base/sites?done=3"
    out=$(server_exec sites nft list set ip vpn_gateway site_egress 2>&1)
    check "sites: the firewall translates the site's network on the way out" contains "$out" "10.88.0.0/24"
    if [[ ${SMOKE_INTERNET:-1} == 1 ]]; then
        check "sites: the site reaches the internet once its egress is on" \
            client_exec c2 curl -sS -m 10 -o /dev/null --interface 10.88.0.1 https://1.1.1.1/
    fi
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode change=groups --data-urlencode name=bob \
        --data-urlencode groups=staff "$base/users/change" 2>&1)
    check "sites: an admin puts bob in staff on the VPN users page" test "$out" == "303 $base/users?done=groups"
    out=$(server_exec sites cat /config/ocpasswd 2>&1)
    check "sites: the password file names bob's new group" contains "$out" "bob:staff:"
    check "sites: the password file's lock is gone" server_exec sites test ! -e /config/ocpasswd.tmp
    if bob_vpn=$(connect c1 sites "" "" bob); then
        pass "sites: bob signs in with the same password after the change"
        check "sites: the site reaches bob as a member of staff" \
            client_exec c2 ping -c 2 -W 3 -I 10.88.0.1 "$bob_vpn"
    else
        fail "sites: bob signs in with the same password after the change" "$bob_vpn"
    fi
    disconnect c1 >/dev/null 2>&1
    disconnect c2 >/dev/null 2>&1
    out=$(server_exec sites cat /config/panel/audit.log 2>&1)
    check "sites: the audit log records the rule from every client" contains "$out" \
        "allow every VPN client to 10.88.0.0/24, any service"
    check "sites: the audit log records the rule back to staff" contains "$out" \
        "allow 10.88.0.0/24 to group staff, any service"
    check "sites: the audit log records each apply" contains "$out" "applied the firewall policy"
    check "sites: the audit log records the egress" contains "$out" \
        "let the networks site1 publishes reach beyond the VPN"
    check "sites: the audit log records bob's new group" contains "$out" \
        "set the groups of bob to staff"
    stop_server sites
}

# Site-to-site rules with the panel off: a rule written by hand into
# /config/panel/site-rules.json becomes the firewall policy's first rule at
# start, a client reaches the site's network, and the site does not reach the
# client.
smoke_sites_by_hand() {
    sites_by_hand siteshand nftables
}

# sites_by_hand <server> <firewall> starts <server> with the panel off on
# the firewall named, nftables or iptables, after writing a site rule by
# hand, and checks the policy's set of the rule's destination, then that a
# client reaches the site through it and the site does not reach the
# client.
sites_by_hand() {
    local out vpn server=$1 firewall=$2 label="sites by hand ($2)"
    "$ENGINE" volume create "$SMOKE_ID-$server-config" >/dev/null
    "$ENGINE" run --rm -v "$SMOKE_ID-$server-config:/config" "$CLIENT_IMAGE" sh -c '
        mkdir -p /config/config-per-user /config/panel &&
        printf "iroute = 10.88.0.0/24\n" >/config/config-per-user/site1 &&
        printf "%s\n" "$0" >/config/panel/site-rules.json' \
        '{"rules":[{"id":1,"from":"clients","to":{"network":"10.88.0.0/24"},"by":"smoke","created":0}],"egress":[]}' \
        >/dev/null
    start_server "$server" "FIREWALL_BACKEND=$firewall"
    check "$label: server starts with the panel off" wait_ready "$server" || return 1
    case $firewall in
        nftables) out=$(server_exec "$server" nft list set inet vpn_gateway pol_1_d4 2>&1) ;;
        *) out=$(server_exec "$server" ipset list pol_1_d4 2>&1) ;;
    esac
    check "$label: the firewall policy takes in the rule written by hand" \
        contains "$out" "10.88.0.0/24"
    check "$label: the site's user added" add_named_user "$server" site1
    check "$label: a client's user added" add_named_user "$server" alice
    if out=$(connect c2 "$server" "" "" site1); then
        pass "$label: the site's router connects"
    else
        fail "$label: the site's router connects" "$out"
        stop_server "$server"
        return 0
    fi
    check "$label: the site has 10.88.0.1" client_exec c2 ip addr replace 10.88.0.1/32 dev lo
    if vpn=$(connect c1 "$server" "" "" alice); then
        pass "$label: a client connects"
        check "$label: the client reaches the site" client_exec c1 ping -c 2 -W 3 10.88.0.1
        check_fails "$label: the site does not reach the client" \
            client_exec c2 ping -c 2 -W 3 -I 10.88.0.1 "$vpn"
    else
        fail "$label: a client connects" "$vpn"
    fi
    disconnect c1 >/dev/null 2>&1
    disconnect c2 >/dev/null 2>&1
    client_exec c2 ip addr del 10.88.0.1/32 dev lo >/dev/null 2>&1
    stop_server "$server"
}

# Site routes in split-tunnel mode with the panel off: a rule written by
# hand lets the group staff reach 10.88.0.0/24, which site1 publishes. staff
# sets no routes of its own, so once a start sees the users, a member's own
# file holds the server's route and the site's, the member sends both into
# the tunnel and a user outside staff neither, and a member whose own file
# sets a route keeps it and gains the site's but not the server's, which
# their own route stands instead of.
smoke_site_routes() {
    local out
    "$ENGINE" volume create "$SMOKE_ID-sroutes-config" >/dev/null
    "$ENGINE" run --rm -v "$SMOKE_ID-sroutes-config:/config" "$CLIENT_IMAGE" sh -c '
        mkdir -p /config/config-per-user /config/config-per-group /config/panel &&
        printf "iroute = 10.88.0.0/24\n" >/config/config-per-user/site1 &&
        printf "route = 10.77.0.0/16\n" >/config/config-per-user/keeper &&
        printf "%s\n" "$0" >/config/panel/site-rules.json' \
        '{"rules":[{"id":1,"from":{"group":"staff"},"to":{"network":"10.88.0.0/24"},"by":"smoke","created":0}],"egress":[]}' \
        >/dev/null
    start_server sroutes TUNNEL_MODE=split-include TUNNEL_ROUTES=10.99.0.0/16
    check "site routes: server starts in split-tunnel mode" wait_ready sroutes || return 1
    check "site routes: the site's user added" add_named_user sroutes site1
    check "site routes: a member of staff added" add_named_user sroutes "$SMOKE_USER" staff
    check "site routes: a member of staff with a route of their own added" \
        add_named_user sroutes keeper staff
    check "site routes: a user outside staff added" add_named_user sroutes outsider
    stop_server sroutes
    start_server sroutes TUNNEL_MODE=split-include TUNNEL_ROUTES=10.99.0.0/16
    check "site routes: server starts again with the users" wait_ready sroutes || return 1
    check "site routes: staff, which sets no routes of its own, gets no file" \
        server_exec sroutes test ! -e /config/config-per-group/staff
    out=$(server_exec sroutes cat "/config/config-per-user/$SMOKE_USER" 2>&1)
    check "site routes: a member's file gets the site's route" contains "$out" "route = 10.88.0.0/24"
    check "site routes: a member's file keeps the server's route" contains "$out" "route = 10.99.0.0/16"
    out=$(server_exec sroutes cat /config/config-per-user/keeper 2>&1)
    check "site routes: a member's own route stays in their file" contains "$out" "route = 10.77.0.0/16"
    check "site routes: the member's file gets the site's route" contains "$out" "route = 10.88.0.0/24"
    check "site routes: the member's file does not take the server's route" lacks "$out" "10.99.0.0/16"
    if out=$(connect c1 sroutes); then
        pass "site routes: a member of staff connects"
        check "site routes: the member sends the site into the tunnel" \
            contains "$(route_dev c1 -4 10.88.0.1)" "dev tun0"
        check "site routes: the member sends the server's route into the tunnel" \
            contains "$(route_dev c1 -4 10.99.0.1)" "dev tun0"
    else
        fail "site routes: a member of staff connects" "$out"
    fi
    disconnect c1 >/dev/null 2>&1
    if out=$(connect c1 sroutes "" "" outsider); then
        pass "site routes: a user outside staff connects"
        check "site routes: the user outside staff keeps the site out of the tunnel" \
            lacks "$(route_dev c1 -4 10.88.0.1)" "dev tun0"
    else
        fail "site routes: a user outside staff connects" "$out"
    fi
    disconnect c1 >/dev/null 2>&1
    if out=$(connect c1 sroutes "" "" keeper); then
        pass "site routes: the member with a route of their own connects"
        check "site routes: their own route goes into the tunnel" \
            contains "$(route_dev c1 -4 10.77.0.1)" "dev tun0"
        check "site routes: the site goes into their tunnel" \
            contains "$(route_dev c1 -4 10.88.0.1)" "dev tun0"
        check "site routes: the server's route stays out of their tunnel" \
            lacks "$(route_dev c1 -4 10.99.0.1)" "dev tun0"
    else
        fail "site routes: the member with a route of their own connects" "$out"
    fi
    disconnect c1 >/dev/null 2>&1
    stop_server sroutes
}

# A server behind a load balancer: haproxy passes the VPN's port on with the
# PROXY protocol and health checks it, ocserv sees the client's own address,
# a block made on the Bans page refuses the client although its connections
# reach the server from the balancer, dynamic DNS switched on from the
# Settings page tells the client at its next connection to look the server's
# name up again on every reconnect, and a drain time saved there reaches
# ocserv with a reload: a stop closes the port while sessions last for that
# time, with the panel's helper not started again meanwhile.
smoke_balancer() {
    local out i csrf once ip lb admin client started took stopper base=https://$SMOKE_ID-lb:8443
    local new_password=smoke-lb-password-1
    admin=$(server_ip c1)
    client=$(server_ip c2)
    start_server lb PANEL_ENABLED=true PROXY_PROTOCOL=true "PANEL_LAN_NETWORKS=$admin/32"
    check "balancer: server starts with the PROXY protocol on" wait_ready lb || return 1
    for i in $(seq 1 20); do
        out=$(server_logs lb)
        [[ $out == *"panel: serving https on port 8443"* ]] && break
        sleep 1
    done
    check "balancer: user added" add_user lb
    ip=$(server_ip lb)
    "$ENGINE" run -d --name "$SMOKE_ID-haproxy" --network "$SMOKE_NET" "$CLIENT_IMAGE" sleep 3600 >/dev/null
    check "balancer: haproxy installed" client_exec haproxy apk add --no-cache --quiet haproxy
    printf '%s\n' 'defaults' '    mode tcp' '    timeout connect 5s' '    timeout client 1h' \
        '    timeout server 1h' 'frontend vpn' '    bind :4443' '    default_backend ocserv' \
        'backend ocserv' "    server vpn1 $ip:4443 send-proxy-v2 check check-send-proxy inter 2s" \
        | "$ENGINE" exec -i "$SMOKE_ID-haproxy" sh -c 'cat > /etc/haproxy/haproxy.cfg'
    "$ENGINE" exec -d "$SMOKE_ID-haproxy" haproxy -f /etc/haproxy/haproxy.cfg
    for i in $(seq 1 20); do
        out=$(client_exec haproxy netstat -ltn 2>&1)
        [[ $out == *":4443 "* ]] && break
        sleep 1
    done
    lb=$(server_ip haproxy)
    if out=$(CLIENT_OPTIONS=-v connect_via "$lb" c2 lb); then
        pass "balancer: c2 connects through the balancer"
    else
        fail "balancer: c2 connects through the balancer" "$out"
    fi
    out=$(client_exec c2 cat /tmp/openconnect.log 2>&1)
    check "balancer: c2's verbose log lists the server's headers" contains "$out" "X-CSTP-Version: 1"
    check "balancer: by default c2 is not told the server's name is dynamic DNS" lacks "$out" \
        "X-CSTP-DynDNS"
    out=$(server_logs lb)
    check "balancer: ocserv logs c2's own address, not the balancer's" contains "$out" \
        "connected from $client,"
    check "balancer: health checks with the PROXY protocol leave no errors" lacks "$out" \
        "could not parse proxy protocol header"
    out=$(server_exec lb occtl show users 2>&1)
    check "balancer: the session shows c2's own address" contains "$out" " $client "

    once=$(server_logs lb)
    once=${once##*one-time password: }
    once=${once%% *}
    local -a web=(client_exec c1 curl -sS -m 20 --cacert /tmp/lb-ca.pem
        --resolve "$SMOKE_ID-lb:8443:$ip" -b /tmp/lb.jar -c /tmp/lb.jar)
    server_exec lb cat /config/certs/ca.pem | "$ENGINE" exec -i "$SMOKE_ID-c1" sh -c 'cat > /tmp/lb-ca.pem'
    client_exec c1 cp /dev/null /tmp/lb.jar
    "${web[@]}" -o /dev/null -H "Origin: $base" --data-urlencode name=admin \
        --data-urlencode "password=$once" "$base/login" >/dev/null 2>&1
    out=$("${web[@]}" "$base/password" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    "${web[@]}" -o /dev/null -H "Origin: $base" --data-urlencode "csrf=$csrf" \
        --data-urlencode "current=$once" --data-urlencode "new=$new_password" \
        --data-urlencode "repeat=$new_password" "$base/password" >/dev/null 2>&1
    out=$("${web[@]}" "$base/" 2>&1)
    check "balancer: the dashboard names the container" contains "$out" \
        "You are managing container $SMOKE_ID-lb at $SMOKE_ID-lb."
    out=$("${web[@]}" "$base/settings/load-balancer" 2>&1)
    check "balancer: the Settings page shows the load balancer settings" contains "$out" \
        "PROXY protocol from a load balancer"
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode tab=load-balancer \
        --data-urlencode SERVER_DRAIN_MS=4000 "$base/settings" 2>&1)
    check "balancer: a drain time saved on the Settings page is applied with a reload" \
        test "$out" == "303 $base/settings/load-balancer?done=reloaded"
    out=$(server_exec lb cat /run/ocserv/ocserv.conf 2>&1)
    check "balancer: the running configuration has the drain time" contains "$out" "server-drain-ms = 4000"
    out=$("${web[@]}" "$base/settings" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode DYNAMIC_DNS=true "$base/settings" 2>&1)
    check "balancer: dynamic DNS saved on the Settings page is applied with a reload" \
        test "$out" == "303 $base/settings?done=reloaded"
    out=$(server_exec lb cat /run/ocserv/ocserv.conf 2>&1)
    check "balancer: the running configuration has dynamic DNS" contains "$out" \
        "listen-host-is-dyndns = true"
    check "balancer: the running configuration keeps the drain time" contains "$out" \
        "server-drain-ms = 4000"
    out=$("${web[@]}" "$base/bans" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode "network=$client" \
        --data-urlencode duration=lifted "$base/bans/block" 2>&1)
    check "balancer: an admin blocks c2" test "$out" == "303 $base/bans?done=2"
    check "balancer: c2's session through the balancer ends" tun_gone c2
    disconnect c2 >/dev/null 2>&1
    check_fails "balancer: the VPN refuses c2 through the balancer" connect_via "$lb" c2 lb
    disconnect c2 >/dev/null 2>&1
    out=$(server_logs lb)
    check "balancer: the session script names the block" contains "$out" \
        "refused user $SMOKE_USER from $client: $client/32 is on the admin panel's blocklist"
    out=$("${web[@]}" "$base/bans" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode "network=$client/32" "$base/bans/unblock" 2>&1)
    check "balancer: an admin lifts the block" test "$out" == "303 $base/bans?done=3"
    if out=$(CLIENT_OPTIONS=-v connect_via "$lb" c2 lb); then
        pass "balancer: c2 connects through the balancer again once the block is lifted"
    else
        fail "balancer: c2 connects through the balancer again once the block is lifted" "$out"
    fi
    out=$(client_exec c2 cat /tmp/openconnect.log 2>&1)
    check "balancer: c2 is told to look the server's name up again on every reconnect" \
        contains "$out" "X-CSTP-DynDNS: true"

    # c2 notes the second its tunnel ends, so how long the session lasts does
    # not depend on how soon the engine runs a later exec.
    "$ENGINE" exec -d "$SMOKE_ID-c2" sh -c \
        'while [ -e /sys/class/net/tun0 ]; do sleep 0.1; done; date +%s >/tmp/tun-ended'
    started=$(date +%s)
    "$ENGINE" stop -t 30 "$SMOKE_ID-lb" >/dev/null 2>&1 &
    stopper=$!
    sleep 2
    check "balancer: a stop closes the VPN port at once" client_exec c1 sh -c \
        "curl -sk -m 3 -o /dev/null 'https://$ip:4443/'; [ \$? -eq 7 ]"
    wait "$stopper"
    took=$(($(date +%s) - started))
    check "balancer: the stop waits for the drain time" test "$took" -ge 4
    check "balancer: c2's session ends after the drain time" tun_gone c2
    check "balancer: c2's session lasts into the drain time" client_exec c2 sh -c \
        'test "$(($(cat /tmp/tun-ended) - $1))" -ge 4' sh "$started"
    disconnect c2 >/dev/null 2>&1
    out=$(server_logs lb)
    check "balancer: ocserv logs the drain time" contains "$out" \
        "termination request received; waiting 4000 ms"
    check "balancer: the panel's helper is not started again while the container stops" \
        lacks "$out" "starting it again"
    out=$("$ENGINE" inspect -f '{{.State.ExitCode}}' "$SMOKE_ID-lb" 2>&1)
    check "balancer: the container stops with status 0" test "$out" == 0
    "$ENGINE" rm -f "$SMOKE_ID-haproxy" >/dev/null 2>&1
    stop_server lb
}

# Certificate sign-in with AUTH_MODE. The first start creates the client CA
# and its revocation list. With certificate alone, a client signs in with a
# certificate from that CA and is refused without one, and a revoked
# certificate is refused once ocserv reloads. With either, the password or the
# certificate alone signs in. With both, the certificate needs the password.
# A connect hook logs the AUTH_METHOD each session's script is given.
smoke_certificates() {
    local out
    start_server certs AUTH_MODE=certificate
    check "certificates: server starts with certificate sign-in" wait_ready certs || return 1
    check "certificates: a connect hook logs how each session signs in" log_sign_ins certs
    out=$(server_exec certs ls /config/certs 2>&1)
    check "certificates: the client CA is created" contains "$out" "client-ca.pem"
    check "certificates: its revocation list is created" contains "$out" "client-crl.pem"
    check "certificates: user added" add_user certs
    check "certificates: a certificate is issued from the client CA" \
        issue_client_cert certs c1 "$SMOKE_USER" /tmp/smoke
    if out=$(connect_with_cert /tmp/smoke c1 certs); then
        pass "certificates: a client signs in with its certificate"
    else
        fail "certificates: a client signs in with its certificate" "$out"
    fi
    check "certificates: the session script is told a certificate signed it in" \
        within 10 logged certs "hook: $SMOKE_USER signed in by certificate."
    disconnect c1 >/dev/null 2>&1
    check_fails "certificates: a client without a certificate is refused" connect c1 certs
    disconnect c1 >/dev/null 2>&1
    check "certificates: the certificate is revoked" revoke_client_cert certs "$SMOKE_USER"
    check_fails "certificates: a revoked certificate is refused" connect_with_cert /tmp/smoke c1 certs
    disconnect c1 >/dev/null 2>&1
    stop_server certs

    start_server certs AUTH_MODE=either
    check "certificates: server starts with either method" wait_ready certs || return 1
    if out=$(connect c1 certs); then
        pass "certificates: with either, the password alone signs in"
    else
        fail "certificates: with either, the password alone signs in" "$out"
    fi
    check "certificates: with either, the session script is told a password signed it in" \
        within 10 logged certs "hook: $SMOKE_USER signed in by plain."
    disconnect c1 >/dev/null 2>&1
    check "certificates: a second certificate is issued" issue_client_cert certs c1 "$SMOKE_USER" /tmp/smoke2
    if out=$(connect_with_cert /tmp/smoke2 c1 certs "" "" "$SMOKE_USER" wrong-password-1); then
        pass "certificates: with either, the certificate alone signs in"
    else
        fail "certificates: with either, the certificate alone signs in" "$out"
    fi
    check "certificates: with either, the session script is told a certificate signed it in" \
        within 10 logged certs "hook: $SMOKE_USER signed in by certificate."
    disconnect c1 >/dev/null 2>&1
    stop_server certs

    start_server certs AUTH_MODE=both
    check "certificates: server starts with both methods" wait_ready certs || return 1
    if out=$(connect_with_cert /tmp/smoke2 c1 certs); then
        pass "certificates: with both, the certificate and the password sign in"
    else
        fail "certificates: with both, the certificate and the password sign in" "$out"
    fi
    check "certificates: with both, the session script is told both signed it in" \
        within 10 logged certs "hook: $SMOKE_USER signed in by certificate+plain."
    disconnect c1 >/dev/null 2>&1
    check_fails "certificates: with both, the certificate and a wrong password are refused" \
        connect_with_cert /tmp/smoke2 c1 certs "" "" "$SMOKE_USER" wrong-password-1
    disconnect c1 >/dev/null 2>&1
    check_fails "certificates: with both, the password without a certificate is refused" connect c1 certs
    disconnect c1 >/dev/null 2>&1
    stop_server certs
}

# Client certificates from the panel: an admin issues a key file in each
# encryption and a certificate for a signing request, and a client signs in
# with each; a request with a weak key is refused; a revoked certificate and
# a locked user's certificate are refused, and unlocking lets the user in.
smoke_panel_certificates() {
    local out i csrf once ip admin phrase des_phrase p12 serial pem subject
    local base=https://$SMOKE_ID-pcerts:8443 new_password=smoke-pcerts-password-1
    admin=$(server_ip c1)
    start_server pcerts PANEL_ENABLED=true AUTH_MODE=certificate "PANEL_LAN_NETWORKS=$admin/32"
    check "panel certificates: server starts with certificate sign-in" wait_ready pcerts || return 1
    for i in $(seq 1 20); do
        out=$(server_logs pcerts)
        [[ $out == *"panel: serving https on port 8443"* ]] && break
        sleep 1
    done
    check "panel certificates: user added" add_user pcerts
    ip=$(server_ip pcerts)
    once=$(server_logs pcerts)
    once=${once##*one-time password: }
    once=${once%% *}
    local -a web=(client_exec c1 curl -sS -m 60 --cacert /tmp/pcerts-ca.pem
        --resolve "$SMOKE_ID-pcerts:8443:$ip" -b /tmp/pcerts.jar -c /tmp/pcerts.jar)
    server_exec pcerts cat /config/certs/ca.pem | "$ENGINE" exec -i "$SMOKE_ID-c1" sh -c 'cat > /tmp/pcerts-ca.pem'
    client_exec c1 cp /dev/null /tmp/pcerts.jar
    "${web[@]}" -o /dev/null -H "Origin: $base" --data-urlencode name=admin \
        --data-urlencode "password=$once" "$base/login" >/dev/null 2>&1
    out=$("${web[@]}" "$base/password" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    "${web[@]}" -o /dev/null -H "Origin: $base" --data-urlencode "csrf=$csrf" \
        --data-urlencode "current=$once" --data-urlencode "new=$new_password" \
        --data-urlencode "repeat=$new_password" "$base/password" >/dev/null 2>&1
    out=$("${web[@]}" "$base/certificates" 2>&1)
    check "panel certificates: the Certificates page offers to issue one" contains "$out" "Issue a certificate"
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}

    out=$("${web[@]}" -H "Origin: $base" --data-urlencode "csrf=$csrf" --data-urlencode "user=$SMOKE_USER" \
        --data-urlencode how=key_file --data-urlencode cipher=aes256 "$base/certificates/issue" 2>&1)
    check "panel certificates: a key file is issued" contains "$out" "Download $SMOKE_USER.p12"
    phrase=${out#*id=\"key-passphrase\">}
    phrase=${phrase%%<*}
    serial=${out#*Serial number <span class=\"mono\">}
    serial=${serial%%<*}
    p12=${out#*data:application/x-pkcs12;base64,}
    p12=${p12%%\"*}
    printf '%s' "$p12" | "$ENGINE" exec -i "$SMOKE_ID-c1" sh -c 'base64 -d > /tmp/aes.p12'
    if out=$(connect_with_options "--certificate=/tmp/aes.p12 --key-password=$phrase" c1 pcerts); then
        pass "panel certificates: a client signs in with an AES-256 key file"
    else
        fail "panel certificates: a client signs in with an AES-256 key file" "$out"
    fi
    disconnect c1 >/dev/null 2>&1

    out=$("${web[@]}" -H "Origin: $base" --data-urlencode "csrf=$csrf" --data-urlencode "user=$SMOKE_USER" \
        --data-urlencode how=key_file --data-urlencode cipher=triple_des "$base/certificates/issue" 2>&1)
    des_phrase=${out#*id=\"key-passphrase\">}
    des_phrase=${des_phrase%%<*}
    p12=${out#*data:application/x-pkcs12;base64,}
    p12=${p12%%\"*}
    printf '%s' "$p12" | "$ENGINE" exec -i "$SMOKE_ID-c1" sh -c 'base64 -d > /tmp/des.p12'
    if out=$(connect_with_options "--certificate=/tmp/des.p12 --key-password=$des_phrase" c1 pcerts); then
        pass "panel certificates: a client signs in with a 3DES key file"
    else
        fail "panel certificates: a client signs in with a 3DES key file" "$out"
    fi
    disconnect c1 >/dev/null 2>&1

    client_exec c1 sh -c 'openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -keyout /tmp/req-key.pem -subj "/CN=someone-else" -out /tmp/req.pem 2>/dev/null'
    out=$("${web[@]}" -H "Origin: $base" --data-urlencode "csrf=$csrf" --data-urlencode "user=$SMOKE_USER" \
        --data-urlencode how=request --data-urlencode cipher=aes256 --data-urlencode request@/tmp/req.pem \
        "$base/certificates/issue" 2>&1)
    check "panel certificates: a signing request is signed" contains "$out" "Download $SMOKE_USER-cert.pem"
    pem=${out#*data:application/x-pem-file;base64,}
    pem=${pem%%\"*}
    printf '%s' "$pem" | "$ENGINE" exec -i "$SMOKE_ID-c1" sh -c 'base64 -d > /tmp/req-cert.pem'
    subject=$(client_exec c1 openssl x509 -in /tmp/req-cert.pem -noout -subject 2>&1)
    check "panel certificates: the certificate names the user" contains "$subject" "CN=$SMOKE_USER"
    check "panel certificates: the request's own name is dropped" lacks "$subject" "someone-else"
    if out=$(connect_with_options "--certificate=/tmp/req-cert.pem --sslkey=/tmp/req-key.pem" c1 pcerts); then
        pass "panel certificates: a client signs in with the key of its signing request"
    else
        fail "panel certificates: a client signs in with the key of its signing request" "$out"
    fi
    disconnect c1 >/dev/null 2>&1
    client_exec c1 sh -c 'openssl req -new -newkey rsa:1024 -nodes -keyout /tmp/weak-key.pem \
        -subj "/CN=weak" -out /tmp/weak.pem 2>/dev/null'
    out=$("${web[@]}" -H "Origin: $base" --data-urlencode "csrf=$csrf" --data-urlencode "user=$SMOKE_USER" \
        --data-urlencode how=request --data-urlencode cipher=aes256 --data-urlencode request@/tmp/weak.pem \
        "$base/certificates/issue" 2>&1)
    check "panel certificates: a request with an RSA 1024 key is refused" contains "$out" "is too weak"

    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode "serial=$serial" "$base/certificates/revoke" 2>&1)
    check "panel certificates: the AES-256 key file's certificate is revoked" test "$out" == \
        "303 $base/certificates?done=revoked"
    check_fails "panel certificates: the revoked certificate is refused" \
        connect_with_options "--certificate=/tmp/aes.p12 --key-password=$phrase" c1 pcerts
    disconnect c1 >/dev/null 2>&1

    out=$("${web[@]}" -o /tmp/pcerts-answer.html -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode change=lock --data-urlencode "name=$SMOKE_USER" \
        "$base/users/change" 2>&1)
    check "panel certificates: the user is locked" answered c1 /tmp/pcerts-answer.html "$out" \
        "303 $base/users?done=lock"
    check_fails "panel certificates: a locked user's certificate is refused" \
        connect_with_options "--certificate=/tmp/des.p12 --key-password=$des_phrase" c1 pcerts
    disconnect c1 >/dev/null 2>&1
    out=$(server_logs pcerts)
    check "panel certificates: the session script names the lock" contains "$out" \
        "refused user $SMOKE_USER from $admin: $SMOKE_USER is locked"
    out=$("${web[@]}" -o /tmp/pcerts-answer.html -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode change=unlock --data-urlencode "name=$SMOKE_USER" \
        "$base/users/change" 2>&1)
    check "panel certificates: the user is unlocked" answered c1 /tmp/pcerts-answer.html "$out" \
        "303 $base/users?done=unlock"
    if out=$(connect_with_options "--certificate=/tmp/des.p12 --key-password=$des_phrase" c1 pcerts); then
        pass "panel certificates: the unlocked user signs in with the certificate again"
    else
        fail "panel certificates: the unlocked user signs in with the certificate again" "$out"
    fi
    disconnect c1 >/dev/null 2>&1
    out=$(server_exec pcerts cat /config/panel/audit.log 2>&1)
    check "panel certificates: the audit log records the key file" contains "$out" \
        "issued a certificate for $SMOKE_USER in a key file encrypted with AES-256"
    check "panel certificates: the audit log records the revocation" contains "$out" \
        "revoked the certificate $serial of $SMOKE_USER"
    check "panel certificates: the audit log keeps no passphrase" lacks "$out" "$phrase"
    stop_server pcerts
}

# A client CA of the admin's own, mounted read-only as the how-to shows,
# signs VPN users' certificates. The container makes none of its own, and the
# revocation list it writes at start and client-crl writes from the command
# line are signed with the admin's key. The panel issues a key file from that
# CA, a client signs in with it, and the client is refused once the panel
# revokes it.
smoke_own_ca() {
    local out csrf phrase serial p12 admin ip base=https://$SMOKE_ID-ownca:8443
    local password=smoke-ownca-password-1 ca=$SMOKE_ID-ownca-ca
    admin=$(server_ip c1)
    "$ENGINE" volume create "$ca" >/dev/null
    check "own CA: the admin makes a client CA" "$ENGINE" run --rm --entrypoint sh -v "$ca:/vpn-ca" "$IMAGE" -c '
        set -e
        printf "cn = \"Admin VPN CA\"\nexpiration_days = 30\nca\ncert_signing_key\ncrl_signing_key\n" >/tmp/ca.tmpl
        certtool --generate-privkey --key-type=ecdsa --curve=secp256r1 \
            --outfile /vpn-ca/client-ca-key.pem >/dev/null 2>&1
        certtool --generate-self-signed --load-privkey /vpn-ca/client-ca-key.pem --template /tmp/ca.tmpl \
            --outfile /vpn-ca/client-ca.pem >/dev/null 2>&1' || return 1
    MOUNT=$ca:/vpn-ca:ro start_server ownca PANEL_ENABLED=true AUTH_MODE=certificate \
        "PANEL_LAN_NETWORKS=$admin/32" CLIENT_CA_CERT=/vpn-ca/client-ca.pem CLIENT_CA_KEY=/vpn-ca/client-ca-key.pem
    check "own CA: server starts with the admin's client CA" wait_ready ownca || return 1
    out=$(server_exec ownca ls /config/certs 2>&1)
    check "own CA: the container makes no client CA of its own" lacks "$out" "client-ca"
    check "own CA: the revocation list stays in /config/certs" contains "$out" "client-crl.pem"
    out=$(server_exec ownca certtool --crl-info --infile /config/certs/client-crl.pem 2>&1)
    check "own CA: the admin's CA signs the revocation list" contains "$out" "CN=Admin VPN CA"
    check "own CA: client-crl signs the list with the admin's key from the command line" \
        server_exec ownca /usr/local/libexec/ocserv-docker/client-crl /config/certs

    for _ in $(seq 1 20); do
        [[ $(server_logs ownca) == *"panel: serving https on port 8443"* ]] && break
        sleep 1
    done
    check "own CA: user added" add_user ownca
    check "own CA: the first owner sets a password" panel_sign_in ownca c1 "$password" || return 1
    ip=$(server_ip ownca)
    local -a web=(client_exec c1 curl -sS -m 60 --cacert /tmp/ownca-ca.pem
        --resolve "$SMOKE_ID-ownca:8443:$ip" -b /tmp/ownca.jar -c /tmp/ownca.jar)
    out=$("${web[@]}" "$base/certificates" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -H "Origin: $base" --data-urlencode "csrf=$csrf" --data-urlencode "user=$SMOKE_USER" \
        --data-urlencode how=key_file --data-urlencode cipher=aes256 "$base/certificates/issue" 2>&1)
    check "own CA: the panel issues a key file" contains "$out" "Download $SMOKE_USER.p12"
    phrase=${out#*id=\"key-passphrase\">}
    phrase=${phrase%%<*}
    serial=${out#*Serial number <span class=\"mono\">}
    serial=${serial%%<*}
    p12=${out#*data:application/x-pkcs12;base64,}
    p12=${p12%%\"*}
    printf '%s' "$p12" | "$ENGINE" exec -i "$SMOKE_ID-c1" sh -c 'base64 -d > /tmp/own.p12'
    out=$(client_exec c1 sh -c 'openssl pkcs12 -in /tmp/own.p12 -passin "pass:$0" -nokeys -clcerts |
        openssl x509 -noout -issuer -nameopt RFC2253' "$phrase" 2>&1)
    check "own CA: the admin's CA issued the key file's certificate" contains "$out" "CN=Admin VPN CA"
    if out=$(connect_with_options "--certificate=/tmp/own.p12 --key-password=$phrase" c1 ownca); then
        pass "own CA: a client signs in with a certificate from the admin's CA"
    else
        fail "own CA: a client signs in with a certificate from the admin's CA" "$out"
    fi
    disconnect c1 >/dev/null 2>&1
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode "serial=$serial" "$base/certificates/revoke" 2>&1)
    check "own CA: the panel revokes the certificate" test "$out" == "303 $base/certificates?done=revoked"
    check_fails "own CA: the revoked certificate is refused" \
        connect_with_options "--certificate=/tmp/own.p12 --key-password=$phrase" c1 ownca
    disconnect c1 >/dev/null 2>&1
    stop_server ownca
}

# section <function> [<argument>...] runs one group of checks where -e does
# not apply, so a failed check reports and the run goes on. A group that
# returns non-zero after a failed check of its own has that failure
# counted already; one that returns non-zero without one counts as a
# failure of its own.
# within <seconds> <command> [<argument>...] runs the command once a second
# until it succeeds, and fails with the command's last output when it has not
# within that many seconds.
within() {
    local seconds=$1 out=""
    shift
    for _ in $(seq 1 "$seconds"); do
        out=$("$@" 2>&1) && return 0
        sleep 1
    done
    printf 'not within %s s: %s\n' "$seconds" "$out"
    return 1
}

# logged <server> <text> passes when the server's log holds the text, and
# else prints the log's last lines.
logged() {
    local out
    out=$(server_logs "$1")
    [[ $out == *"$2"* ]] && return 0
    printf 'no "%s" in the log of %s, which ends:\n%s\n' "$2" "$1" "$(tail -n 10 <<<"$out")"
    return 1
}

# answered <client> <file> <answer> <expected> passes when curl's answer,
# "<status> <redirect>", is the one expected, and else prints it with the text
# of the page the client kept in <file>.
answered() {
    [[ $3 == "$4" ]] && return 0
    printf 'answered %s, not %s; the page said:\n' "$3" "$4"
    client_exec "$1" sh -c 'sed -e "s/<[^>]*>/ /g" "$0" | tr -s " \n\t" "   " | cut -c1-2000' "$2"
    return 1
}

# served_serial <address> <name> prints the serial number of the certificate
# the panel at <address>:8443 serves for <name>, as c1's openssl reads it.
served_serial() {
    client_exec c1 sh -c 'openssl s_client -connect "$0:8443" -servername "$1" </dev/null 2>/dev/null |
        openssl x509 -noout -serial' "$1" "$2"
}

# serves_serial <address> <name> <serial> passes when the panel at
# <address>:8443 serves the certificate with that serial number.
serves_serial() {
    local out
    out=$(served_serial "$1" "$2")
    [[ $out == "$3" ]] && return 0
    printf 'serves %s, not %s\n' "$out" "$3"
    return 1
}

# log_sign_ins <server> gives the server a connect hook that logs how each
# session signed in, as the session script's AUTH_METHOD names it.
log_sign_ins() {
    printf '%s\n' 'printf "hook: %s signed in by %s.\n" "$USERNAME" "$AUTH_METHOD"' |
        "$ENGINE" exec -i "$SMOKE_ID-$1" sh -c 'mkdir -p /config/hooks && cat > /config/hooks/connect.sh'
}

# server_exited <server> passes when the server's container has exited.
server_exited() {
    local state
    state=$("$ENGINE" inspect -f '{{.State.Status}}' "$SMOKE_ID-$1" 2>&1)
    [[ $state == exited ]] && return 0
    printf '%s is %s\n' "$1" "$state"
    return 1
}

# role_is <server> <role> passes when ocpanel role in the server answers the
# role: primary, replica, witness or none. It exits 0 only on the primary, so
# the answer is what counts.
role_is() {
    local out
    out=$(server_exec "$1" ocpanel role 2>&1) || [[ -n $out ]] || out="no answer"
    [[ $out == "$2" ]] && return 0
    printf '%s answers %s\n' "$1" "$out"
    return 1
}

# start_witness <name> <address> <primary> <token> [<var>=<value>...] starts
# the image as a cluster's witness with the settings its join token shows, and
# the others given: no capability, a read-only root and a config volume of its
# own.
start_witness() {
    local name=$SMOKE_ID-$1 address=$2 primary=$3 token=$4 var
    local -a tmp=() envs=()
    shift 4
    for var in "$@"; do
        envs+=(-e "$var")
    done
    [[ $ENGINE != podman ]] && tmp=(--tmpfs /run --tmpfs /tmp)
    "$ENGINE" volume inspect "$name-config" >/dev/null 2>&1 || "$ENGINE" volume create "$name-config" >/dev/null
    "$ENGINE" run -d --name "$name" --hostname "$name" --network "$FAILOVER_NET" --ip "$address" \
        --cap-drop ALL --security-opt no-new-privileges:true --read-only "${tmp[@]}" \
        -v "$name-config:/config" -e FAILOVER_ROLE=witness -e FAILOVER_NAME=witness \
        -e "FAILOVER_PRIMARY=$primary" -e "FAILOVER_JOIN_TOKEN=$token" "${envs[@]}" "$IMAGE" >/dev/null
}

# start_keepalived <server> <own address> <peer address> <floating address>
# runs keepalived beside the server, in a container sharing its network, as
# the failover how-to's sample does. Its priority rises by 50 while
# 127.0.0.1:8446 answers primary, so the primary holds the floating address
# while it is up, and the other server takes it within seconds of the
# primary's keepalived falling silent.
start_keepalived() {
    local name=$SMOKE_ID-ka-$1
    "$ENGINE" run -d --name "$name" --network "container:$SMOKE_ID-$1" \
        --cap-add NET_ADMIN --cap-add NET_RAW "$CLIENT_IMAGE" sleep 3600 >/dev/null || return 1
    "$ENGINE" exec "$name" apk add --no-cache --quiet keepalived || return 1
    printf '%s\n' '#!/bin/sh' '[ "$(nc -w 1 127.0.0.1 8446)" = primary ]' |
        "$ENGINE" exec -i "$name" sh -c 'mkdir -p /etc/keepalived &&
            cat > /etc/keepalived/primary.sh && chmod 0755 /etc/keepalived/primary.sh' || return 1
    printf '%s\n' 'global_defs {' '    enable_script_security' '    script_user root' '}' \
        'vrrp_script failover_primary {' '    script "/etc/keepalived/primary.sh"' \
        '    interval 1' '    timeout 2' '    weight 50' '}' \
        'vrrp_instance vpn {' '    state BACKUP' '    interface eth0' '    virtual_router_id 51' \
        '    priority 100' '    advert_int 1' "    unicast_src_ip $2" '    unicast_peer {' \
        "        $3" '    }' '    virtual_ipaddress {' "        $4/24" '    }' \
        '    track_script {' '        failover_primary' '    }' '}' |
        "$ENGINE" exec -i "$name" sh -c 'cat > /etc/keepalived/keepalived.conf' || return 1
    "$ENGINE" exec -d "$name" sh -c 'keepalived --dont-fork --log-console --vrrp >/tmp/keepalived.log 2>&1'
}

# holds_vip <server> <address> passes when the network the server shares with
# its keepalived holds the floating address, and else prints keepalived's last
# lines.
holds_vip() {
    local out
    if out=$("$ENGINE" exec "$SMOKE_ID-ka-$1" ip -4 -o addr show dev eth0 2>&1) &&
        holds_address "$out" "$2" >/dev/null; then
        return 0
    fi
    printf 'no %s beside %s: %s\n' "$2" "$1" "$out"
    "$ENGINE" exec "$SMOKE_ID-ka-$1" tail -n 15 /tmp/keepalived.log 2>&1
    return 1
}

# lacks_vip <server> <address> passes when the server's network does not hold
# the floating address.
lacks_vip() {
    if holds_vip "$1" "$2" >/dev/null 2>&1; then
        printf '%s holds %s\n' "$1" "$2"
        return 1
    fi
}

# Failover as the failover how-to sets it up: two servers and a witness on a
# network of their own, and beside each server a keepalived holding a
# floating address. An owner makes join tokens on the first server's panel,
# and the second server and the witness join with them. A change on the
# primary reaches the replica, whose panel names its primary and takes no
# change. With a data allowance set on the primary, what a client's session
# on the replica moves is counted on the primary, and the count comes back to
# the replica. A client connects through the floating address. When the primary
# stops, the replica's keepalived takes the address within seconds and the
# client connects again; the witness then grants the replica the primary's
# role, and its panel accepts changes. The first server comes back as a
# replica of it, receives the new primary's changes, and with the failback delay at 0
# takes its role back at once, the floating address following it.
smoke_failover() {
    local ON_NET=$FAILOVER_NET out csrf csrf2 token primary pin role name
    local one=192.0.2.11 two=192.0.2.12 witness=192.0.2.13 vip=192.0.2.100
    local password=smoke-failover-password-1
    local base1=https://$SMOKE_ID-fo1:8443 base2=https://$SMOKE_ID-fo2:8443
    # The servers share one certificate, so they share its names, as the how-to
    # says, and each panel answers at its own name. Promotion after 10 seconds
    # and failback at once, on every member, keep the run short, as does ocserv
    # reporting each session's counters every 10 seconds.
    local -a quick=(FAILOVER_PROMOTE_SECONDS=10 FAILOVER_FAILBACK_MINUTES=0)
    local -a member=(PANEL_ENABLED=true FAILOVER_ENABLED=true "PANEL_LAN_NETWORKS=$FAILOVER_SUBNET"
        "SRV_CN=$SMOKE_ID-vpn" OCSERV_CONF_STATS_REPORT_TIME=10 "${quick[@]}")
    local -a web1=(client_exec fc curl -sS -m 30 --cacert /tmp/fo1-ca.pem
        --resolve "$SMOKE_ID-fo1:8443:$one" -b /tmp/fo1.jar -c /tmp/fo1.jar)
    local -a web2=(client_exec fc curl -sS -m 30 --cacert /tmp/fo2-ca.pem
        --resolve "$SMOKE_ID-fo2:8443:$two" -b /tmp/fo2.jar -c /tmp/fo2.jar)
    "$ENGINE" network create --subnet "$FAILOVER_SUBNET" "$FAILOVER_NET" >/dev/null || return 1

    AT_IP=$one start_server fo1 "${member[@]}" "PANEL_HOSTNAME=$SMOKE_ID-fo1" FAILOVER_NAME=vpn1 \
        "FAILOVER_ADDRESS=$one"
    check "failover: the first server starts" wait_ready fo1 || return 1
    check "failover: a server in no cluster has no role" role_is fo1 none
    AT_IP=192.0.2.21 start_client fc
    check "failover: the owner signs in to the first server's panel" \
        panel_sign_in fo1 fc "$password" || return 1
    out=$("${web1[@]}" "$base1/failover" 2>&1)
    check "failover: the Failover page offers to found a cluster" contains "$out" "In no cluster yet"
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web1[@]}" -H "Origin: $base1" --data-urlencode "csrf=$csrf" \
        --data-urlencode kind=server "$base1/failover/token" 2>&1)
    check "failover: a join token for a server shows once" contains "$out" "Join token for a server"
    token=${out#*FAILOVER_JOIN_TOKEN=}
    token=${token%%[!A-Za-z0-9._-]*}
    primary=${out#*FAILOVER_PRIMARY=}
    primary=${primary%%[!0-9.:]*}
    check "failover: the token's settings name the first server's failover address" \
        test "$primary" == "$one:8445"
    check "failover: making it founded a cluster with the first server its primary" \
        within 10 role_is fo1 primary
    check "failover: the founded cluster's failover port opens" \
        within 30 logged fo1 "panel: failover port 8445 open" || return 1

    AT_IP=$two start_server fo2 "${member[@]}" "PANEL_HOSTNAME=$SMOKE_ID-fo2" FAILOVER_NAME=vpn2 \
        "FAILOVER_PRIMARY=$primary" "FAILOVER_JOIN_TOKEN=$token"
    check "failover: the second server joins and starts" wait_ready fo2 || return 1
    check "failover: it joined the first server's cluster" \
        logged fo2 "failover: vpn2 joined the cluster of $primary"
    check "failover: the second server is a replica" within 30 role_is fo2 replica || return 1
    out=$("${web1[@]}" -H "Origin: $base1" --data-urlencode "csrf=$csrf" \
        --data-urlencode kind=witness "$base1/failover/token" 2>&1)
    check "failover: a join token for the witness shows once" contains "$out" "Join token for the witness"
    check "failover: the witness's settings name its role" contains "$out" "FAILOVER_ROLE=witness"
    token=${out#*FAILOVER_JOIN_TOKEN=}
    token=${token%%[!A-Za-z0-9._-]*}
    start_witness witness "$witness" "$primary" "$token" "${quick[@]}"
    check "failover: the witness joins without a capability" \
        within 60 logged witness "witness: witness joined the cluster of $primary" || return 1
    check "failover: the witness listens on its port" \
        within 30 logged witness "witness: witness listens on port 8445" || return 1
    check "failover: the witness says what it is" role_is witness witness

    check "failover: a VPN user is added on the primary" add_user fo1
    check "failover: the user reaches the replica" \
        within 30 server_exec fo2 grep -q "^$SMOKE_USER:" /config/ocpasswd
    pin=$(pin_of fo1 fc)
    check "failover: the replica presents the primary's server certificate" \
        test "$(pin_of fo2 fc)" == "$pin"
    out=$("${web1[@]}" -o /dev/null -w '%{http_code}' -H "Origin: $base1" --data-urlencode "csrf=$csrf" \
        --data-urlencode name=replicated "$base1/groups" 2>&1)
    check "failover: the primary's panel makes a group" test "$out" == 303
    check "failover: the group reaches the replica" \
        within 30 server_exec fo2 test -e /config/config-per-group/replicated
    check "failover: the owner signs in to the replica's panel with the primary's password" \
        panel_sign_in fo2 fc "$password" || return 1
    out=$("${web2[@]}" "$base2/groups" 2>&1)
    check "failover: the replica's pages name its primary" contains "$out" \
        "This server is a replica of vpn1"
    check "failover: the replica's Groups page offers no new group" lacks "$out" "Create group"
    out=$("${web2[@]}" "$base2/failover" 2>&1)
    csrf2=${out#*name=\"csrf\" value=\"}
    csrf2=${csrf2%%\"*}
    out=$("${web2[@]}" -H "Origin: $base2" --data-urlencode "csrf=$csrf2" \
        --data-urlencode name=refused "$base2/groups" 2>&1)
    check "failover: the replica refuses a change sent to it anyway" contains "$out" \
        "make changes on that server"
    check_fails "failover: the refused group is not made" \
        server_exec fo2 test -e /config/config-per-group/refused
    out=$("${web1[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base1" \
        --data-urlencode "csrf=$csrf" --data-urlencode allowance=100 --data-urlencode per=month \
        --data-urlencode last_day= "$base1/users/$SMOKE_USER/limit" 2>&1)
    check "failover: the primary's panel sets the user's data allowance" test "$out" == \
        "303 $base1/users/$SMOKE_USER/settings?done=limit"
    check "failover: the allowance reaches the replica" \
        within 30 server_exec fo2 grep -q "\"$SMOKE_USER\"" /config/panel/quotas.json
    if out=$(connect fc fo2); then
        pass "failover: the client connects to the replica"
    else
        fail "failover: the client connects to the replica" "$out"
    fi
    client_exec fc ping -q -c 8 -s 1400 -W 1 203.0.113.99 >/dev/null 2>&1
    check "failover: the primary counts what the session on the replica moved" \
        within 90 server_exec fo1 grep -q "\"$SMOKE_USER\"" /config/panel/usage.json
    check "failover: the count comes back to the replica" \
        within 30 server_exec fo2 grep -q "\"$SMOKE_USER\"" /config/panel/usage.json
    disconnect fc >/dev/null 2>&1

    check "failover: keepalived starts beside the primary" \
        start_keepalived fo1 "$one" "$two" "$vip" || return 1
    check "failover: keepalived starts beside the replica" \
        start_keepalived fo2 "$two" "$one" "$vip" || return 1
    check "failover: the primary takes the floating address" within 30 holds_vip fo1 "$vip" || return 1
    check "failover: the replica leaves it to the primary" within 10 lacks_vip fo2 "$vip"
    if out=$(VIA=$vip connect fc fo1); then
        pass "failover: the client connects through the floating address"
    else
        fail "failover: the client connects through the floating address" "$out"
    fi
    out=$(server_exec fo1 occtl show users 2>&1)
    check "failover: the primary serves the session" contains "$out" "$SMOKE_USER"

    "$ENGINE" rm -f "$SMOKE_ID-ka-fo1" >/dev/null 2>&1
    stop_server fo1
    check "failover: the replica's keepalived takes the floating address within seconds" \
        within 20 holds_vip fo2 "$vip" || return 1
    disconnect fc >/dev/null 2>&1
    if out=$(VIA=$vip connect fc fo2); then
        pass "failover: the client connects again through the floating address"
    else
        fail "failover: the client connects again through the floating address" "$out"
    fi
    role=$(server_exec fo2 ocpanel role 2>&1) || role=${role:-no answer}
    note "failover: the second server took that sign-in as the $role"
    check "failover: the witness grants the replica the primary's role" \
        within 90 role_is fo2 primary || return 1
    check "failover: the witness says so" logged witness "witness: granted term 2 to vpn2"
    out=$("${web2[@]}" "$base2/groups" 2>&1)
    check "failover: the new primary's pages name no other primary" lacks "$out" \
        "This server is a replica"
    out=$("${web2[@]}" -o /dev/null -w '%{http_code}' -H "Origin: $base2" --data-urlencode "csrf=$csrf2" \
        --data-urlencode name=promoted "$base2/groups" 2>&1)
    check "failover: the new primary's panel makes a group" test "$out" == 303

    AT_IP=$one start_server fo1 "${member[@]}" "PANEL_HOSTNAME=$SMOKE_ID-fo1" FAILOVER_NAME=vpn1 \
        "FAILOVER_ADDRESS=$one"
    check "failover: the first server starts again" wait_ready fo1 || return 1
    check "failover: it comes back as a replica of the new primary" \
        within 60 logged fo1 "this server is a replica of vpn2" || return 1
    check "failover: the new primary's group reaches it" \
        within 30 server_exec fo1 test -e /config/config-per-group/promoted
    check "failover: once in step it takes its role back" within 60 role_is fo1 primary || return 1
    check "failover: its audit log says how" \
        logged fo1 "it took its role back after an automatic promotion"
    check "failover: the second server is a replica again" within 30 role_is fo2 replica
    check "failover: keepalived starts again beside the first server" \
        start_keepalived fo1 "$one" "$two" "$vip" || return 1
    check "failover: the floating address follows the role back" within 30 holds_vip fo1 "$vip"
    check "failover: the second server leaves it" within 10 lacks_vip fo2 "$vip"
    disconnect fc >/dev/null 2>&1
    for name in ka-fo1 ka-fo2 fc witness fo1 fo2; do
        "$ENGINE" rm -f "$SMOKE_ID-$name" >/dev/null 2>&1
    done
    "$ENGINE" network rm "$FAILOVER_NET" >/dev/null 2>&1
    return 0
}

# RADIUS: a FreeRADIUS server in a container checks a user's password, as
# RADIUS_SIGN_IN does, names the user's group in a Class attribute, which
# brings in that group's settings file, and takes the session's accounting
# records. The server has no users of its own.
smoke_radius() {
    local out radius detail=/var/log/radius/radacct
    "$ENGINE" run -d --name "$SMOKE_ID-radius" --network "$SMOKE_NET" "$CLIENT_IMAGE" sleep 3600 \
        >/dev/null || return 1
    check "radius: FreeRADIUS installed" client_exec radius apk add --no-cache --quiet freeradius ||
        return 1
    printf '%s\n' 'client smoke {' '    ipaddr = 0.0.0.0/0' '    secret = smoke-radius-secret' '}' |
        "$ENGINE" exec -i "$SMOKE_ID-radius" sh -c 'cat >> /etc/raddb/clients.conf' || return 1
    printf '%s\n' "radiususer Cleartext-Password := \"$SMOKE_PASS\"" '    Class := "OU=staff"' '' |
        "$ENGINE" exec -i "$SMOKE_ID-radius" sh -c 'f=/etc/raddb/mods-config/files/authorize
            cat - "$f" > /tmp/authorize && cat /tmp/authorize > "$f"' || return 1
    "$ENGINE" exec -d "$SMOKE_ID-radius" sh -c 'radiusd -f -l stdout > /tmp/radiusd.log 2>&1'
    for _ in $(seq 1 20); do
        out=$(client_exec radius netstat -lun 2>&1)
        [[ $out == *":1812 "* ]] && break
        sleep 1
    done
    if [[ $out != *":1812 "* ]]; then
        fail "radius: FreeRADIUS listens" "$(client_exec radius cat /tmp/radiusd.log 2>&1)"
        return 1
    fi
    radius=$(server_ip radius)
    "$ENGINE" volume create "$SMOKE_ID-rad-config" >/dev/null
    "$ENGINE" run --rm -v "$SMOKE_ID-rad-config:/config" "$CLIENT_IMAGE" sh -c \
        'mkdir -p /config/config-per-group && printf "dns = 10.20.0.53\n" > /config/config-per-group/staff' \
        >/dev/null
    start_server rad "RADIUS_SERVER=$radius" RADIUS_SECRET=smoke-radius-secret
    check "radius: server starts" wait_ready rad || return 1
    check "radius: a connect hook logs how each session signs in" log_sign_ins rad
    out=$(server_exec rad cat /run/ocserv/ocserv.conf 2>&1)
    check "radius: ocserv checks passwords with the RADIUS server" contains "$out" \
        'auth = "radius[config=/run/ocserv/radcli/radiusclient.conf]"'
    check "radius: and sends it accounting records" contains "$out" \
        'acct = "radius[config=/run/ocserv/radcli/radiusclient.conf]"'
    out=$(server_exec rad stat -c '%a %U' /run/ocserv/radcli/servers 2>&1)
    check "radius: only root reads the secret's file" test "$out" == "600 root"
    check "radius: radcli's dictionary is in the image" server_exec rad test -s /etc/radcli/dictionary
    if out=$(CLIENT_OPTIONS=-v connect c1 rad "" "" radiususer "$SMOKE_PASS"); then
        pass "radius: a RADIUS user signs in with their password"
    else
        fail "radius: a RADIUS user signs in with their password" \
            "$out$(printf '\nradiusd:\n')$(client_exec radius tail -n 20 /tmp/radiusd.log 2>&1)"
    fi
    check "radius: the session script is told the user signed in through radius" \
        within 10 logged rad "hook: radiususer signed in by radius."
    out=$(client_exec c1 cat /tmp/openconnect.log 2>&1)
    check "radius: the group RADIUS names brings in its settings file" contains "$out" \
        "X-CSTP-DNS: 10.20.0.53"
    check "radius: FreeRADIUS takes the session's start" within 20 client_exec radius sh -c \
        "cat $detail/*/detail-* 2>/dev/null | grep -q 'Acct-Status-Type = Start'"
    disconnect c1 >/dev/null
    check "radius: and its stop" within 20 client_exec radius sh -c \
        "cat $detail/*/detail-* 2>/dev/null | grep -q 'Acct-Status-Type = Stop'"
    check_fails "radius: a wrong password is refused" \
        connect c1 rad "" "" radiususer wrong-password
    stop_server rad
    "$ENGINE" rm -f "$SMOKE_ID-radius" >/dev/null 2>&1
    return 0
}

# oidc_cookie_sign_in <server address> <pin> <group> signs in from c1 through
# the server's browser login as an embedded browser does: curl announces
# single sign-on without an external browser, follows the provider's
# redirect to the server's callback, takes the token the callback sets in
# the acSamlv2Token cookie, and returns it as the sso-token, asking for the
# group. It prints the session cookie ocserv answers with, as
# webvpn=<value>; without one it prints what went wrong, never the token,
# and fails.
oidc_cookie_sign_in() {
    local sip=$1 pin=$2 asked=$3 out login callback token cookie
    local head='<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="KIND" aggregate-auth-version="2"><version who="vpn">4.10.07073</version><device-id>linux-64</device-id>'
    local -a vpn=(client_exec c1 curl -sS -k --pinnedpubkey "sha256//$pin" -H 'X-Aggregate-Auth: 1'
        -H 'X-Transcend-Version: 1' -A 'AnyConnect Linux_64 4.10.07073')
    out=$("${vpn[@]}" --data "${head/KIND/init}<capabilities><auth-method>single-sign-on-v2</auth-method></capabilities><group-access>https://$sip:4443/</group-access></config-auth>" \
        "https://$sip:4443/" 2>&1)
    if [[ $out != *"<sso-v2-login>"* ]]; then
        printf 'ocserv did not offer the browser login:\n%s\n' "$out"
        return 1
    fi
    if [[ $out == *"<sso-v2-browser-mode>"* ]]; then
        printf 'ocserv asked for an external browser of a client that announced none\n'
        return 1
    fi
    login=${out#*<sso-v2-login>}
    login=${login%%</sso-v2-login>*}
    callback=$(client_exec c1 curl -sS --cacert /tmp/oidc-ca.pem -o /dev/null -w '%{redirect_url}' \
        "${login//&amp;/\&}" 2>&1)
    if [[ $callback != https://*/sso/callback\?* ]]; then
        printf 'the provider did not send the browser to the callback: %s\n' "${callback%%\?*}"
        return 1
    fi
    out=$(client_exec c1 curl -sS -k --pinnedpubkey "sha256//$pin" --connect-to "::$sip:" \
        -o /dev/null -D - "$callback" 2>&1)
    token=${out#*Set-Cookie: acSamlv2Token=}
    token=${token%%;*}
    if [[ $out != *"Set-Cookie: acSamlv2Token="* || -z $token ]]; then
        printf 'the callback set no token cookie; it answered %s\n' "${out%%$'\r'*}"
        return 1
    fi
    out=$("${vpn[@]}" -D - --data "${head/KIND/auth-reply}<group-select>$asked</group-select><auth><sso-token>$token</sso-token></auth></config-auth>" \
        "https://$sip:4443/" 2>&1)
    cookie=${out#*Set-Cookie: webvpn=}
    cookie=${cookie%%;*}
    if [[ $out != *"Set-Cookie: webvpn="* || -z $cookie ]]; then
        printf 'ocserv answered the token with no session cookie: %s\n' "${out%%$'\r'*}"
        return 1
    fi
    printf 'webvpn=%s\n' "$cookie"
}

# Single sign-on. The default image refuses OIDC_ISSUER at start, naming the
# -oidc tags. The image with single sign-on starts with the browser login
# against a provider in a container, whose certificate a test CA signs that
# OIDC_CA_FILE names; it sends a client that announces single sign-on to the
# browser login and asks another for its password. The provider answers the
# authorization code flow and signs its ID tokens with openssl. openconnect,
# with a script standing in for its external browser, signs in at the
# address plus staff and takes the token encrypted to its key through its
# local listener; curl, as an embedded browser does, takes the token from
# the callback's cookie and returns it, and openconnect brings a tunnel up
# with the session cookie that returns. Both sessions are in staff, which
# the token's groups claim names, the first with staff's settings, and the
# session script is told the user signed in through oidc; a group the token
# does not name is refused. With the provider answering 503 the server
# starts with passwords only, waits, or leaves ocserv to exit, as
# OIDC_UNREACHABLE says.
smoke_oidc() {
    local out ip sip pin base ca_line init cookie
    if [[ ${IMAGE_OIDC:-false} != true ]]; then
        start_server oidc OIDC_ISSUER=https://id.example.com OIDC_CLIENT_ID=smoke
        check "oidc: the default image stops a start that requires single sign-on" \
            within 30 server_exited oidc
        check "oidc: and names the -oidc tags" logged oidc "published with the -oidc tags"
        stop_server oidc
        return 0
    fi
    "$ENGINE" run -d --name "$SMOKE_ID-idp" --network "$SMOKE_NET" "$CLIENT_IMAGE" sleep 3600 \
        >/dev/null || return 1
    check "oidc: the provider's tools are installed" \
        client_exec idp apk add --no-cache --quiet openssl python3 || return 1
    ip=$(server_ip idp)
    base=https://$ip:8443/realms/smoke
    check "oidc: a test CA signs the provider's certificate" client_exec idp sh -c "set -e; cd /tmp
        openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=smoke-ca \
            -keyout ca.key -out ca.crt 2>/dev/null
        openssl req -newkey rsa:2048 -nodes -subj /CN=$ip -keyout idp.key -out idp.csr 2>/dev/null
        printf '%s\n' 'subjectAltName=IP:$ip' 'extendedKeyUsage=serverAuth' >idp.ext
        openssl x509 -req -in idp.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 \
            -extfile idp.ext -out idp.crt 2>/dev/null
        openssl genrsa -out sign.key 2048 2>/dev/null
        openssl rsa -in sign.key -noout -modulus >sign.modulus" || return 1
    printf '%s\n' \
        'import base64, hashlib, http.server, json, os, ssl, subprocess, sys, time, urllib.parse' \
        'base = sys.argv[1]' \
        'modulus = open("/tmp/sign.modulus").read().strip().split("=", 1)[1]' \
        'def b64(data):' \
        '    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()' \
        'documents = {' \
        '    "/realms/smoke/.well-known/openid-configuration": {"issuer": base,' \
        '        "authorization_endpoint": base + "/auth", "token_endpoint": base + "/token",' \
        '        "jwks_uri": base + "/keys"},' \
        '    "/realms/smoke/keys": {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256",' \
        '        "kid": "smoke", "n": b64(bytes.fromhex(modulus)), "e": "AQAB"}]},' \
        '}' \
        'codes = {}' \
        'def id_token(nonce):' \
        '    now = int(time.time())' \
        '    claims = {"iss": base, "aud": "smoke", "sub": "sso-user-1", "iat": now,' \
        '        "exp": now + 300, "nonce": nonce, "preferred_username": "sso-user",' \
        '        "groups": ["staff"]}' \
        '    header = {"alg": "RS256", "typ": "JWT", "kid": "smoke"}' \
        '    signed = b64(json.dumps(header).encode()) + "." + b64(json.dumps(claims).encode())' \
        '    signature = subprocess.run(["openssl", "dgst", "-sha256", "-sign", "/tmp/sign.key"],' \
        '        input=signed.encode(), capture_output=True, check=True).stdout' \
        '    return signed + "." + b64(signature)' \
        'class Provider(http.server.BaseHTTPRequestHandler):' \
        '    def reply(self, status, document=None, location=None):' \
        '        body = b"" if document is None else json.dumps(document).encode()' \
        '        self.send_response(status)' \
        '        if location is not None:' \
        '            self.send_header("Location", location)' \
        '        if document is not None:' \
        '            self.send_header("Content-Type", "application/json")' \
        '        self.send_header("Content-Length", str(len(body)))' \
        '        self.end_headers()' \
        '        self.wfile.write(body)' \
        '    def do_GET(self):' \
        '        path, _, query = self.path.partition("?")' \
        '        args = dict(urllib.parse.parse_qsl(query))' \
        '        if os.path.exists("/tmp/down"):' \
        '            self.reply(503)' \
        '        elif path in documents:' \
        '            self.reply(200, documents[path])' \
        '        elif path != "/realms/smoke/auth":' \
        '            self.reply(404)' \
        '        elif args.get("client_id") != "smoke" or args.get("code_challenge_method") != "S256":' \
        '            self.reply(400)' \
        '        else:' \
        '            code = os.urandom(16).hex()' \
        '            back = args["redirect_uri"]' \
        '            codes[code] = (back, args["code_challenge"], args["nonce"])' \
        '            query = urllib.parse.urlencode({"code": code, "state": args["state"]})' \
        '            self.reply(302, location=back + ("&" if "?" in back else "?") + query)' \
        '    def do_POST(self):' \
        '        size = int(self.headers.get("Content-Length", 0))' \
        '        args = dict(urllib.parse.parse_qsl(self.rfile.read(size).decode()))' \
        '        back, challenge, nonce = codes.pop(args.get("code"), (None, None, None))' \
        '        verifier = args.get("code_verifier", "").encode()' \
        '        if (self.path != "/realms/smoke/token" or back is None' \
        '                or args.get("redirect_uri") != back' \
        '                or b64(hashlib.sha256(verifier).digest()) != challenge):' \
        '            self.reply(400, {"error": "invalid_grant"})' \
        '        else:' \
        '            self.reply(200, {"access_token": "unused", "token_type": "Bearer",' \
        '                "id_token": id_token(nonce)})' \
        'server = http.server.ThreadingHTTPServer(("0.0.0.0", 8443), Provider)' \
        'context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)' \
        'context.load_cert_chain("/tmp/idp.crt", "/tmp/idp.key")' \
        'server.socket = context.wrap_socket(server.socket, server_side=True)' \
        'server.serve_forever()' |
        "$ENGINE" exec -i "$SMOKE_ID-idp" sh -c 'cat > /tmp/idp.py' || return 1
    "$ENGINE" exec -d "$SMOKE_ID-idp" sh -c "python3 /tmp/idp.py '$base' >/tmp/idp.log 2>&1"
    check "oidc: the provider listens" within 20 client_exec idp sh -c 'netstat -ltn | grep -q ":8443 "' ||
        return 1
    "$ENGINE" volume create "$SMOKE_ID-oidc-config" >/dev/null
    client_exec idp cat /tmp/ca.crt | "$ENGINE" run --rm -i -v "$SMOKE_ID-oidc-config:/config" \
        "$CLIENT_IMAGE" sh -c 'mkdir -p /config/certs /config/config-per-group &&
            printf "dns = 10.20.0.53\n" > /config/config-per-group/staff &&
            cat > /config/certs/oidc-ca.pem' || return 1
    local -a oidc=("OIDC_ISSUER=$base" OIDC_CLIENT_ID=smoke OIDC_CA_FILE=/config/certs/oidc-ca.pem
        OIDC_GROUPS_CLAIM=groups 'SIGN_IN_GROUPS=staff,guests' GROUP_BY_URL=true)
    start_server oidc "${oidc[@]}"
    check "oidc: the server starts with the browser login" wait_ready oidc || return 1
    out=$(server_exec oidc cat /run/ocserv/ocserv.conf 2>&1)
    check "oidc: ocserv offers it beside the password" contains "$out" \
        'enable-auth = "oidc[config=/run/ocserv/oidc.json,mode=browser]"'
    ca_line=$(client_exec idp sed -n 2p /tmp/ca.crt)
    check "oidc: the test CA joins the bundle ocserv's libcurl reads" contains \
        "$(server_exec oidc cat /etc/ssl/certs/ca-certificates.crt 2>&1)" "$ca_line"
    sip=$(server_ip oidc)
    pin=$(pin_of oidc c1)
    init='<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="init"><version who="vpn">4.10.07073</version><device-id>linux-64</device-id>CAPABILITIES<group-access>https://'"$sip"':4443/</group-access></config-auth>'
    out=$(client_exec c1 curl -sS -k --pinnedpubkey "sha256//$pin" -H 'X-Aggregate-Auth: 1' \
        -H 'X-Transcend-Version: 1' -A 'AnyConnect Linux_64 4.10.07073' \
        --data "${init/CAPABILITIES/<capabilities><auth-method>single-sign-on-v2</auth-method><auth-method>single-sign-on-external-browser</auth-method></capabilities>}" \
        "https://$sip:4443/" 2>&1)
    check "oidc: a client that announces single sign-on is sent to the browser login" \
        contains "$out" "<sso-v2-login>"
    out=$(client_exec c1 curl -sS -k --pinnedpubkey "sha256//$pin" -H 'X-Aggregate-Auth: 1' \
        -H 'X-Transcend-Version: 1' -A 'AnyConnect Linux_64 4.10.07073' \
        --data "${init/CAPABILITIES/}" "https://$sip:4443/" 2>&1)
    check "oidc: a client that does not is asked for its password" contains "$out" 'type="password"'
    check "oidc: a connect hook logs how each session signs in" log_sign_ins oidc
    client_exec idp cat /tmp/ca.crt | "$ENGINE" exec -i "$SMOKE_ID-c1" sh -c 'cat > /tmp/oidc-ca.pem'
    printf '%s\n' '#!/bin/sh' \
        "callback=\$(curl -sS --cacert /tmp/oidc-ca.pem -o /dev/null -w '%{redirect_url}' \"\$1\")" \
        "listener=\$(curl -sS -k --pinnedpubkey 'sha256//$pin' --connect-to '::$sip:' -o /dev/null \\" \
        "    -w '%{redirect_url}' \"\$callback\")" \
        "curl -sS -o /dev/null \"\$listener\"" |
        "$ENGINE" exec -i "$SMOKE_ID-c1" sh -c 'cat > /tmp/browser.sh && chmod +x /tmp/browser.sh'
    if out=$(connect_with_options "-v --external-browser=/tmp/browser.sh" c1 oidc staff); then
        pass "oidc: openconnect signs in through an external browser and brings a tunnel up"
    else
        fail "oidc: openconnect signs in through an external browser and brings a tunnel up" \
            "$out$(printf '\nprovider:\n')$(client_exec idp tail -n 20 /tmp/idp.log 2>&1)"
    fi
    check "oidc: the session script is told the user signed in through oidc" \
        within 10 logged oidc "hook: sso-user signed in by oidc."
    out=$(server_exec oidc occtl show user sso-user 2>&1)
    check "oidc: the session is in staff, which the token's groups claim names" contains "$out" \
        "Groupname: staff"
    out=$(client_exec c1 cat /tmp/openconnect.log 2>&1)
    check "oidc: and gets staff's settings" contains "$out" "X-CSTP-DNS: 10.20.0.53"
    disconnect c1 >/dev/null 2>&1
    if cookie=$(oidc_cookie_sign_in "$sip" "$pin" staff); then
        pass "oidc: a sign-in that takes its token from the callback's cookie gets a session cookie"
        if out=$(connect_with_cookie "$cookie" c1 oidc); then
            pass "oidc: the session cookie brings a tunnel up"
        else
            fail "oidc: the session cookie brings a tunnel up" "$out"
        fi
        out=$(server_exec oidc occtl show user sso-user 2>&1)
        check "oidc: that session is in staff too" contains "$out" "Groupname: staff"
        disconnect c1 >/dev/null 2>&1
    else
        fail "oidc: a sign-in that takes its token from the callback's cookie gets a session cookie" \
            "$cookie"
    fi
    if oidc_cookie_sign_in "$sip" "$pin" guests >/dev/null; then
        fail "oidc: a group the token does not name is refused" "ocserv returned a session cookie"
    else
        pass "oidc: a group the token does not name is refused"
    fi
    check "oidc: and ocserv names the group" \
        logged oidc "user 'sso-user' requested group 'guests' but is not a member"
    stop_server oidc
    client_exec idp touch /tmp/down
    start_server oidc "${oidc[@]}"
    check "oidc: with the provider down the server starts with passwords only" wait_ready oidc
    out=$(server_exec oidc cat /run/ocserv/ocserv.conf 2>&1)
    check "oidc: and leaves the browser login out" lacks "$out" "oidc[config="
    check "oidc: and says why" logged oidc "single sign-on is off until the next start"
    stop_server oidc
    start_server oidc "${oidc[@]}" OIDC_UNREACHABLE=wait
    check "oidc: wait delays the start while the provider is down" \
        within 20 logged oidc "waiting for the OIDC provider"
    check_fails "oidc: and ocserv does not run" server_exec oidc occtl show status
    client_exec idp rm -f /tmp/down
    check "oidc: and starts once the provider responds" wait_ready oidc
    stop_server oidc
    client_exec idp touch /tmp/down
    start_server oidc "${oidc[@]}" OIDC_UNREACHABLE=stop
    check "oidc: stop leaves ocserv to exit while the provider is down" within 60 server_exited oidc
    stop_server oidc
    "$ENGINE" rm -f "$SMOKE_ID-idp" >/dev/null 2>&1
    return 0
}

# blue_green_found <blue> <green> <blue address> <green address> <password>
# [<var>=<value>...] starts the blue server with failover on and the settings
# given; the owner, signed in from the client bgc with the password, makes a
# join token on its Failover page, which founds the cluster, and the green
# server starts as a replica with the settings the token shows. A VPN user
# added on blue reaches green.
blue_green_found() {
    local blue=$1 green=$2 one=$3 two=$4 password=$5 out csrf token primary
    local base=https://$SMOKE_ID-$1:8443
    shift 5
    local -a member=(PANEL_ENABLED=true FAILOVER_ENABLED=true "PANEL_LAN_NETWORKS=$FAILOVER_SUBNET"
        "SRV_CN=$SMOKE_ID-vpn" "$@")
    local -a web=(client_exec bgc curl -sS -m 30 --cacert "/tmp/$blue-ca.pem"
        --resolve "$SMOKE_ID-$blue:8443:$one" -b "/tmp/$blue.jar" -c "/tmp/$blue.jar")
    AT_IP=$one start_server "$blue" "${member[@]}" "PANEL_HOSTNAME=$SMOKE_ID-$blue" FAILOVER_NAME=blue \
        "FAILOVER_ADDRESS=$one"
    check "blue/green: the blue server starts" wait_ready "$blue" || return 1
    check "blue/green: the owner signs in to blue's panel" \
        within 30 panel_sign_in "$blue" bgc "$password" || return 1
    out=$("${web[@]}" "$base/failover" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -H "Origin: $base" --data-urlencode "csrf=$csrf" \
        --data-urlencode kind=server "$base/failover/token" 2>&1)
    token=${out#*FAILOVER_JOIN_TOKEN=}
    token=${token%%[!A-Za-z0-9._-]*}
    primary=${out#*FAILOVER_PRIMARY=}
    primary=${primary%%[!0-9.:]*}
    check "blue/green: the join token founds blue's cluster" \
        within 30 logged "$blue" "panel: failover port 8445 open" || return 1
    AT_IP=$two start_server "$green" "${member[@]}" "PANEL_HOSTNAME=$SMOKE_ID-$green" \
        FAILOVER_NAME=green "FAILOVER_PRIMARY=$primary" "FAILOVER_JOIN_TOKEN=$token"
    check "blue/green: the green server starts" wait_ready "$green" || return 1
    check "blue/green: green joins as a replica" within 60 role_is "$green" replica || return 1
    check "blue/green: a VPN user is added on blue" add_user "$blue"
    check "blue/green: the user reaches green" \
        within 30 server_exec "$green" grep -q "^$SMOKE_USER:" /config/ocpasswd
}

# blue_green_promote <blue> <green> <green address> <password> has the owner
# sign in to green's panel with the password the cluster shares and promote
# green on its Failover page; green takes the primary's role and blue becomes
# its replica.
blue_green_promote() {
    local blue=$1 green=$2 two=$3 password=$4 out csrf base=https://$SMOKE_ID-$2:8443
    local -a web=(client_exec bgc curl -sS -m 30 --cacert "/tmp/$green-ca.pem"
        --resolve "$SMOKE_ID-$green:8443:$two" -b "/tmp/$green.jar" -c "/tmp/$green.jar")
    check "blue/green: the owner signs in to green's panel with the cluster's password" \
        panel_sign_in "$green" bgc "$password" || return 1
    out=$("${web[@]}" "$base/failover" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" "$base/failover/promote" 2>&1)
    check "blue/green: green's Failover page takes the promotion" \
        test "$out" == "303 $base/failover?done=promoting"
    check "blue/green: green becomes the primary" within 60 role_is "$green" primary || return 1
    check "blue/green: blue becomes its replica" within 30 role_is "$blue" replica
}

# Blue/green upgrades on one host, as the how-to sets them up: the new
# container, green, joins the old one's cluster with a join token, the owner
# promotes it on its Failover page, and the old one, blue, goes. With
# keepalived beside each, the floating address follows the promotion, and a
# client on blue signs in again on green through it. With HAProxy in front,
# PROXY_PROTOCOL=true and blue the only server it uses while blue is up,
# blue stops with its drain time: its session lasts into the drain while a
# new client goes to green, then ends and signs in again on green.
smoke_blue_green() {
    local ON_NET=$FAILOVER_NET out started took stopper
    local one=192.0.2.31 two=192.0.2.32 lb=192.0.2.33 vip=192.0.2.101
    local password=smoke-blue-green-password-1
    "$ENGINE" network create --subnet "$FAILOVER_SUBNET" "$FAILOVER_NET" >/dev/null || return 1
    AT_IP=192.0.2.41 start_client bgc
    AT_IP=192.0.2.42 start_client bgd

    blue_green_found bgk1 bgk2 "$one" "$two" "$password" || return 1
    check "blue/green: keepalived starts beside blue" \
        start_keepalived bgk1 "$one" "$two" "$vip" || return 1
    check "blue/green: keepalived starts beside green" \
        start_keepalived bgk2 "$two" "$one" "$vip" || return 1
    check "blue/green: blue, the primary, takes the floating address" \
        within 30 holds_vip bgk1 "$vip" || return 1
    if out=$(VIA=$vip connect bgd bgk1); then
        pass "blue/green: a client connects to blue through the floating address"
    else
        fail "blue/green: a client connects to blue through the floating address" "$out"
    fi
    blue_green_promote bgk1 bgk2 "$two" "$password" || return 1
    check "blue/green: the floating address follows the promotion to green" \
        within 30 holds_vip bgk2 "$vip" || return 1
    check "blue/green: blue leaves it" within 10 lacks_vip bgk1 "$vip"
    disconnect bgd >/dev/null 2>&1
    if out=$(VIA=$vip connect bgd bgk2); then
        pass "blue/green: the client signs in again through the floating address"
    else
        fail "blue/green: the client signs in again through the floating address" "$out"
    fi
    out=$(server_exec bgk2 occtl show users 2>&1)
    check "blue/green: green serves the new session" contains "$out" "$SMOKE_USER"
    disconnect bgd >/dev/null 2>&1
    for name in ka-bgk1 ka-bgk2 bgk1 bgk2; do
        "$ENGINE" rm -f "$SMOKE_ID-$name" >/dev/null 2>&1
    done

    blue_green_found bgh1 bgh2 "$one" "$two" "$password" PROXY_PROTOCOL=true DTLS=false \
        SERVER_DRAIN_MS=8000 || return 1
    "$ENGINE" run -d --name "$SMOKE_ID-bglb" --network "$FAILOVER_NET" --ip "$lb" "$CLIENT_IMAGE" \
        sleep 3600 >/dev/null
    check "blue/green: haproxy installed" client_exec bglb apk add --no-cache --quiet haproxy || return 1
    printf '%s\n' 'defaults' '    mode tcp' '    timeout connect 5s' '    timeout client 1h' \
        '    timeout server 1h' '    option redispatch' '    retries 3' 'frontend vpn' \
        '    bind :4443' '    default_backend ocserv' 'backend ocserv' \
        "    server blue $one:4443 send-proxy-v2 check check-send-proxy inter 1s" \
        "    server green $two:4443 send-proxy-v2 check check-send-proxy inter 1s backup" |
        "$ENGINE" exec -i "$SMOKE_ID-bglb" sh -c 'cat > /etc/haproxy/haproxy.cfg'
    "$ENGINE" exec -d "$SMOKE_ID-bglb" haproxy -f /etc/haproxy/haproxy.cfg
    for _ in $(seq 1 20); do
        out=$(client_exec bglb netstat -ltn 2>&1)
        [[ $out == *":4443 "* ]] && break
        sleep 1
    done
    if out=$(connect_via "$lb" bgd bgh1); then
        pass "blue/green: a client connects through haproxy"
    else
        fail "blue/green: a client connects through haproxy" "$out"
    fi
    out=$(server_exec bgh1 occtl show users 2>&1)
    check "blue/green: blue serves it" contains "$out" "$SMOKE_USER"
    blue_green_promote bgh1 bgh2 "$two" "$password" || return 1
    started=$(date +%s)
    "$ENGINE" stop -t 30 "$SMOKE_ID-bgh1" >/dev/null 2>&1 &
    stopper=$!
    sleep 4
    check "blue/green: blue's session lasts into its drain time" \
        client_exec bgd test -e /sys/class/net/tun0
    if out=$(connect_via "$lb" bgc bgh2); then
        pass "blue/green: a new client goes through haproxy to green while blue drains"
    else
        fail "blue/green: a new client goes through haproxy to green while blue drains" "$out"
    fi
    out=$(server_exec bgh2 occtl show users 2>&1)
    check "blue/green: green serves the new client" contains "$out" "$SMOKE_USER"
    wait "$stopper"
    took=$(($(date +%s) - started))
    check "blue/green: blue's stop waits for its drain time" test "$took" -ge 8
    check "blue/green: blue's session ends with the drain" tun_gone bgd
    if out=$(connect_via "$lb" bgd bgh2); then
        pass "blue/green: that client signs in again through haproxy, on green"
    else
        fail "blue/green: that client signs in again through haproxy, on green" "$out"
    fi
    for name in bgc bgd bglb bgh1 bgh2; do
        "$ENGINE" rm -f "$SMOKE_ID-$name" >/dev/null 2>&1
    done
    "$ENGINE" network rm "$FAILOVER_NET" >/dev/null 2>&1
    return 0
}

# failover_says <server> <address> <text> passes when the server's Failover
# page, fetched from the client bgc signed in to it, holds the text.
failover_says() {
    local out
    out=$(client_exec bgc curl -sS -m 20 --cacert "/tmp/$1-ca.pem" --resolve "$SMOKE_ID-$1:8443:$2" \
        -b "/tmp/$1.jar" "https://$SMOKE_ID-$1:8443/failover" 2>&1)
    [[ $out == *"$3"* ]] && return 0
    printf 'the Failover page of %s lacks "%s"\n' "$1" "$3"
    return 1
}

# An upgrade across versions, as the upgrade-without-downtime how-to runs it:
# blue and green start on the published image of an earlier release, green
# joins and takes blue's users, then moves to this image on its volume.
# Syncing waits, and green's log and Failover page say blue runs an older
# image than green's, which they name by this image's version and ocpanel's;
# green's sidebar names this image's version too. The owner promotes green,
# which takes the role without a handover; blue becomes its replica, and its
# Failover page says to upgrade it. Once blue runs this image too, a change
# made on green reaches it.
smoke_upgrade_versions() {
    local ON_NET=$FAILOVER_NET one=192.0.2.31 two=192.0.2.32 image
    local password=smoke-versions-password-1
    image=$(<"$REPO/VERSION")
    local -a member=(PANEL_ENABLED=true FAILOVER_ENABLED=true "PANEL_LAN_NETWORKS=$FAILOVER_SUBNET"
        "SRV_CN=$SMOKE_ID-vpn")
    "$ENGINE" network create --subnet "$FAILOVER_SUBNET" "$FAILOVER_NET" >/dev/null || return 1
    check "versions: the earlier release's image is pulled" \
        "$ENGINE" pull --quiet "$PREVIOUS_IMAGE" || return 1
    AT_IP=192.0.2.41 start_client bgc
    IMAGE=$PREVIOUS_IMAGE blue_green_found bvo1 bvo2 "$one" "$two" "$password" || return 1
    stop_server bvo2
    AT_IP=$two start_server bvo2 "${member[@]}" "PANEL_HOSTNAME=$SMOKE_ID-bvo2" FAILOVER_NAME=green
    check "versions: green starts on this image in blue's cluster" wait_ready bvo2 || return 1
    check "versions: green's pull before start waits on blue's version" \
        logged bvo2 "syncing waits because blue runs an image older than this server's image $image (ocpanel"
    check "versions: the owner signs in to green's panel" \
        within 30 panel_sign_in bvo2 bgc "$password" || return 1
    check "versions: green's Failover page says blue runs an older image" \
        within 30 failover_says bvo2 "$two" "Syncing waits because blue runs an image older than"
    check "versions: and names green's image and ocpanel versions" \
        failover_says bvo2 "$two" "image $image (ocpanel"
    check "versions: green's sidebar names this image's version" failover_says bvo2 "$two" "Image $image:"
    blue_green_promote bvo1 bvo2 "$two" "$password" || return 1
    check "versions: the owner signs in to blue's panel" panel_sign_in bvo1 bgc "$password" || return 1
    check "versions: blue's Failover page says to upgrade it" \
        within 30 failover_says bvo1 "$one" "so syncing waits: upgrade this server"
    server_exec bvo2 sh -c 'printf "route = 10.9.0.0/16\n" > /config/config-per-user/versions'
    stop_server bvo1
    AT_IP=$one start_server bvo1 "${member[@]}" "PANEL_HOSTNAME=$SMOKE_ID-bvo1" FAILOVER_NAME=blue \
        "FAILOVER_ADDRESS=$one"
    check "versions: blue starts on this image" wait_ready bvo1 || return 1
    check "versions: a change made on green reaches blue once both run this image" \
        within 30 server_exec bvo1 test -e /config/config-per-user/versions
    for name in bgc bvo1 bvo2; do
        "$ENGINE" rm -f "$SMOKE_ID-$name" >/dev/null 2>&1
    done
    "$ENGINE" network rm "$FAILOVER_NET" >/dev/null 2>&1
    return 0
}

section() {
    local before=$FAILED
    if [[ -n ${TEST_SECTIONS:-} && " $TEST_SECTIONS " != *" $1 "* ]]; then
        return 0
    fi
    note "section $1"
    if ! "$@"; then
        if ((FAILED == before)); then
            fail "$1 stopped early" || true
        else
            note "$1 stopped after a failed check"
        fi
    fi
}

run_smoke() {
    IMAGE=${1:?usage: tests/run.sh smoke <image>}
    select_engine
    server_flags
    SMOKE_CLEANUP=smoke_cleanup
    note "smoke tests of $IMAGE with $ENGINE $("$ENGINE" --version 2>&1)"
    "$ENGINE" network create "$SMOKE_NET" >/dev/null
    "$ENGINE" pull --quiet "$CLIENT_IMAGE" >/dev/null
    section smoke_tunnel
    section smoke_split
    section smoke_camouflage
    section smoke_upgrades
    section smoke_otp
    section smoke_panel
    section smoke_panel_codes
    section smoke_panel_restart
    section smoke_portal
    section smoke_onboarding
    section smoke_blocklist
    section smoke_crowdsec
    section smoke_ids
    section smoke_iptables
    section smoke_countries
    section smoke_alerts
    section smoke_metrics
    section smoke_backups
    section smoke_quotas
    section smoke_group_pool
    section smoke_sign_in_groups
    section smoke_sites
    section smoke_sites_by_hand
    section smoke_site_routes
    section smoke_balancer
    section smoke_certificates
    section smoke_panel_certificates
    section smoke_own_ca
    section smoke_radius
    section smoke_failover
    section smoke_blue_green
    section smoke_upgrade_versions
    section smoke_oidc
}

# panel_process <server> <mode> prints the uid and effective capabilities of
# the ocpanel process running in <mode> (helper or web), from /proc.
panel_process() {
    server_exec "$1" sh -c '
        for dir in /proc/[0-9]*; do
            command=$(tr "\0" " " < "$dir/cmdline" 2>/dev/null) || continue
            case $command in
                *"ocpanel $0"*) awk "/^Uid:/ { uid = \$2 } /^CapEff:/ { caps = \$2 } END { print uid, caps }" "$dir/status" ;;
            esac
        done' "$2"
}

smoke_panel() {
    local out uid i password admitted outside banned ip csrf key code id generated served renewed starts
    local base=https://$SMOKE_ID-panel:8443
    local new_password=smoke-panel-password-1
    check "panel: client c1 is running" server_ip c1 || return 1
    check "panel: client c2 is running" server_ip c2 || return 1
    check "panel: client c3 is running" server_ip c3 || return 1
    admitted=$(server_ip c1)
    outside=$(server_ip c2)
    banned=$(server_ip c3)
    # A ban score of 40 bans c3 after four wrong passwords and stays above
    # what c1 gathers through its connections and its locked user's refusal.
    # The location checks are on and have no data yet, since the first
    # download waits five minutes, so every connect runs the check and goes
    # through.
    start_server panel PANEL_ENABLED=true "PANEL_LAN_NETWORKS=$admitted/32" \
        "PANEL_ALLOWED_NETWORKS=$outside/32" MAX_BAN_SCORE=40 LOCATION_CHECKS=true
    check "panel: server starts with the panel on" wait_ready panel || return 1
    for i in $(seq 1 20); do
        out=$(server_logs panel)
        [[ $out == *"panel: serving https on port 8443"* ]] && break
        sleep 1
    done
    check "panel: first admin created with a one-time password" contains "$out" \
        "first admin 'admin' created as owner; one-time password: "
    check "panel: web process connected to the helper" contains "$out" "web process running as uid"
    check "panel: web process serves HTTPS" contains "$out" "panel: serving https on port 8443"
    check "panel: the user portal stays off unless enabled" lacks "$out" "VPN user portal"
    out=$(panel_process panel helper)
    check "panel: helper runs as root" matches "$out" '^0 '
    uid=$(server_exec panel id -u ocpanel)
    out=$(panel_process panel web)
    check "panel: web process runs as ocpanel" matches "$out" "^$uid "
    check "panel: web process has no capabilities" matches "$out" ' 0000000000000000$'
    out=$(server_exec panel stat -c '%U %a' /run/ocpanel/helper.sock 2>&1)
    check "panel: helper socket is ocpanel's, mode 600" contains "$out" "ocpanel 600"
    out=$(server_exec panel stat -c '%U %a' /run/ocpanel/location.sock 2>&1)
    check "panel: location socket is root's, mode 600" contains "$out" "root 600"
    out=$(server_exec panel stat -c '%U %a' /config/panel/admins.json 2>&1)
    check "panel: admins file is root's, mode 600" contains "$out" "root 600"
    out=$(server_exec panel certtool --certificate-info --infile /config/panel/tls/cert.pem 2>&1)
    check "panel: own certificate issued for the server name" contains "$out" "DNSname: $SMOKE_ID-panel"
    out=$(server_exec panel sh -c 'cmp /config/panel/tls/key.pem /config/certs/server-key.pem' 2>&1)
    check "panel: own key, not the VPN server's" contains "$out" "differ"
    out=$(server_exec panel stat -c '%U %a' /config/panel/tls/key.pem 2>&1)
    check "panel: panel key is root's, mode 600" contains "$out" "root 600"
    # The panel's certificate is issued again in place, as a renewal would,
    # and the web process serves the new one within the sampling interval
    # without starting again.
    ip=$(server_ip panel)
    served=$(served_serial "$ip" "$SMOKE_ID-panel")
    check "panel: the certificate it serves is read" matches "$served" '^serial='
    starts=$(server_logs panel | grep -c 'panel: serving https on port 8443')
    server_exec panel sh -c 'certtool --generate-certificate --load-privkey /config/panel/tls/key.pem \
        --load-ca-certificate /config/certs/ca.pem --load-ca-privkey /config/certs/ca-key.pem \
        --template /run/ocserv/panel.tmpl --outfile /config/panel/tls/cert.new >/dev/null 2>&1 &&
        mv /config/panel/tls/cert.new /config/panel/tls/cert.pem'
    renewed=$(server_exec panel cat /config/panel/tls/cert.pem |
        "$ENGINE" exec -i "$SMOKE_ID-c1" openssl x509 -noout -serial 2>&1)
    check "panel: the certificate is issued again with a new serial number" test "$renewed" != "$served"
    check "panel: a renewed certificate is served without a restart" \
        within 30 serves_serial "$ip" "$SMOKE_ID-panel" "$renewed"
    out=$(server_logs panel | grep -c 'panel: serving https on port 8443')
    check "panel: the web process kept running through the renewal" test "$out" == "$starts"
    out=$(server_exec panel cat /config/panel/audit.log 2>&1)
    check "panel: audit log records the first admin" contains "$out" '"action":"admin.bootstrap"'
    password=$(server_logs panel)
    password=${password##*one-time password: }
    password=${password%% *}
    check "panel: one-time password kept out of the audit log" lacks "$out" "$password"

    # c1 signs in, verifying the panel's certificate against the container's
    # ca.pem and keeping the panel's cookies in a jar of its own.
    ip=$(server_ip panel)
    local -a web=(client_exec c1 curl -sS -m 20 --cacert /tmp/panel-ca.pem
        --resolve "$SMOKE_ID-panel:8443:$ip" -b /tmp/panel.jar -c /tmp/panel.jar)
    server_exec panel cat /config/certs/ca.pem | "$ENGINE" exec -i "$SMOKE_ID-c1" sh -c 'cat > /tmp/panel-ca.pem'
    client_exec c1 cp /dev/null /tmp/panel.jar
    out=$("${web[@]}" -D - -o /dev/null "$base/login" 2>&1)
    check "panel: sign-in page served over verified https" contains "$out" "HTTP/1.1 200"
    check "panel: content security policy sent" contains "$out" "content-security-policy: default-src 'none'"
    check "panel: strict transport security sent" contains "$out" "strict-transport-security: max-age=31536000"
    check "panel: referrer policy lets browsers send the origin with forms" contains "$out" \
        "referrer-policy: same-origin"
    out=$("${web[@]}" -o /dev/null -w '%{http_code}' -H "Host: elsewhere.example" "$base/login" 2>&1)
    check "panel: another host name refused" test "$out" == 421
    out=$("${web[@]}" -o /dev/null -w '%{http_code}' -H "Origin: https://elsewhere.example" \
        --data-urlencode name=admin --data-urlencode "password=$password" "$base/login" 2>&1)
    check "panel: a sign-in posted from another site refused" test "$out" == 403
    out=$("${web[@]}" -o /dev/null -w '%{http_code}' \
        --data-urlencode name=admin --data-urlencode "password=$password" "$base/login" 2>&1)
    check "panel: a sign-in posted without an origin refused" test "$out" == 403
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode name=admin --data-urlencode "password=$password" "$base/login" 2>&1)
    check "panel: one-time password signs in and asks for a new one" test "$out" == "303 $base/password"
    out=$("${web[@]}" "$base/password" 2>&1)
    check "panel: password page asks to replace the one-time password" contains "$out" \
        "Replace your one-time password"
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode "current=$password" \
        --data-urlencode "new=$new_password" --data-urlencode "repeat=$new_password" "$base/password" 2>&1)
    check "panel: one-time password replaced" test "$out" == "303 $base/"
    out=$("${web[@]}" "$base/" 2>&1)
    check "panel: dashboard shown once signed in" contains "$out" '<h1 class="h1">Dashboard</h1>'
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" -d '' "$base/logout" 2>&1)
    check "panel: a sign-out without the session's token is sent to the sign-in page" \
        test "$out" == "303 $base/login"
    out=$("${web[@]}" "$base/" 2>&1)
    check "panel: which leaves the session open" contains "$out" '<h1 class="h1">Dashboard</h1>'
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" "$base/logout" 2>&1)
    check "panel: sign out" test "$out" == "303 $base/login"
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' "$base/" 2>&1)
    check "panel: signed out, the dashboard sends to the sign-in page" test "$out" == "303 $base/login"
    out=$("${web[@]}" -H "Origin: $base" \
        --data-urlencode name=admin --data-urlencode "password=$password" "$base/login" 2>&1)
    check "panel: one-time password works only once" contains "$out" "The admin name or password is wrong."
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode name=admin --data-urlencode "password=$new_password" "$base/login" 2>&1)
    check "panel: new password signs in" test "$out" == "303 $base/"
    out=$(server_exec panel cat /config/panel/audit.log 2>&1)
    check "panel: audit log records the password change" contains "$out" \
        '"action":"password.change","result":"allowed"'
    check "panel: new password kept out of the audit log" lacks "$out" "$new_password"

    # The owner adds an admin on the Admins page; the one-time password shown
    # there signs the new admin in, without the owner's cookies, to replace it.
    out=$("${web[@]}" "$base/admins" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -H "Origin: $base" --data-urlencode "csrf=$csrf" --data-urlencode change=add \
        --data-urlencode name=smoke-viewer --data-urlencode role=viewer "$base/admins/change" 2>&1)
    check "panel: the Admins page shows a new admin's one-time password once" contains "$out" \
        "One-time password for smoke-viewer"
    local viewer_password=${out#*id=\"one-time-password\">}
    viewer_password=${viewer_password%%<*}
    out=$(client_exec c1 curl -sS -m 20 --cacert /tmp/panel-ca.pem --resolve "$SMOKE_ID-panel:8443:$ip" \
        -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode name=smoke-viewer --data-urlencode "password=$viewer_password" "$base/login" 2>&1)
    check "panel: the new admin's one-time password signs in and asks for a new one" \
        test "$out" == "303 $base/password"
    out=$(server_exec panel cat /config/panel/audit.log 2>&1)
    check "panel: audit log records the added admin" contains "$out" \
        "added smoke-viewer as a viewer with a one-time password"
    check "panel: the new admin's one-time password kept out of the audit log" lacks "$out" "$viewer_password"
    out=$("${web[@]}" "$base/account" 2>&1)
    check "panel: the account page shows the admin's own account" contains "$out" \
        '<h1 class="h1">Your account</h1>'
    out=$("${web[@]}" "$base/password" 2>&1)
    check "panel: a password change by choice offers the way back" contains "$out" "Back to your account"

    # A setting the environment leaves unset is changed on the Settings page
    # and reaches the running server with a reload.
    out=$("${web[@]}" "$base/settings" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode "BANNER=Smoke banner" "$base/settings" 2>&1)
    check "panel: a reloadable setting is saved and reloaded" test "$out" == "303 $base/settings?done=reloaded"
    out=$(server_exec panel cat /run/ocserv/ocserv.conf 2>&1)
    check "panel: the running configuration has the new setting" contains "$out" 'banner = "Smoke banner"'
    out=$(server_exec panel cat /config/panel/settings.env 2>&1)
    check "panel: the setting is stored for the next start" contains "$out" "BANNER=Smoke banner"
    out=$(server_exec panel cat /config/panel/audit.log 2>&1)
    check "panel: audit log records the setting" contains "$out" \
        "set BANNER to Smoke banner; applied with a reload"
    out=$("${web[@]}" "$base/certificates" 2>&1)
    check "panel: the Certificates page shows the server's key pin" contains "$out" "pin-sha256:"
    check "panel: the Certificates page reads every certificate" lacks "$out" "could not be read"

    # c2 may reach the panel but is not on a trusted network: a password alone
    # opens only the page that sets up an authenticator app, and once one is
    # set up every sign-in from c2 also takes a code from it.
    local -a far=(client_exec c2 curl -sS -m 20 --cacert /tmp/panel-ca.pem
        --resolve "$SMOKE_ID-panel:8443:$ip" -b /tmp/panel.jar -c /tmp/panel.jar)
    server_exec panel cat /config/certs/ca.pem | "$ENGINE" exec -i "$SMOKE_ID-c2" sh -c 'cat > /tmp/panel-ca.pem'
    client_exec c2 cp /dev/null /tmp/panel.jar
    out=$("${far[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode name=admin --data-urlencode "password=$new_password" "$base/login" 2>&1)
    check "panel: off the trusted networks, a password alone leads to the authenticator setup" \
        test "$out" == "303 $base/enroll"
    out=$("${far[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' "$base/" 2>&1)
    check "panel: the setup session cannot open the dashboard" test "$out" == "303 $base/enroll"
    out=$("${far[@]}" "$base/enroll" 2>&1)
    check "panel: the setup page offers a passkey beside the app" contains "$out" "data-passkey-add"
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${far[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" "$base/enroll/start" 2>&1)
    check "panel: an authenticator key is issued" test "$out" == "303 $base/enroll"
    out=$("${far[@]}" "$base/enroll" 2>&1)
    check "panel: the key is shown as a QR code" contains "$out" '<svg class="qr"'
    key=${out#*class=\"mono key-text\">}
    key=${key%%<*}
    key=${key// /}
    code=$(client_exec c2 oathtool --totp -b "$key" 2>&1)
    out=$("${far[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode "code=$code" "$base/enroll" 2>&1)
    check "panel: a code from the app turns it on" test "$out" == "303 $base/"
    out=$("${far[@]}" "$base/" 2>&1)
    check "panel: dashboard shown once the app is on" contains "$out" '<h1 class="h1">Dashboard</h1>'
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${far[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" "$base/logout" 2>&1)
    check "panel: sign out off the trusted networks" test "$out" == "303 $base/login"
    out=$("${far[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode name=admin --data-urlencode "password=$new_password" "$base/login" 2>&1)
    check "panel: off the trusted networks, the password then asks for a code" \
        test "$out" == "303 $base/second-factor"
    code=$(client_exec c2 oathtool --totp -b -N "@$(($(date +%s) + 30))" "$key" 2>&1)
    out=$("${far[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "code=$code" "$base/second-factor" 2>&1)
    check "panel: password and code sign in" test "$out" == "303 $base/"
    out=$(server_exec panel cat /config/panel/audit.log 2>&1)
    check "panel: audit log records the authenticator setup" contains "$out" \
        '"action":"totp.confirm","result":"allowed"'
    check "panel: audit log records the sign-in with a code" contains "$out" '"detail":"password and authenticator code"'
    check "panel: authenticator key kept out of the audit log" lacks "$out" "$key"

    # A VPN client on c1 shows on the dashboard and the Sessions page, and
    # ending its session there drops its tunnel for good.
    check "panel: VPN user added" add_user panel
    if out=$(connect c1 panel); then
        pass "panel: a VPN client connects to the panel's server"
    else
        fail "panel: a VPN client connects to the panel's server" "$out"
    fi
    out=$("${web[@]}" "$base/" 2>&1)
    check "panel: the dashboard shows the VPN server running" contains "$out" '<div class="stat-v">Running</div>'
    out=$("${web[@]}" "$base/sessions" 2>&1)
    check "panel: the Sessions page lists the VPN user" contains "$out" "<div>$SMOKE_USER</div>"
    # How the session signed in comes from its connect event, which the
    # helper takes in from the session script's spool.
    for _ in $(seq 1 10); do
        [[ $out == *'<div class="cell-sub">Password</div>'* ]] && break
        sleep 1
        out=$("${web[@]}" "$base/sessions" 2>&1)
    done
    check "panel: the Sessions page says the VPN user signed in with a password" contains "$out" \
        '<div class="cell-sub">Password</div>'
    id=${out#*name=\"id\" value=\"}
    id=${id%%\"*}
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode "id=$id" "$base/sessions/end" 2>&1)
    check "panel: ending the session is confirmed" test "$out" == "303 $base/sessions?ended=1"
    check "panel: the ended session's tunnel drops" client_exec c1 sh -c '
        i=0
        while [ -e /sys/class/net/tun0 ] && [ "$i" -lt 20 ]; do sleep 1; i=$((i + 1)); done
        [ ! -e /sys/class/net/tun0 ]'
    check_fails "panel: the ended session does not reconnect" client_exec c1 pgrep -x openconnect
    out=$(server_exec panel cat /config/panel/audit.log 2>&1)
    check "panel: audit log records the ended session" contains "$out" "ended session $id of $SMOKE_USER"
    disconnect c1 >/dev/null 2>&1

    # A VPN user added in the panel gets an onboarding kit with the server's
    # key pin, as openssl computes it, and connects; a user given a generated
    # password connects with the password the kit shows; locked in the
    # panel, a user is refused.
    out=$("${web[@]}" "$base/users" 2>&1)
    check "panel: the VPN users page lists the user" contains "$out" \
        "<a class=\"name-link\" href=\"/users/$SMOKE_USER/settings\">$SMOKE_USER</a>"
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -H "Origin: $base" --data-urlencode "csrf=$csrf" --data-urlencode change=add \
        --data-urlencode name=panel-made --data-urlencode password_choice=type \
        --data-urlencode "password=$SMOKE_PASS" --data-urlencode groups= "$base/users/change" 2>&1)
    check "panel: a VPN user is added and gets an onboarding kit" contains "$out" "Onboarding kit for panel-made"
    check "panel: the kit gives the server's key pin" contains "$out" "pin-sha256:$(pin_of panel c1)"
    if out=$(connect c1 panel "" "" panel-made); then
        pass "panel: the user added in the panel connects"
    else
        fail "panel: the user added in the panel connects" "$out"
    fi
    disconnect c1 >/dev/null 2>&1
    out=$("${web[@]}" -H "Origin: $base" --data-urlencode "csrf=$csrf" --data-urlencode change=add \
        --data-urlencode name=panel-kit --data-urlencode password_choice=generate \
        --data-urlencode groups= "$base/users/change" 2>&1)
    generated=${out#*id=\"kit-password\">}
    generated=${generated%%<*}
    check "panel: a generated password is words and a number" matches "$generated" '^[a-z0-9]+(-[a-z0-9]+){5,}$'
    if out=$(connect c1 panel "" "" panel-kit "$generated"); then
        pass "panel: the user with a generated password connects with it"
    else
        fail "panel: the user with a generated password connects with it" "$out"
    fi
    disconnect c1 >/dev/null 2>&1
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode change=lock --data-urlencode name=panel-made \
        "$base/users/change" 2>&1)
    check "panel: the user is locked" test "$out" == "303 $base/users?done=lock"
    check_fails "panel: a locked user is refused" connect c1 panel "" "" panel-made
    disconnect c1 >/dev/null 2>&1
    out=$(server_exec panel sh -c 'stat -c "%a" /config/ocpasswd; cat /config/ocpasswd' 2>&1)
    check "panel: the password file stays private" matches "$out" '^600'
    check "panel: the locked user keeps a marked password" contains "$out" "panel-made:*:!"

    # A fixed address saved on a user's settings page is the one ocserv gives
    # them at their next connection, and a group made on the Groups page gets
    # a settings file ocserv reads.
    out=$("${web[@]}" "$base/users/$SMOKE_USER/settings" 2>&1)
    check "panel: the user's settings page is shown" contains "$out" "Settings for $SMOKE_USER"
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode action=save \
        --data-urlencode fixed_ipv4=192.168.255.77 "$base/users/$SMOKE_USER/settings" 2>&1)
    check "panel: a fixed VPN address is saved for the user" test "$out" == \
        "303 $base/users/$SMOKE_USER/settings?done=saved"
    out=$(server_exec panel cat "/config/config-per-user/$SMOKE_USER" 2>&1)
    check "panel: the user's settings file contains the address" contains "$out" "explicit-ipv4 = 192.168.255.77"
    if out=$(connect c1 panel); then
        check "panel: the user gets the fixed address at the next connection" test "$out" == 192.168.255.77
    else
        fail "panel: the user gets the fixed address at the next connection" "$out"
    fi
    disconnect c1 >/dev/null 2>&1
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode name=smoke-group "$base/groups" 2>&1)
    check "panel: a group is created" test "$out" == "303 $base/groups/smoke-group?done=created"
    check "panel: the group gets a settings file" server_exec panel test -f /config/config-per-group/smoke-group
    out=$("${web[@]}" "$base/groups/smoke-group" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode action=save --data-urlencode extra-idle-timeout=900 \
        --data-urlencode extra-ipv4-network=10.77.0.0/24 "$base/groups/smoke-group" 2>&1)
    check "panel: a group's further settings are saved" test "$out" == "303 $base/groups/smoke-group?done=saved"
    out=$(server_exec panel cat /config/config-per-group/smoke-group 2>&1)
    check "panel: the group's file contains its idle timeout" contains "$out" "idle-timeout = 900"
    check "panel: the group's pool is written as a network and a netmask" contains "$out" \
        $'ipv4-network = 10.77.0.0\nipv4-netmask = 255.255.255.0'
    out=$("${web[@]}" -H "Origin: $base" --data-urlencode "csrf=$csrf" --data-urlencode action=save \
        --data-urlencode extra-ipv4-network=192.168.255.0/25 "$base/groups/smoke-group" 2>&1)
    check "panel: a group pool inside the server's pool is refused" contains "$out" "overlaps the VPN"
    out=$(server_exec panel cat /config/panel/audit.log 2>&1)
    check "panel: audit log records the user's settings" contains "$out" \
        "set the settings of user $SMOKE_USER: fixed address 192.168.255.77"
    out=$("${web[@]}" "$base/api/history" 2>&1)
    check "panel: the dashboard history contains samples" matches "$out" '"interval":10,"time":\[[0-9]'

    # Wrong passwords from c3 get its address banned; the Bans page shows the
    # ban with the running ban score, and lifting it there clears it in ocserv.
    check "panel: wrong passwords get an address banned" guess_until_banned c3 panel
    out=$("${web[@]}" "$base/bans" 2>&1)
    check "panel: the Bans page lists the banned address" contains "$out" "<td class=\"mono\">$banned</td>"
    check "panel: the Bans page states the running ban score" contains "$out" "when its points reach 40"
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode "address=$banned" "$base/bans/unban" 2>&1)
    check "panel: lifting the ban is confirmed" test "$out" == "303 $base/bans?done=1"
    out=$(server_exec panel occtl --json show ip bans 2>&1)
    check "panel: ocserv no longer bans the address" lacks "$out" "\"$banned\""
    out=$(server_exec panel cat /config/panel/audit.log 2>&1)
    check "panel: audit log records the lifted ban" contains "$out" "lifted the ban on $banned"
    out=$("${web[@]}" "$base/audit" 2>&1)
    check "panel: the Audit log page shows the lifted ban" contains "$out" "Lifted the ban on $banned"

    # The live events hold the connects and disconnects the session script
    # recorded, and the refused sign-ins and the ban the log relay found in
    # ocserv's log, whose lines still reach the container log.
    local banned_row="\"name\":\"$banned\",\"name_mono\":true,\"state\":{\"label\":\"Banned\""
    local user_row="\"name\":\"$SMOKE_USER\",\"name_mono\":false,\"state\":{\"label\":"
    for i in $(seq 1 15); do
        out=$("${web[@]}" "$base/api/events" 2>&1)
        [[ $out == *"$banned_row"* ]] && break
        sleep 1
    done
    check "panel: the live events show a VPN user connecting" contains "$out" "${user_row}\"Connected\""
    check "panel: the live events say the VPN user signed in with a password" contains "$out" \
        '"text":"Password"'
    check "panel: the live events show a VPN user disconnecting" contains "$out" \
        "${user_row}\"Disconnected\""
    check "panel: the live events show a refused sign-in" contains "$out" "${user_row}\"Sign-in failed\""
    check "panel: the live events say why the sign-in was refused" contains "$out" \
        '"reasons":["Wrong password"]'
    check "panel: the live events show the ban" contains "$out" "$banned_row"
    out=$(server_logs panel)
    check "panel: with the location checks on, VPN users connect" contains "$out" \
        "user $SMOKE_USER connected from"
    check "panel: the helper replied to every connect's location check" lacks "$out" \
        "without a location check"
    out=$(server_exec panel env USERNAME="$SMOKE_USER" IP_REAL=203.0.113.5 \
        ocpanel check-location 2>&1; echo "exit $?")
    check "panel: ocpanel check-location gets the helper's reply" test "$out" == "exit 0"
    out=$("${web[@]}" "$base/bans" 2>&1)
    check "panel: the Bans page shows the location checks waiting for data" contains "$out" \
        "Waiting for data"
    check "panel: the Bans page locks the setting LOCATION_CHECKS makes" contains "$out" \
        "LOCATION_CHECKS</span> in the container's environment."
    out=$("${web[@]}" "$base/" 2>&1)
    check "panel: the dashboard lists recent events" contains "$out" 'data-kind="ban">'
    out=$(server_logs panel)
    check "panel: ocserv's log still reaches the container log" contains "$out" \
        "failed authentication for '$SMOKE_USER'"
    out=$(server_exec panel sh -c 'stat -c "%U %a" /run/ocserv/panel-events
        if [ -z "$(ls -A /run/ocserv/panel-events)" ]; then echo empty; else ls -A /run/ocserv/panel-events; fi' 2>&1)
    check "panel: the event spool is root's, mode 700, and emptied" test "$out" == "root 700
empty"

    out=$(server_exec panel nft list chain inet vpn_gateway input 2>&1)
    check "panel: firewall admits the LAN client to the panel's port" matches "$out" \
        "tcp dport 8443 ip saddr ${admitted//./\\.}(/32)? accept"
    check "panel: firewall admits PANEL_ALLOWED_NETWORKS to the panel's port" matches "$out" \
        "tcp dport 8443 ip saddr ${outside//./\\.}(/32)? accept"
    check "panel: firewall admits the VPN pool to the panel's port" contains "$out" \
        "tcp dport 8443 ip saddr 192.168.255.0/24 accept"
    check "panel: firewall drops the panel's port for everyone else" contains "$out" "tcp dport 8443 drop"
    out=$(client_exec c3 bash -c 'timeout 5 bash -c "exec 3<>/dev/tcp/$0/8443"; echo "exit $?"' "$ip" 2>&1)
    check "panel: an address not admitted cannot connect" contains "$out" "exit 124"
    stop_server panel
}

# Checks for a platform that runs only under emulation, where tunnels and
# netfilter are not available: every shipped program runs, the unit suite
# passes with the image's own bash and tools, and ocserv accepts a rendered
# configuration with certificates the image's certtool created.
run_emulated() {
    IMAGE=${1:?usage: tests/run.sh emulated <image>}
    select_engine
    local tool
    local -a platform=()
    if [[ -n ${TEST_PLATFORM:-} ]]; then
        platform=(--platform "$TEST_PLATFORM")
    fi
    note "emulated checks of $IMAGE (${TEST_PLATFORM:-host platform}) with $ENGINE"
    for tool in "ocserv --version" "occtl --version" "ocpasswd --version" "ocpanel --version" "certtool --version" \
        "iptables-legacy --version" "bash --version" "tini --version"; do
        # shellcheck disable=SC2086
        check "emulated: $tool" "$ENGINE" run --rm "${platform[@]}" --entrypoint ${tool%% *} "$IMAGE" ${tool#* }
    done
    # nft opens a netfilter netlink socket even for --version, which QEMU's
    # user-mode emulation does not support, so only its libraries are checked.
    check "emulated: nft and its libraries load" "$ENGINE" run --rm "${platform[@]}" \
        --entrypoint sh "$IMAGE" -c 'ldd /usr/sbin/nft'
    local panel
    panel=$("$ENGINE" run --rm "${platform[@]}" -e PANEL_HOSTNAME=vpn.example.com \
        --entrypoint ocpanel "$IMAGE" check-config 2>&1)
    check "emulated: ocpanel starts a passkey registration" contains "$panel" \
        "passkeys: available, bound to vpn.example.com"
    check "emulated: unit suite inside the image" "$ENGINE" run --rm "${platform[@]}" -v "$REPO:/src:ro" \
        --entrypoint bash "$IMAGE" /src/tests/run.sh unit
    check "emulated: ocserv accepts the rendered configuration" "$ENGINE" run --rm "${platform[@]}" \
        -e CONFIG_DIR=/tmp/config -e RUNTIME_DIR=/tmp/run --entrypoint bash "$IMAGE" -c '
        set -Eeuo pipefail
        for module in common settings legacy certs config system firewall ids; do
            source /usr/local/lib/ocserv-docker/$module.sh
        done
        load_settings; prepare_dirs; ensure_certificates; ensure_passwd_file
        IPV6_ENABLED=true RESTRICT_ENABLED=false
        conf_build; conf_write "$RUNTIME_DIR/ocserv.conf" test
        ocserv --test-config --config "$RUNTIME_DIR/ocserv.conf"'
}

# The image's packages and files: no vulnerability and no secret, as trivy
# finds them, but those tests/trivyignore waives. trivy.json in the reports
# lists every finding, the waived ones included.
security_image() {
    "$ENGINE" save -o "$T/image.tar" "$IMAGE" || return 1
    cp "$REPO/tests/trivyignore" "$T/trivyignore" || return 1
    chmod 0755 "$T"
    chmod 0644 "$T/image.tar" "$T/trivyignore"
    check "security: trivy writes its report of the image" \
        "$ENGINE" run --rm -v "$T:/work:ro" -v "$SECURITY_REPORTS:/out" "$TRIVY_IMAGE" image --quiet \
        --input /work/image.tar --scanners vuln,secret --format json --output /out/trivy.json
    check "security: trivy finds no vulnerability and no secret that tests/trivyignore does not waive" \
        "$ENGINE" run --rm -v "$T:/work:ro" "$TRIVY_IMAGE" image --quiet --input /work/image.tar \
        --scanners vuln,secret --ignorefile /work/trivyignore --exit-code 1 --format table
}

# zap_port <host> <address> <url> <label>: ZAP's baseline scan of one port,
# which fails on any warning tests/zap-baseline.conf does not accept.
zap_port() {
    cp "$REPO/tests/zap-baseline.conf" "$SECURITY_REPORTS/zap-baseline.conf"
    "$ENGINE" run --rm --network "$SECURITY_NET" --add-host "$1:$2" -v "$SECURITY_REPORTS:/zap/wrk:rw" \
        "$ZAP_IMAGE" zap-baseline.py -t "$3" -c zap-baseline.conf -J "zap-$4.json" -r "zap-$4.html"
}

# testssl_port <host> <address> <port>: testssl.sh's findings on one port,
# which fail at MEDIUM and above unless TESTSSL_ACCEPTED names them.
testssl_port() {
    "$ENGINE" run --rm --network "$SECURITY_NET" --add-host "$1:$2" -v "$SECURITY_REPORTS:/out" \
        "$TESTSSL_IMAGE" --warnings batch --quiet --color 0 --ip "$2" \
        --jsonfile "/out/testssl-$3.json" "$1:$3" >"$SECURITY_REPORTS/testssl-$3.txt" 2>&1
    python3 -I - "$SECURITY_REPORTS/testssl-$3.json" "$TESTSSL_ACCEPTED" <<'EOF'
import json
import sys

accepted = set(sys.argv[2].split())
with open(sys.argv[1]) as report:
    findings = [item for item in json.load(report)
                if item.get("severity") in ("MEDIUM", "HIGH", "CRITICAL") and item["id"] not in accepted]
for item in findings:
    print(item["severity"], item["id"], item.get("finding", ""))
sys.exit(1 if findings else 0)
EOF
}

# The ports a server exposes with the panel, the portal and the metrics
# port on, reached by the host name they answer to, as from the internet.
security_web() {
    local host ip port
    "$ENGINE" network create --subnet "$SECURITY_SUBNET" "$SECURITY_NET" >/dev/null || return 1
    ON_NET=$SECURITY_NET start_server security PANEL_ENABLED=true PANEL_PORTAL_ENABLED=true \
        "PANEL_ALLOWED_NETWORKS=$SECURITY_SUBNET" METRICS_PORT=8447 "METRICS_NETWORKS=$SECURITY_SUBNET"
    check "security: the server starts with the panel, the portal and the metrics port" \
        wait_ready security || return 1
    for _ in $(seq 1 30); do
        [[ $(server_logs security) == *"serving the VPN user portal on port 8444"* ]] && break
        sleep 1
    done
    host=$SMOKE_ID-security
    ip=$(ON_NET=$SECURITY_NET server_ip security)
    for port in 4443 8443 8444; do
        check "security: ZAP's baseline accepts every answer on port $port" \
            zap_port "$host" "$ip" "https://$host:$port/" "$port"
        check "security: testssl.sh finds no weakness on port $port" testssl_port "$host" "$ip" "$port"
    done
    check "security: ZAP's baseline accepts every answer on the metrics port" \
        zap_port "$host" "$ip" "http://$host:8447/" 8447
    stop_server security
}

# Removes what the security mode made, and hands its reports back to the
# user who ran it, as rootless podman leaves the scanners' files owned by
# their own mapped users.
security_cleanup() {
    smoke_cleanup
    "$ENGINE" network inspect "$SECURITY_NET" >/dev/null 2>&1 && "$ENGINE" network rm "$SECURITY_NET" >/dev/null 2>&1
    if [[ $ENGINE == podman ]]; then
        podman unshare chown -R 0:0 "$SECURITY_REPORTS" >/dev/null 2>&1
    fi
    return 0
}

run_security() {
    IMAGE=${1:?usage: tests/run.sh security <image>}
    select_engine
    server_flags
    SECURITY_REPORTS=${SECURITY_REPORTS:-$PWD/security-reports}
    mkdir -p "$SECURITY_REPORTS"
    chmod 0777 "$SECURITY_REPORTS"
    SMOKE_CLEANUP=security_cleanup
    note "security scans of $IMAGE with $ENGINE, reports in $SECURITY_REPORTS"
    section security_image
    section security_web
}

summary() {
    printf '%s %s passed, %s failed\n' "$(stamp)" "$PASSED" "$FAILED"
    ((FAILED == 0))
}

case ${1:-} in
    unit)
        run_unit
        summary
        ;;
    smoke)
        run_smoke "${2:-}"
        summary
        ;;
    emulated)
        section run_emulated "${2:-}"
        summary
        ;;
    security)
        run_security "${2:-}"
        summary
        ;;
    *)
        printf 'usage: %s unit | smoke <image> | emulated <image> | security <image>\n' "$0" >&2
        exit 2
        ;;
esac
