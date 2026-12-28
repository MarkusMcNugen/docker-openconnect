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
#   tests/run.sh ocserv            runs ocserv's own tests on the patched source of
#                                  the release that OCSERV_VERSION names, the newest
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

# beat <line> records the last line the suite printed. heartbeat, started
# below, prints a line every 10 s while the suite prints nothing else, so a
# long wait shows as a wait; it ends when cleanup removes $T.
beat() { printf '%s\n' "$1" >"$T/beat"; }
heartbeat() {
    local mtime age shown=0
    while [[ -e $T/beat ]]; do
        sleep 1
        mtime=$(stat -c %Y "$T/beat" 2>/dev/null) || break
        age=$(($(date +%s) - mtime))
        if ((age < 10)); then
            shown=0
        elif ((age - shown >= 10)); then
            shown=$age
            printf '%s      still waiting, %s s after: %s\n' "$(stamp)" "$age" "$(cat "$T/beat" 2>/dev/null)"
        fi
    done
}
beat "run.sh started"
heartbeat &

note() { printf '%s      %s\n' "$(stamp)" "$*"; beat "$*"; }

# Whether a background job of this shell still runs. A job that has ended
# stays a zombie, with its /proc entry, until wait reaps it.
running() { [[ -e /proc/$1 && $(ps -o stat= -p "$1" 2>/dev/null) != Z* ]]; }

pass() {
    PASSED=$((PASSED + 1))
    printf '%s PASS %s\n' "$(stamp)" "$1"
    beat "PASS $1"
}

# fail <name> [<detail>] counts a failure, prints it with its detail
# indented, and returns 1, so `check ... || return 1` ends a section.
fail() {
    local line
    FAILED=$((FAILED + 1))
    printf '%s FAIL %s\n' "$(stamp)" "$1"
    beat "FAIL $1"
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

# check_here <name> <command>... passes when the command succeeds, running it
# in this shell so it can set the caller's variables; a command that fails
# leaves what went wrong in why, which the caller declares.
check_here() {
    local name=$1
    shift
    why=""
    if "$@"; then
        pass "$name"
    else
        fail "$name" "$why"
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

# same_text <text> <expected> passes when the two are the same, and else
# prints both with their control characters escaped.
same_text() {
    [[ $1 == "$2" ]] || {
        printf 'expected: %q\ngot: %q\n' "$2" "$1"
        return 1
    }
}

# same_lines <one> <other> passes when the two texts have the same lines in
# any order, and else prints the lines only one of them has.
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
    check "defaults: strict TLS priorities, ML-KEM hybrid groups first, then P-384" has_line "$c" "tls-priorities = \"NORMAL:%SERVER_PRECEDENCE:%COMPAT:-VERS-ALL:+VERS-TLS1.3:+VERS-TLS1.2:-RSA:-DHE-RSA:-AES-128-CBC:-AES-256-CBC:-CAMELLIA-128-CBC:-CAMELLIA-256-CBC:-3DES-CBC:-ARCFOUR-128:-SHA1:-SIGN-RSA-SHA1:-SIGN-ECDSA-SHA1:-SIGN-DSA-SHA1:-GROUP-ALL:+GROUP-X25519-MLKEM768:+GROUP-SECP256R1-MLKEM768:+GROUP-SECP384R1-MLKEM1024:+GROUP-SECP384R1:+GROUP-SECP521R1:+GROUP-SECP256R1:+GROUP-X25519:+GROUP-X448:+GROUP-FFDHE2048:+GROUP-FFDHE3072:+GROUP-FFDHE4096:+GROUP-FFDHE6144:+GROUP-FFDHE8192\""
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
    check "defaults: no group at an address of its own" key_count "$c" select-group-by-url 0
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
    check_fails "profile: nothing is written without BACKUP_SERVERS or camouflage" test -e "$T/run/called"
    check_fails "profile: a list ocpanel refuses stops the start" \
        lib_run BACKUP_SERVERS=bad -- 'ocpanel() { return 1; }; load_settings; write_profile'
    lib_run CAMOUFLAGE_SECRET=hidden-door SRV_CN=vpn1.example.com -- '
        ocpanel() {
            printf "%s|%s|%s\n" "$1" "$BACKUP_SERVERS" "$CAMOUFLAGE_SECRET" >"$RUNTIME_DIR/called"
        }
        load_settings; write_profile'
    check "profile: with camouflage ocpanel writes it with the secret, without BACKUP_SERVERS" has_line \
        "$T/run/called" "anyconnect-profile||hidden-door"
    rm -f -- "$T/run/called"
    render "$c" CAMOUFLAGE_SECRET=hidden-door SRV_CN=vpn1.example.com
    check "profile: with camouflage user-profile names the profile" has_line "$c" \
        "user-profile = $T/run/vpn1.example.com.xml"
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
    check_fails "radius: the record has neither secret" \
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
    check "oidc: a provider that does not respond leaves the login off by default" has_line \
        "$T/run/started" false
    check "oidc: and the log says single sign-on is off until the next start" contains "$out" "single sign-on is off until the next start"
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
    check "env: a group at an address of its own" has_line "$c" "select-group-by-url = true"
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
    check "auth: the bundle of client CAs verifies certificates" has_line "$c" \
        "ca-cert = $T/config/certs/client-ca-bundle.pem"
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
    check "auth: render-config's modules give ocserv the bundle of client CAs" has_line "$c" \
        "ca-cert = $T/config/certs/client-ca-bundle.pem"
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

# ocserv saves its sessions on the volume and, in a cluster, reads the other
# servers' copies, unless SAVE_SESSIONS turns that off; then the next start
# removes what an earlier one saved.
unit_sessions() {
    local c=$T/sessions.conf s=$T/sessions-settings dir=$T/sessions-config
    render "$c"
    check "sessions: saved on the volume by default" has_line "$c" "session-dir = $T/config/sessions"
    check "sessions: no copies without a cluster" key_count "$c" session-peer-dir 0
    render "$c" PANEL_ENABLED=true FAILOVER_ENABLED=true
    check "sessions: the other servers' copies in a cluster" has_line "$c" \
        "session-peer-dir = $T/config/panel/peer-sessions"
    render "$c" SAVE_SESSIONS=no PANEL_ENABLED=true FAILOVER_ENABLED=true
    check "sessions: none are saved with SAVE_SESSIONS=no" key_count "$c" session-dir 0
    check "sessions: and no copies are read" key_count "$c" session-peer-dir 0
    check_fails "sessions: any other value is refused" render "$c" SAVE_SESSIONS=maybe
    mkdir -p "$dir/sessions"
    : >"$dir/sessions/alive"
    lib_run CONFIG_DIR="$dir" STATE="$s" -- 'load_settings; prepare_dirs; write_settings_state "$STATE"'
    check "sessions: a start keeps what is saved" test -e "$dir/sessions/alive"
    check "sessions: the setting changes with a reload" has_line "$s" $'SAVE_SESSIONS\treload\tdefault\ttrue'
    lib_run CONFIG_DIR="$dir" SAVE_SESSIONS=false -- 'load_settings; prepare_dirs'
    check_fails "sessions: a start without saved sessions removes them" test -e "$dir/sessions"
}

# ocserv exchanges many packets with the kernel in one call, unless
# PACKET_BURSTS turns that off.
unit_packet_bursts() {
    local c=$T/bursts.conf s=$T/bursts-settings
    render "$c"
    check "packet bursts: on by default" has_line "$c" "packet-bursts = true"
    render "$c" PACKET_BURSTS=no
    check "packet bursts: off with PACKET_BURSTS=no" has_line "$c" "packet-bursts = false"
    check_fails "packet bursts: any other value is refused" render "$c" PACKET_BURSTS=maybe
    lib_run STATE="$s" -- 'load_settings; write_settings_state "$STATE"'
    check "packet bursts: the setting changes with a reload" has_line "$s" $'PACKET_BURSTS\treload\tdefault\ttrue'
}

# The admin panel's stored settings fill what the environment leaves unset,
# and the state file names where each setting's value came from.
unit_panel_settings() {
    local c=$T/panel.conf s=$T/panel-settings
    mkdir -p "$T/config/panel"
    printf '%s\n' 'DNS_SERVERS=10.0.0.53' 'IDLE_TIMEOUT=900' 'MAX_CLIENTS=50' \
        'SERVER_DRAIN_MS=15000' 'PROXY_PROTOCOL=true' 'DYNAMIC_DNS=true' \
        'PROXY_PAC_URL=http://proxy.example.com/%{G}.pac' 'SIGN_IN_GROUPS=staff[Staff network],guests' \
        'METRICS_PER_USER=true' 'PORTAL_APPS_DOMAIN=apps.example.com' >"$T/config/panel/settings.env"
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
    check "panel settings: the domain for web apps changes with a reload" has_line "$s" \
        $'PORTAL_APPS_DOMAIN\treload\tpanel\tapps.example.com'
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
    check "panel settings: the Google Workspace pull's interval changes with a reload, from its default" \
        has_line "$s" $'GOOGLE_PULL_MINUTES\treload\tdefault\t15'
    check "panel settings: the largest upload changes with a reload, from its default" has_line "$s" \
        $'PORTAL_UPLOAD_MAX_MB\treload\tdefault\t1024'
    for default in ACTION=lockdown FAILED_SIGN_INS=50 LOCKDOWN_MINUTES=15 RECORDING_DAYS=7 \
        KNOWN_NETWORKS=providers KNOWN_DAYS=180 ACCOUNT_FAILED_SIGN_INS=10 GUESSED_PASSWORD=lock \
        LOCKS_DOUBLE=true LONGEST_LOCK_HOURS=24 LONGEST_BLOCK_DAYS=30 SIGNALS=true; do
        check "panel settings: ATTACK_${default%%=*} changes with a reload, from its default" has_line "$s" \
            "ATTACK_${default%%=*}"$'\treload\tdefault\t'"${default#*=}"
    done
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
    check_fails "validation: a Google Workspace pull every 0 minutes" render "$x" GOOGLE_PULL_MINUTES=0
    check_fails "validation: a Google Workspace pull interval that is no number" render "$x" \
        GOOGLE_PULL_MINUTES=hourly
    check "validation: a Google Workspace pull every 60 minutes is taken" render "$x" GOOGLE_PULL_MINUTES=60
    check_fails "validation: an action against attacks that there is not" render "$x" ATTACK_ACTION=block
    check "validation: the attack protection can be off" render "$x" ATTACK_ACTION=off
    check_fails "validation: fewer than 5 failed sign-ins as an attack" render "$x" ATTACK_FAILED_SIGN_INS=4
    check_fails "validation: more than 100,000 failed sign-ins as an attack" render "$x" \
        ATTACK_FAILED_SIGN_INS=100001
    check "validation: 5 failed sign-ins as an attack are taken" render "$x" ATTACK_FAILED_SIGN_INS=5
    check_fails "validation: a lockdown longer than a day" render "$x" ATTACK_LOCKDOWN_MINUTES=1441
    check "validation: a lockdown that an admin ends is taken" render "$x" ATTACK_LOCKDOWN_MINUTES=0
    check_fails "validation: unknown kind of known networks" render "$x" ATTACK_KNOWN_NETWORKS=countries
    check_fails "validation: an account's lock after more than 1,000 failed sign-ins" render "$x" \
        ATTACK_ACCOUNT_FAILED_SIGN_INS=1001
    check "validation: no such lock for an account is taken" render "$x" ATTACK_ACCOUNT_FAILED_SIGN_INS=0
    check_fails "validation: unknown action for a guessed password" render "$x" ATTACK_GUESSED_PASSWORD=ignore
    check_fails "validation: 2 days of recording before a lockdown" render "$x" ATTACK_RECORDING_DAYS=2
    check "validation: 3 days of recording are taken" render "$x" ATTACK_RECORDING_DAYS=3
    check_fails "validation: 91 days of recording" render "$x" ATTACK_RECORDING_DAYS=91
    check_fails "validation: a network that stays known for 29 days" render "$x" ATTACK_KNOWN_DAYS=29
    check_fails "validation: a network that stays known for 1800 days" render "$x" ATTACK_KNOWN_DAYS=1800
    check "validation: a network that stays known for 730 days is taken" render "$x" ATTACK_KNOWN_DAYS=730
    check_fails "validation: a longest lock of 0 hours" render "$x" ATTACK_LONGEST_LOCK_HOURS=0
    check "validation: a longest lock of 720 hours is taken" render "$x" ATTACK_LONGEST_LOCK_HOURS=720
    check_fails "validation: a longest block of 366 days" render "$x" ATTACK_LONGEST_BLOCK_DAYS=366
    check_fails "validation: a longest block that is no number" render "$x" ATTACK_LONGEST_BLOCK_DAYS=month
    check_fails "validation: unknown value for locks that double" render "$x" ATTACK_LOCKS_DOUBLE=maybe
    check_fails "validation: unknown value for other servers' signals" render "$x" ATTACK_SIGNALS=maybe
    check "validation: a domain for web apps is taken" render "$x" PORTAL_APPS_DOMAIN=apps.example.com
    check_fails "validation: a domain for web apps that is a web address" render "$x" \
        PORTAL_APPS_DOMAIN=https://apps.example.com
    check_fails "validation: a domain for web apps that is an IP address" render "$x" PORTAL_APPS_DOMAIN=192.0.2.7
    check "validation: uploads without a limit are taken" render "$x" PORTAL_UPLOAD_MAX_MB=0
    check_fails "validation: a largest upload that is no number" render "$x" PORTAL_UPLOAD_MAX_MB=1GB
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
    check "validation: ML-DSA-65 is a key type" render "$x" CERT_KEY_TYPE=mldsa65
    check "validation: P-521 is a key type" render "$x" CERT_KEY_TYPE=p521
    check "validation: yes is a boolean" render "$x" CLIENT_TO_CLIENT=yes POWER_USER=No
}

# Camouflage: what turns it on, where its secret comes from, and what stops
# the start.
unit_camouflage() {
    local dir=$T/camouflage-config c=$T/camouflage.conf
    local kept=0123456789abcdef0123456789abcdef
    mkdir -p "$dir"
    check "camouflage: off by default on a server that has run before" lib_run CONFIG_DIR="$dir" -- '
        load_settings; [[ $CAMOUFLAGE_ENABLED == false && -z ${CAMOUFLAGE_SECRET:-} ]]'
    check "camouflage: on for a new server, with its secret still to make" lib_run CONFIG_DIR="$dir" \
        CONFIG_WAS_EMPTY=true -- '
        load_settings; [[ $CAMOUFLAGE_ENABLED == true && -z ${CAMOUFLAGE_SECRET:-} ]]'
    check "camouflage: CAMOUFLAGE_ENABLED=false keeps a new server's off" lib_run CONFIG_DIR="$dir" \
        CONFIG_WAS_EMPTY=true CAMOUFLAGE_ENABLED=false -- 'load_settings; [[ $CAMOUFLAGE_ENABLED == false ]]'
    check "camouflage: CAMOUFLAGE_SECRET turns it on with that secret" lib_run CONFIG_DIR="$dir" \
        CAMOUFLAGE_SECRET=hidden-door -- '
        load_settings; [[ $CAMOUFLAGE_ENABLED == true && $CAMOUFLAGE_SECRET == hidden-door ]]'
    check_fails "camouflage: CAMOUFLAGE_SECRET with CAMOUFLAGE_ENABLED=false stops the start" \
        lib_run CONFIG_DIR="$dir" CAMOUFLAGE_SECRET=hidden-door CAMOUFLAGE_ENABLED=false -- 'load_settings'
    check_fails "camouflage: an unknown CAMOUFLAGE_ENABLED value stops the start" \
        lib_run CONFIG_DIR="$dir" CAMOUFLAGE_ENABLED=maybe -- 'load_settings'
    check_fails "camouflage: on without a secret stops the configuration" render "$c" CONFIG_DIR="$dir" \
        CAMOUFLAGE_ENABLED=true
    printf '%s\n' "$kept" >"$dir/camouflage-secret"
    check "camouflage: the kept secret turns it on" lib_run CONFIG_DIR="$dir" KEPT="$kept" -- '
        load_settings; [[ $CAMOUFLAGE_ENABLED == true && $CAMOUFLAGE_SECRET == "$KEPT" ]]'
    check "camouflage: CAMOUFLAGE_ENABLED=false turns a kept secret off" lib_run CONFIG_DIR="$dir" \
        CAMOUFLAGE_ENABLED=false -- 'load_settings; [[ $CAMOUFLAGE_ENABLED == false ]]'
    check "camouflage: CAMOUFLAGE_SECRET takes the place of the kept one" lib_run CONFIG_DIR="$dir" \
        CAMOUFLAGE_SECRET=hidden-door -- 'load_settings; [[ $CAMOUFLAGE_SECRET == hidden-door ]]'
    render "$c" CONFIG_DIR="$dir"
    check "camouflage: the kept secret goes into the configuration" has_line "$c" \
        "camouflage_secret = \"$kept\""
    printf '%s\n' 'two words' >"$dir/camouflage-secret"
    check_fails "camouflage: a kept secret with a space stops the start" lib_run CONFIG_DIR="$dir" -- \
        'load_settings'
    rm -f -- "$dir/camouflage-secret"
}

# The default order of the ciphers, which follows the processor. That GnuTLS
# offers the same ciphers in both orders is smoke_defaults' check.
unit_ciphers() {
    local cpu=$T/cpuinfo lacking='lacks_aes() { true; }; load_settings; '
    printf 'processor\t: 0\nflags\t\t: fpu sse2 aes avx\nvmx flags\t: ept\n' >"$cpu"
    check_fails "ciphers: an x86 processor with AES instructions has them" lib_run -- "lacks_aes '$cpu'"
    printf 'processor\t: 0\nflags\t\t: fpu sse2 aesx\nvmx flags\t: aes\n' >"$cpu"
    check "ciphers: an x86 processor without them has none" lib_run -- "lacks_aes '$cpu'"
    printf 'processor\t: 0\nBogoMIPS\t: 48.00\nFeatures\t: fp asimd aes pmull\n' >"$cpu"
    check_fails "ciphers: an ARM processor with AES instructions has them" lib_run -- "lacks_aes '$cpu'"
    printf 'processor\t: 0\nBogoMIPS\t: 108.00\nFeatures\t: fp asimd evtstrm crc32 cpuid\n' >"$cpu"
    check "ciphers: a Raspberry Pi 4's processor has none" lib_run -- "lacks_aes '$cpu'"
    printf 'processor\t: 0\nisa\t\t: rv64imafdc\n' >"$cpu"
    check_fails "ciphers: a processor whose features are not listed keeps the default" lib_run -- "lacks_aes '$cpu'"
    check "ciphers: ChaCha20-Poly1305 comes first without AES instructions" \
        lib_run -- "$lacking"'[[ $TLS_PRIORITIES == "$DEFAULT_TLS_PRIORITIES$CHACHA20_FIRST" ]]'
    check "ciphers: AES-GCM comes first with them" \
        lib_run -- 'lacks_aes() { false; }; load_settings; [[ $TLS_PRIORITIES == "$DEFAULT_TLS_PRIORITIES" ]]'
    check "ciphers: an admin's own TLS_PRIORITIES stand" \
        lib_run TLS_PRIORITIES=NORMAL -- "$lacking"'[[ $TLS_PRIORITIES == NORMAL ]]'
    check "ciphers: the FIPS priorities stand" \
        lib_run FIPS_MODE=true -- "$lacking"'[[ $TLS_PRIORITIES == "$FIPS_TLS_PRIORITIES" ]]'
}

# FIPS_MODE: what it writes and what it refuses. Its start checks, which need
# the image's GnuTLS, are smoke_fips's.
unit_fips() {
    local c=$T/fips.conf s=$T/fips-settings default fips kind
    default=$(lib_run -- 'printf "%s" "$DEFAULT_TLS_PRIORITIES"')
    fips=$(lib_run -- 'printf "%s" "$FIPS_TLS_PRIORITIES"')
    render "$c"
    check "fips: off by default, the default priorities stand" has_line "$c" "tls-priorities = \"$default\""
    check "fips: off, CISCO_COMPAT sets Cisco's older UDP channel" has_line "$c" "dtls-legacy = true"
    check "fips: off, GnuTLS stays out of FIPS mode" \
        lib_run -- 'load_settings; [[ $(printenv GNUTLS_FORCE_FIPS_MODE) == 0 ]]'
    render "$c" FIPS_MODE=true
    check "fips: on, ocserv uses the FIPS-approved priorities" has_line "$c" "tls-priorities = \"$fips\""
    check "fips: on, Cisco's older UDP channel is off" has_line "$c" "dtls-legacy = false"
    check "fips: on, Cisco compatibility stays on" has_line "$c" "cisco-client-compat = true"
    check "fips: on, GnuTLS runs in strict FIPS mode" \
        lib_run FIPS_MODE=true -- 'load_settings; [[ $(printenv GNUTLS_FORCE_FIPS_MODE) == 1 ]]'
    check "fips: ocpanel gets the setting as PANEL_FIPS_MODE, true or false" \
        lib_run FIPS_MODE=yes -- 'load_settings; [[ $(printenv PANEL_FIPS_MODE) == true ]]'
    check "fips: the FIPS priorities offer P-384, then P-256, and no other group" contains "$fips" \
        ":-GROUP-ALL:+GROUP-SECP384R1:+GROUP-SECP256R1:"
    check "fips: the FIPS priorities do not turn off the extended master secret" lacks "$fips" "%COMPAT"
    check_fails "fips: TLS_PRIORITIES beside it stops the start" render "$c" FIPS_MODE=true TLS_PRIORITIES=NORMAL
    check_fails "fips: an OCSERV_CONF tls-priorities beside it stops the start" render "$c" FIPS_MODE=true \
        OCSERV_CONF_TLS_PRIORITIES=NORMAL
    check "fips: P-256 is a key type in FIPS mode" render "$c" FIPS_MODE=true CERT_KEY_TYPE=p256
    check "fips: ecdsa, which is P-384, is a key type in FIPS mode" render "$c" FIPS_MODE=true CERT_KEY_TYPE=ecdsa
    for kind in p521 rsa3072 rsa4096 rsa mldsa44 mldsa65 mldsa87; do
        check_fails "fips: $kind is no key type in FIPS mode" render "$c" FIPS_MODE=true "CERT_KEY_TYPE=$kind"
    done
    lib_run STATE="$s" -- 'load_settings; conf_build; write_settings_state "$STATE"'
    check "fips: the panel's state records it off by default, waiting for a start" has_line "$s" \
        $'FIPS_MODE\tstart\tdefault\tfalse'
    mkdir -p "$T/config/panel"
    printf '%s\n' 'FIPS_MODE=true' >"$T/config/panel/settings.env"
    lib_run OUT="$c" STATE="$s" -- \
        'load_panel_settings; load_settings; conf_build; conf_write "$OUT" test; write_settings_state "$STATE"'
    check "fips: the panel can turn it on" has_line "$c" "tls-priorities = \"$fips\""
    check "fips: the panel's state names the panel" has_line "$s" $'FIPS_MODE\tstart\tpanel\ttrue'
    check "fips: a FIPS_MODE from the panel is not exported, so the helper does not read it as the environment's" \
        lib_run -- 'load_panel_settings; load_settings; [[ -z $(printenv FIPS_MODE) && $(printenv PANEL_FIPS_MODE) == true ]]'
    rm -rf -- "$T/config/panel"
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
    unit_signals
}

# What the start does where root can signal a process of ocserv's account, and
# where the container's capabilities or the host refuse it. A stand-in setpriv
# starts the process as this test's own account.
unit_signals() {
    local bin=$T/signals out why
    mkdir -p "$bin"
    printf '%s\n' '#!/bin/sh' 'shift 3' 'exec "$@"' >"$bin/setpriv"
    printf '%s\n' '#!/bin/sh' 'exec /bin/sleep 0.3' >"$bin/sleep"
    chmod +x "$bin/setpriv" "$bin/sleep"
    check "signals: a host that passes them is accepted" lib_run PATH="$bin:$PATH" -- ensure_signals
    for why in "Operation not permitted" "Permission denied"; do
        out=$(lib_run PATH="$bin:$PATH" WHY="$why" -- '
            kill() { echo "system.sh: line 1: kill: (7) - $WHY" >&2; return 1; }
            ensure_signals' 2>&1) && out="the start went on: $out"
        case $why in
            Operation*)
                check "signals: without the KILL capability the start stops and names it" contains "$out" \
                    "Run the container with --cap-add KILL"
                ;;
            *)
                check "signals: where the host refuses them the start stops and says why" contains "$out" \
                    "keeps the container's processes from signaling each other (Permission denied)"
                ;;
        esac
    done
    printf '%s\n' '#!/bin/sh' 'exit 1' >"$bin/setpriv"
    out=$(lib_run PATH="$bin:$PATH" -- ensure_signals 2>&1) && out="the start went on: $out"
    check "signals: a process that cannot start stops the start" contains "$out" \
        "--cap-add SETUID --cap-add SETGID"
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
    out=$(lib_run PANEL_ENABLED=true -- '
        ocpanel() {
            case $1 in
                portal-port) printf "8444\n" ;;
                apps-port) printf "8448\n" ;;
                portal-networks) printf "%s\n" 10.0.0.0/8 fd00::/64 ;;
            esac
        }
        load_settings; read_portal_exposure
        nft_filter_ruleset')
    check "firewall: a narrowed portal takes VPN clients on its own port, for the page that finds out their device" \
        matches "$out" 'iifname "vpns\*" tcp dport 8444 accept.*tcp dport 8444 drop.*iifname "vpns\*" drop'
    check "firewall: and not on its web apps' port" lacks "$out" 'iifname "vpns*" tcp dport 8448 accept'
    check "firewall: a narrowed portal admits its networks" contains "$out" "tcp dport 8444 ip saddr 10.0.0.0/8 accept"
    check "firewall: a narrowed portal admits IPv6 networks" contains "$out" "tcp dport 8444 ip6 saddr fd00::/64 accept"
    check "firewall: a narrowed portal drops the rest" contains "$out" "tcp dport 8444 drop"
    check "firewall: a narrowed portal narrows its web apps' port alike" contains "$out" \
        "tcp dport 8448 ip saddr 10.0.0.0/8 accept"
    check "firewall: a narrowed portal's web apps' port drops the rest" contains "$out" "tcp dport 8448 drop"
    out=$(lib_run PANEL_ENABLED=true -- '
        fake_iptables() { printf "%s\n" "$*"; }
        ocpanel() {
            case $1 in
                portal-port) printf "8444\n" ;;
                apps-port) printf "8448\n" ;;
                portal-networks) ;;
            esac
        }
        load_settings; read_portal_exposure
        nft_portal_rules; ipt_portal_rules fake_iptables')
    check "firewall: an open portal takes VPN clients on both its ports, and nothing narrows them" same_text "$out" \
        '        iifname "vpns*" tcp dport 8444 accept
        iifname "vpns*" tcp dport 8448 accept
-w -A VPN_INPUT -i vpns+ -p tcp --dport 8444 -j ACCEPT
-w -A VPN_INPUT -i vpns+ -p tcp --dport 8448 -j ACCEPT'
    check "firewall: a portal that is off names no port" lib_run PANEL_ENABLED=true -- '
        ocpanel() { case $1 in portal-port | apps-port | portal-networks) ;; esac; }
        load_settings; read_portal_exposure
        [[ ${#PORTAL_FW_PORTS[@]} -eq 0 && -z $(nft_portal_rules) ]]'
    out=$(lib_run -- 'load_settings
        ip6tables_fake() { printf "%s\n" "$*"; }
        PORTAL_FW_PORTS=(8444 8448) PORTAL_FW_V4=(10.0.0.0/8) PORTAL_FW_V6=(fd00::/64)
        PORTAL_FW_TUNNEL_PORTS=(8444)
        ipt_portal_rules ip6tables_fake')
    check "firewall: ip6tables takes VPN clients on the portal's port ahead of its networks" matches "$out" \
        '^-w -A VPN_INPUT -i vpns\+ -p tcp --dport 8444 -j ACCEPT.*--dport 8444 -s fd00::/64 -j ACCEPT'
    check "firewall: ip6tables admits the portal's IPv6 networks" contains "$out" \
        "-w -A VPN_INPUT -p tcp --dport 8444 -s fd00::/64 -j ACCEPT"
    check "firewall: ip6tables admits the portal's IPv6 networks to its web apps" contains "$out" \
        "-w -A VPN_INPUT -p tcp --dport 8448 -s fd00::/64 -j ACCEPT"
    check "firewall: ip6tables closes the web apps' port to the rest" contains "$out" \
        "-w -A VPN_INPUT -p tcp --dport 8448 -j DROP"
    check "firewall: ip6tables leaves out the portal's IPv4 networks" lacks "$out" "10.0.0.0/8"
    check "firewall: the ports behind Cloudflare's proxy come from ocpanel" lib_run PANEL_ENABLED=true -- '
        ocpanel() { case $1 in cloudflare-ports) printf "%s\n" 8443 8444 8448 ;; esac; }
        load_settings; read_cloudflare_exposure
        [[ ${CLOUDFLARE_FW_PORTS[*]} == "8443 8444 8448" ]] && behind_cloudflare 8444 && ! behind_cloudflare 443'
    check_fails "firewall: Access settings ocpanel refuses stop the start" lib_run PANEL_ENABLED=true -- '
        ocpanel() { return 2; }
        load_settings; read_cloudflare_exposure'
    out=$(lib_run -- 'load_settings
        PANEL_FW_PORT=8443 PANEL_FW_V4=(127.0.0.0/8) CLOUDFLARE_FW_PORTS=(8443)
        nft_filter_ruleset')
    check "firewall: Cloudflare's IPv4 ranges have a set" contains "$out" "set cloudflare4 {"
    check "firewall: Cloudflare's IPv6 ranges have a set" contains "$out" "set cloudflare6 {"
    check "firewall: a port behind Cloudflare's proxy accepts its ranges after its networks and before the drop" \
        matches "$out" 'tcp dport 8443 ip saddr 127\.0\.0\.0/8 accept.*tcp dport 8443 ip saddr @cloudflare4 accept.*tcp dport 8443 ip6 saddr @cloudflare6 accept.*tcp dport 8443 drop'
    out=$(lib_run -- 'load_settings
        PANEL_FW_PORT=8443 PANEL_FW_V4=(127.0.0.0/8)
        PORTAL_FW_PORTS=(8444 8448) PORTAL_FW_V4=(10.0.0.0/8) CLOUDFLARE_FW_PORTS=(8444 8448)
        nft_filter_ruleset')
    check "firewall: the portal's web apps' port behind Cloudflare's proxy accepts its ranges" matches "$out" \
        'tcp dport 8448 ip saddr 10\.0\.0\.0/8 accept.*tcp dport 8448 ip saddr @cloudflare4 accept.*tcp dport 8448 drop'
    check "firewall: a port Access does not front accepts none of Cloudflare's ranges" lacks "$out" \
        "tcp dport 8443 ip saddr @cloudflare4"
    out=$(lib_run -- 'load_settings
        fake_iptables() { printf "%s\n" "$*"; }
        PANEL_FW_PORT=8443 CLOUDFLARE_FW_PORTS=(8443); ipt_panel_rules fake_iptables 10.0.0.0/8')
    check "firewall: iptables sends the rest of a port behind Cloudflare's proxy to its chain" contains "$out" \
        "-w -A VPN_INPUT -p tcp --dport 8443 -j VPN_CLOUDFLARE"
    check "firewall: iptables leaves that port's drop to the Cloudflare chain" lacks "$out" \
        "-w -A VPN_INPUT -p tcp --dport 8443 -j DROP"
    out=$(lib_run -- 'load_settings
        ip6tables_fake() { printf "%s\n" "$*"; }
        PORTAL_FW_PORTS=(8444 8448) PORTAL_FW_V6=(fd00::/64) CLOUDFLARE_FW_PORTS=(8444 8448)
        ipt_portal_rules ip6tables_fake')
    check "firewall: ip6tables sends the rest of the portal's ports behind Cloudflare's proxy to its chain" \
        contains "$out" "-w -A VPN_INPUT -p tcp --dport 8448 -j VPN_CLOUDFLARE"
    out=$(lib_run -- 'load_settings
        fake_iptables() { printf "%s\n" "$*"; }
        PANEL_FW_PORT=8443 CLOUDFLARE_FW_PORTS=(8443)
        GROUP_POOLS=(); ipt_family_rules fake_iptables icmp 192.168.255.0/24 10.0.0.0/8')
    check "firewall: iptables makes the Cloudflare chain drop before a port jumps to it" matches "$out" \
        '-N VPN_CLOUDFLARE.*-A VPN_CLOUDFLARE -j DROP.*--dport 8443 -j VPN_CLOUDFLARE'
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
    out=$(lib_run -- 'load_settings; CONF_V4_NET=192.168.255.0/24 CONF_V6_NET=fd3e:7a0c:5b19::/48
        GROUP_POOLS=(10.20.0.0/24); nft_filter_ruleset')
    check "firewall: the pools' addresses are accepted from tunnels only, in replies too" matches "$out" \
        'iifname != "vpns\*" ip saddr 192\.168\.255\.0/24 drop.*iifname != "vpns\*" ip saddr 10\.20\.0\.0/24 drop.*iifname != "vpns\*" ip6 saddr fd3e:7a0c:5b19::/48 drop.*ct state established'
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
    check "firewall: the country rules guard the VPN's, the panel's, the portal's and the web apps' ports" lib_run \
        FW_BACKEND=nftables COUNTRY_RULE=Block "COUNTRIES=cn, ru" PANEL_LAN_NETWORKS=192.0.2.0/24 -- '
        ocpanel() {
            local -a ports
            read -ra ports <<<"$COUNTRY_PORTS"
            [[ $1 == country-sync && $COUNTRY_RULE == block && $COUNTRIES == "cn, ru" &&
                $COUNTRY_EXEMPT == 192.0.2.0/24 && ${ports[*]} == "4443 4443 8443 8444 8448" ]]
        }
        load_settings; PANEL_FW_PORT=8443 PORTAL_FW_PORTS=(8444 8448); load_country_rules'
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
        '\[WARN \] \[entrypoint\] the country rules need nftables'
    out=$(lib_run -- '
        ocpanel() { [[ $1 == geoip-update ]] && echo "downloaded MaxMind GeoLite2 Country"; }
        load_settings; update_geoip' 2>&1)
    check "firewall: a GeoLite2 download at start is logged" matches "$out" \
        '\[INFO \] \[entrypoint\] downloaded MaxMind GeoLite2 Country'
    out=$(lib_run -- '
        ocpanel() { echo "MaxMind GeoLite2 was not downloaded"; return 1; }
        load_settings; update_geoip' 2>&1)
    check "firewall: a GeoLite2 download that fails is a warning, not a stop" matches "$out" \
        '\[WARN \] \[entrypoint\] MaxMind GeoLite2 was not downloaded'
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
    check "firewall: iptables makes no Cloudflare chain while no port is behind Cloudflare's proxy" lacks "$out" \
        "VPN_CLOUDFLARE"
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

unit_ddns() {
    local s=$T/ddns-settings f=$T/ddns-token
    check "ddns: a Cloudflare setup loads with the panel" lib_run PANEL_ENABLED=true \
        DDNS_PROVIDER=Cloudflare DDNS_NAME=vpn.example.com DDNS_TOKEN=abc123 \
        DDNS_ZONE_ID=0123456789abcdef0123456789abcdef -- \
        'load_panel_settings; load_settings; [[ $DDNS_PROVIDER == cloudflare ]]'
    check_fails "ddns: a setup in the environment without the panel stops the start" lib_run \
        DDNS_PROVIDER=duckdns DDNS_NAME=myvpn.duckdns.org DDNS_TOKEN=abc -- 'load_panel_settings; load_settings'
    check_fails "ddns: a token file without the panel stops the start" lib_run \
        DDNS_TOKEN_FILE=/run/secrets/ddns -- 'load_panel_settings; load_settings'
    check_fails "ddns: a name without a provider stops the start" lib_run PANEL_ENABLED=true \
        DDNS_NAME=vpn.example.com -- 'load_panel_settings; load_settings'
    check_fails "ddns: a provider other than cloudflare or duckdns stops the start" lib_run \
        PANEL_ENABLED=true DDNS_PROVIDER=noip DDNS_NAME=vpn.example.com DDNS_TOKEN=a -- \
        'load_panel_settings; load_settings'
    check_fails "ddns: an address as the name stops the start" lib_run PANEL_ENABLED=true \
        DDNS_PROVIDER=cloudflare DDNS_NAME=192.0.2.7 DDNS_TOKEN=a -- 'load_panel_settings; load_settings'
    check_fails "ddns: a provider without a token stops the start" lib_run PANEL_ENABLED=true \
        DDNS_PROVIDER=cloudflare DDNS_NAME=vpn.example.com -- 'load_panel_settings; load_settings'
    printf 'file-token\n' >"$f"
    check_fails "ddns: both forms of the token stop the start" lib_run PANEL_ENABLED=true \
        DDNS_PROVIDER=cloudflare DDNS_NAME=vpn.example.com DDNS_TOKEN=a DDNS_TOKEN_FILE="$f" -- \
        'load_panel_settings; load_settings'
    check "ddns: a readable token file stands in for the token" lib_run PANEL_ENABLED=true \
        DDNS_PROVIDER=duckdns DDNS_NAME=myvpn.duckdns.org DDNS_TOKEN_FILE="$f" -- \
        'load_panel_settings; load_settings'
    check_fails "ddns: a zone ID with DuckDNS stops the start" lib_run PANEL_ENABLED=true \
        DDNS_PROVIDER=duckdns DDNS_NAME=myvpn.duckdns.org DDNS_TOKEN=a DDNS_ZONE_ID=abc -- \
        'load_panel_settings; load_settings'
    check_fails "ddns: a zone ID that is not hex stops the start" lib_run PANEL_ENABLED=true \
        DDNS_PROVIDER=cloudflare DDNS_NAME=vpn.example.com DDNS_TOKEN=a DDNS_ZONE_ID=not-hex -- \
        'load_panel_settings; load_settings'
    rm -f -- "$f"
    mkdir -p "$T/ddns-config/panel"
    printf '%s\n' DDNS_PROVIDER=cloudflare DDNS_NAME=vpn.example.com DDNS_TOKEN=stored-token \
        >"$T/ddns-config/panel/settings.env"
    check "ddns: settings the panel stored load while the panel is off" lib_run \
        CONFIG_DIR="$T/ddns-config" STATE="$s" -- \
        'load_panel_settings; load_settings; write_settings_state "$STATE"'
    check "ddns: the provider changes with a reload" has_line "$s" \
        $'DDNS_PROVIDER\treload\tpanel\tcloudflare'
    check "ddns: the record says only that the token is set" has_line "$s" \
        $'DDNS_TOKEN\treload\tpanel\tset'
    check "ddns: the record never contains the token" lacks "$(<"$s")" stored-token
}

unit_domain_names() {
    local s=$T/domain-settings value
    local load='load_panel_settings; load_settings'
    check "domain names: a time between lookups and a limit load with the panel" lib_run \
        PANEL_ENABLED=true DOMAIN_LOOKUP_MINUTES=30 DOMAIN_MAX_ADDRESSES=1000 STATE="$s" -- \
        "$load; "'write_settings_state "$STATE"'
    check "domain names: the time between lookups changes with a reload" has_line "$s" \
        $'DOMAIN_LOOKUP_MINUTES\treload\tenvironment\t30'
    lib_run STATE="$s" -- "$load; "'write_settings_state "$STATE"'
    check "domain names: the time between lookups is recorded at its default" has_line "$s" \
        $'DOMAIN_LOOKUP_MINUTES\treload\tdefault\t1'
    check "domain names: the limit is recorded at its default" has_line "$s" \
        $'DOMAIN_MAX_ADDRESSES\treload\tdefault\t250000'
    for value in 0 31 often; do
        check_fails "domain names: a time of $value between lookups stops the start" lib_run \
            PANEL_ENABLED=true DOMAIN_LOOKUP_MINUTES="$value" -- "$load"
    done
    for value in 999 1000001 many; do
        check_fails "domain names: a limit of $value addresses stops the start" lib_run \
            PANEL_ENABLED=true DOMAIN_MAX_ADDRESSES="$value" -- "$load"
    done
    check_fails "domain names: a time between lookups without the panel stops the start" lib_run \
        DOMAIN_LOOKUP_MINUTES=5 -- "$load"
}

unit_device_check() {
    local c=$T/device.conf s=$T/device-settings dir=$T/device-config value
    local load='load_panel_settings; load_settings'
    local build="$load; conf_build; conf_write \"\$OUT\" test; write_settings_state \"\$STATE\""
    local -a tenant=(DEVICE_CHECK_TENANT=contoso.example DEVICE_CHECK_CLIENT_ID=client-1)
    local -a connection=("${tenant[@]}" DEVICE_CHECK_CLIENT_SECRET=first-secret)
    check "device check: a connection to Microsoft loads with the panel" lib_run PANEL_ENABLED=true \
        "${connection[@]}" DEVICE_CHECK_CLOUD=US-Gov-High DEVICE_CHECK_MINUTES=30 -- \
        "$load; "'[[ $DEVICE_CHECK_CLOUD == us-gov-high && $DEVICE_CHECK_MINUTES == 30 ]]'
    check_fails "device check: a connection in the environment without the panel stops the start" \
        lib_run "${connection[@]}" -- "$load"
    check_fails "device check: a connection without its client secret stops the start" \
        lib_run PANEL_ENABLED=true "${tenant[@]}" -- "$load"
    check_fails "device check: a client secret alone stops the start" \
        lib_run PANEL_ENABLED=true DEVICE_CHECK_CLIENT_SECRET=first-secret -- "$load"
    check_fails "device check: a tenant with a path stops the start" lib_run PANEL_ENABLED=true \
        "${connection[@]}" DEVICE_CHECK_TENANT=contoso.example/x -- "$load"
    check_fails "device check: a cloud Microsoft does not have stops the start" \
        lib_run PANEL_ENABLED=true "${connection[@]}" DEVICE_CHECK_CLOUD=moon -- "$load"
    for value in 0 1441 soon; do
        check_fails "device check: a time of $value between checks stops the start" \
            lib_run PANEL_ENABLED=true DEVICE_CHECK_MINUTES="$value" -- "$load"
    done
    mkdir -p "$dir/panel" "$dir/certs"
    printf '%s\n' "${tenant[@]}" DEVICE_CHECK_CLIENT_SECRET=stored-secret >"$dir/panel/settings.env"
    check "device check: a connection the panel stored loads while the panel is off" \
        lib_run CONFIG_DIR="$dir" OUT="$c" STATE="$s" -- "$build"
    check "device check: the tenant changes with a reload" has_line "$s" \
        $'DEVICE_CHECK_TENANT\treload\tpanel\tcontoso.example'
    check "device check: the time between checks is recorded at its default" has_line "$s" \
        $'DEVICE_CHECK_MINUTES\treload\tdefault\t5'
    check "device check: the record says only that the client secret is set" has_line "$s" \
        $'DEVICE_CHECK_CLIENT_SECRET\treload\tpanel\tset'
    check "device check: the record never contains the client secret" lacks "$(<"$s")" stored-secret
    check "device check: without the devices' CA ocserv asks for no certificate" \
        lacks "$(<"$c")" device-ca-cert
    printf 'a CA\n' >"$dir/certs/device-ca.pem"
    lib_run CONFIG_DIR="$dir" OUT="$c" STATE="$s" -- "$build"
    check "device check: ocserv's configuration names the devices' CA the panel stored" \
        has_line "$c" "device-ca-cert = $dir/certs/device-ca.pem"
    check "device check: the devices' CA signs nobody in" lacks_line "$c" \
        "ca-cert = $dir/certs/device-ca.pem"
}

# supervised <status> <code> runs the entrypoint's supervisor with an ocserv
# that closes its log half a second before it ends with the status, and a log
# relay that runs the code. It ends as the container would.
supervised() {
    lib_run ENTRYPOINT="$REPO/rootfs/usr/local/bin/docker-entrypoint.sh" ENDS="$1" RELAY="$2" -- '
        source <(sed "/^readonly LIB_DIR=/d; /^source /d; /^main /d" "$ENTRYPOINT")
        mkdir -p "$RUNTIME_DIR"
        mkfifo "$RUNTIME_DIR/relay"
        (eval "$RELAY") <"$RUNTIME_DIR/relay" &
        RELAY_PID=$!
        exec {relay}>"$RUNTIME_DIR/relay"
        rm "$RUNTIME_DIR/relay"
        (trap "exit $ENDS" TERM; sleep 0.3; exec 2>&-; sleep 0.5; exit "$ENDS") 2>&"$relay" {relay}>&- &
        OCSERV_PID=$!
        exec {relay}>&-
        supervise'
}

unit_stop() {
    local out ends status
    for ends in 0 7; do
        status=0
        out=$(supervised "$ends" 'cat >/dev/null' 2>&1) || status=$?
        check "stop: the container ends with ocserv's status $ends when the log relay is gone first" \
            same_text "$status: $out" "$ends: "
    done
    status=0
    out=$(supervised 0 'sleep 0.5; exit 3' 2>&1) || status=$?
    check "stop: a log relay that fails stops ocserv, and the container ends with status 1" matches "$status: $out" \
        "^1: .*ocpanel's log relay exited with status 3; stopping ocserv, which must not run without its log"
}

unit_ids() {
    local out s=$T/ids-settings
    check "ids: the IDS is on by default" lib_run -- 'load_settings; [[ $IDS_ENABLED == true ]]'
    check "ids: the alert filters take their defaults" lib_run -- '
        load_settings; [[ $IDS_ALERT_PRIORITY == 1 && $IDS_GROUP_MINUTES == 10 && -z ${IDS_SKIP_FAMILIES:-} ]]'
    lib_run STATE="$s" -- 'load_settings; write_settings_state "$STATE"'
    check "ids: turning the IDS off waits for the next start" has_line "$s" $'IDS_ENABLED\tstart\tdefault\ttrue'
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
    check "ids: no family does more than alert by default" has_line "$s" $'IDS_ACTIONS\treload\tdefault\t'
    check "ids: families that block, disconnect and lock load with the panel" lib_run PANEL_ENABLED=true \
        IDS_ACTIONS='ET MALWARE=block, et exploit = Lock,ET SCAN=disconnect' -- 'load_panel_settings; load_settings'
    check "ids: a family can block without the panel" lib_run IDS_ACTIONS='ET MALWARE=block' -- '
        load_panel_settings; load_settings'
    check_fails "ids: locking users without the panel stops the start" lib_run \
        IDS_ACTIONS='ET MALWARE=block,ET EXPLOIT=lock' -- 'load_panel_settings; load_settings'
    for out in 'ET MALWARE' 'ET=block' 'ET MALWARE=drop' 'ET MALWARE extra=block'; do
        check_fails "ids: the action '$out' stops the start" lib_run PANEL_ENABLED=true IDS_ACTIONS="$out" -- \
            'load_settings'
    done
    check "ids: a packet Suricata cannot check passes by default" has_line "$s" $'IDS_UNCHECKED\treload\tdefault\tpass'
    check "ids: it can be dropped, also without the panel" lib_run IDS_UNCHECKED=Drop -- '
        load_panel_settings; load_settings; [[ $IDS_UNCHECKED == drop ]]'
    check_fails "ids: any other word for that stops the start" lib_run IDS_UNCHECKED=wait -- 'load_settings'
    check "ids: traffic to the server itself passes by default while Suricata does not run" has_line "$s" \
        $'IDS_UNCHECKED_SERVER\treload\tdefault\tpass'
    check "ids: it can be dropped, too" lib_run IDS_UNCHECKED_SERVER=DROP -- '
        load_panel_settings; load_settings; [[ $IDS_UNCHECKED_SERVER == drop ]]'
    check_fails "ids: any other word for it stops the start, too" lib_run IDS_UNCHECKED_SERVER=drop_all -- \
        'load_settings'
    check "ids: actions the panel stored load while the panel is off" lib_run CONFIG_DIR="$T/ids-actions" -- '
        mkdir -p "$CONFIG_DIR/panel"
        printf "IDS_ACTIONS=ET EXPLOIT=lock,ET MALWARE=block\n" >"$CONFIG_DIR/panel/settings.env"
        load_panel_settings; load_settings; [[ $IDS_ACTIONS == "ET EXPLOIT=lock,ET MALWARE=block" ]]'
    out=$(lib_run IDS_ENABLED=true -- 'load_settings
        fake_iptables() { printf "%s\n" "$*"; }
        ipt_ids_rules fake_iptables')
    check "ids: iptables copies each packet from a tunnel" contains "$out" \
        "-w -t mangle -A VPN_IDS_IN -i vpns+ -j NFLOG --nflog-group 8"
    check "ids: iptables leaves the faulty packets of TCP connections out of the copies" matches "$out" \
        'ACK ACK -m conntrack --ctstate INVALID -j RETURN.*RST RST -m conntrack --ctstate INVALID -j RETURN.*NFLOG'
    check "ids: iptables marks each packet from a tunnel" contains "$out" \
        "-w -t mangle -A VPN_IDS_MARK -i vpns+ -j MARK --or-mark 0x8000000"
    check "ids: iptables copies each packet to a tunnel that no tunnel sent" contains "$out" \
        "-w -t mangle -A VPN_IDS_OUT -o vpns+ -m mark ! --mark 0x8000000/0x8000000 -j NFLOG --nflog-group 8"
    out=$(lib_run IDS_ENABLED=false -- 'load_settings
        fake_iptables() { printf "%s\n" "$*"; }
        ipt_ids_rules fake_iptables')
    check "ids: iptables copies no packet while the IDS is off" lacks "$out" "NFLOG"
    # ids.sh counts the processors as it loads, so these load it themselves,
    # on a server of PROCESSORS.
    local modules='common settings legacy certs config system firewall'
    local load='nproc() { printf "%s\n" "$PROCESSORS"; }; source "$LIB/ids.sh"; load_settings
        fake_iptables() { printf "%s\n" "$*"; }; '
    out=$(lib_run MODULES="$modules" PROCESSORS=24 -- "$load"'ipt_queue_rules fake_iptables')
    check "ids: iptables has each packet from a tunnel wait in a processor's queue" contains "$out" \
        "-w -t raw -A VPN_QUEUE_IN -i vpns+ -j NFQUEUE --queue-balance 800:823 --queue-bypass"
    check "ids: iptables has each packet to a tunnel that no tunnel sent wait in one" contains "$out" \
        "-w -t mangle -A VPN_QUEUE_OUT -o vpns+ -m mark ! --mark 0x8000000/0x8000000 -j NFQUEUE --queue-balance 800:823 --queue-bypass"
    out=$(lib_run MODULES="$modules" PROCESSORS=24 -- "$load"'FW_UNCHECKED=drop; ipt_queue_rules fake_iptables')
    check "ids: with drop, iptables passes on only packets to the server itself while no program reads" contains "$out" \
        $'-A VPN_QUEUE_IN -i vpns+ -m addrtype --dst-type LOCAL -j NFQUEUE --queue-balance 800:823 --queue-bypass\n-w -t raw -A VPN_QUEUE_IN -i vpns+ -j NFQUEUE --queue-balance 800:823\n'
    check "ids: and those from it" matches "$out" \
        'VPN_QUEUE_OUT [^,]* -m addrtype --src-type LOCAL -j NFQUEUE --queue-balance 800:823 --queue-bypass.*0x8000000 -j NFQUEUE --queue-balance 800:823$'
    out=$(lib_run MODULES="$modules" PROCESSORS=24 -- "$load"'FW_UNCHECKED=drop_all; ipt_queue_rules fake_iptables')
    check "ids: with drop_all, iptables passes on no packet while no program reads" lacks "$out" "--queue-bypass"
    check "ids: and has each wait in a queue all the same" contains "$out" \
        $'-A VPN_QUEUE_IN -i vpns+ -j NFQUEUE --queue-balance 800:823\n'
    out=$(lib_run MODULES="$modules" PROCESSORS=512 -- "$load"'ids_queue_range -')
    check "ids: there are 256 queues at most" same_text "$out" 800-1055
    out=$(lib_run MODULES="$modules" PROCESSORS=24 -- "$load"'
        IDS_CAN_BLOCK=true SOURCE_CHECK=true; nft_filter_ruleset')
    check "ids: a packet from a tunnel waits in a queue once its source is checked" contains "$out" \
        $'raw; policy accept;\n        iifname "vpns*" fib saddr . iif oif missing drop\n        iifname "vpns*" jump ids_queue_in'
    check "ids: a packet to a tunnel that no tunnel sent waits in a queue" contains "$out" \
        'oifname "vpns*" iifname != "vpns*" jump ids_queue_out'
    check "ids: every packet passes while no program reads the queues" contains "$out" \
        $'    chain ids_queue_in {\n        queue num 800-823 bypass\n    }\n    chain ids_queue_out {\n        queue num 800-823 bypass\n    }\n'
    # A stand-in for nft that prints what it would load.
    out=$(lib_run MODULES="$modules" PROCESSORS=24 -- "$load"'
        nft() { cat; }
        IDS_CAN_BLOCK=true SOURCE_CHECK=true FW_BACKEND=nftables
        queue_unchecked pass; printf "before: %s\n" "$FW_UNCHECKED"
        queue_unchecked drop; printf "after: %s\n" "$FW_UNCHECKED"
        nft() { cat >/dev/null; return 1; }
        queue_unchecked pass || printf "refused: %s\n" "$FW_UNCHECKED"' 2>&1)
    check "ids: with drop, only packets to and from the server itself pass then, all changed at once" same_text "$out" \
        $'before: pass\nflush chain inet vpn_gateway ids_queue_in\nflush chain inet vpn_gateway ids_queue_out\ntable inet vpn_gateway {\n    chain ids_queue_in {\n        fib daddr type local queue num 800-823 bypass\n        queue num 800-823\n    }\n    chain ids_queue_out {\n        fib saddr type local queue num 800-823 bypass\n        queue num 800-823\n    }\n}\nafter: drop\nrefused: drop'
    out=$(lib_run MODULES="$modules" PROCESSORS=24 -- "$load"'
        nft() { cat; }
        IDS_CAN_BLOCK=true SOURCE_CHECK=false FW_BACKEND=nftables; queue_unchecked drop' 2>&1)
    check "ids: a kernel that cannot look up routes drops those too, and the log has a line about it" matches "$out" \
        'cannot tell packets to the server itself.*ids_queue_in \{[[:space:]]*queue num 800-823[[:space:]]*\}'
    out=$(lib_run MODULES="$modules" PROCESSORS=24 -- "$load"'
        nft() { cat; }
        IDS_CAN_BLOCK=true SOURCE_CHECK=true FW_BACKEND=nftables; queue_unchecked drop_all' 2>&1)
    check "ids: with drop_all, not even packets to and from the server itself pass then" same_text "$out" \
        $'flush chain inet vpn_gateway ids_queue_in\nflush chain inet vpn_gateway ids_queue_out\ntable inet vpn_gateway {\n    chain ids_queue_in {\n        queue num 800-823\n    }\n    chain ids_queue_out {\n        queue num 800-823\n    }\n}'
    out=$(lib_run MODULES="$modules" PROCESSORS=24 -- "$load"'nft_filter_ruleset')
    check "ids: no packet waits on a kernel without packet queues" lacks "$out" "queue num"
    out=$(lib_run MODULES="$modules" PROCESSORS=24 -- "$load"'
        for mode in copies pass drop drop_all; do
            suricata_source "$mode"
            printf "%s: %s\n" "$mode" "${SURICATA_SOURCE[*]}"
        done')
    check "ids: Suricata checks the checksums of queued packets, not of copies" contains "$out" \
        $'copies: --nflog --set stream.checksum-validation=no\npass: -q 800:823 --runmode workers\n'
    check "ids: with drop, a packet that does not fit into a queue is dropped" contains "$out" \
        "drop: -q 800:823 --runmode workers --set nfq.fail-open=no"
    check "ids: Suricata follows connections from before it started, and drops what does not fit into one" \
        contains "$out" "--set stream.midstream=yes --set stream.drop-invalid=yes"
    check "ids: and it drops a packet it has no memory for" contains "$out" \
        "--set flow.memcap-policy=drop-packet --set defrag.memcap-policy=drop-packet --set stream.memcap-policy=drop-packet --set stream.reassembly.memcap-policy=drop-packet"
    check "ids: with drop_all, Suricata runs as with drop" test \
        "$(sed -n 's/^drop: //p' <<<"$out")" == "$(sed -n 's/^drop_all: //p' <<<"$out")"
    # The entrypoint's functions without its start, a Suricata that ends at
    # once, and a clock that is set ahead by ten minutes.
    out=$(lib_run ENTRYPOINT="$REPO/rootfs/usr/local/bin/docker-entrypoint.sh" IDS_RUNTIME_DIR="$T" -- '
        source <(sed "/^readonly LIB_DIR=/d; /^source /d; /^main /d" "$ENTRYPOINT")
        pause() { :; }
        ids_mode() { printf "drop\n"; }
        start_suricata() { SURICATA_STARTED=$SECONDS; SURICATA_MODE=drop; false & SURICATA_PID=$!; }
        start_suricata; restart_suricata; restart_suricata; restart_suricata
        SECONDS=$((SECONDS + 600)); restart_suricata; restart_suricata' 2>&1 | sed 's/.* again in //')
    check "ids: the wait before Suricata starts again grows, and is short once it has run for ten minutes" \
        same_text "$out" $'1 s\n2 s\n4 s\n1 s\n2 s'
    out=$(lib_run ENTRYPOINT="$REPO/rootfs/usr/local/bin/docker-entrypoint.sh" IDS_RUNTIME_DIR="$T" -- '
        source <(sed "/^readonly LIB_DIR=/d; /^source /d; /^main /d" "$ENTRYPOINT")
        ids_mode() { printf "drop\n"; }
        start_suricata() { printf "starts\n"; SURICATA_MODE=drop; false & SURICATA_PID=$!; }
        start_suricata; printf "ends\n" >"$IDS_RUNTIME_DIR/suricata.started"
        restart_suricata
        if [[ ! -e $IDS_RUNTIME_DIR/suricata.ended ]]; then printf "no end\n"; fi' 2>&1)
    check "ids: Suricata starts again without a wait after a change, also after one that was taken back" \
        same_text "$out" $'starts\nstarts\nno end'
    # A stand-in for inotifyd that prints a line for each change of a file.
    out=$(lib_run ENTRYPOINT="$REPO/rootfs/usr/local/bin/docker-entrypoint.sh" IDS_RUNTIME_DIR="$T" -- '
        source <(sed "/^readonly LIB_DIR=/d; /^source /d; /^main /d" "$ENTRYPOINT")
        set_ids_queues() { printf "queues %s\n" "$1"; }
        inotifyd() { printf "w\t/run\tsuricata.pid\ny\t/run\tinline\nw\t/run\tsuricata.started\n"; }
        for chosen in drop copies; do
            ids_mode() { printf "%s\n" "$chosen"; }
            for before in drop alert; do
                printf "%s\n" "$before" >"$IDS_RUNTIME_DIR/suricata.started"
                follow_ids_mode
                printf "%s: %s\n" "$before" "$(ids_started)"
            done
        done' 2>&1)
    check "ids: a change of the mode sets the queues, and marks a Suricata started for another one" same_text "$out" \
        $'queues drop\ndrop: drop\nqueues drop\nalert: ends\nqueues copies\ndrop: ends\nqueues copies\nalert: alert'
    for mode in info warn; do
        out=$(printf '%s\n' 'i: suricata: This is Suricata version 8.0.9' 'W: nfq: a queue is full' \
            'W: detect: 1 rule files specified, but no rules were loaded!' \
            'W: logopenfile: Error connecting to socket "alerts.sock": No such file or directory (will keep trying)' \
            'E: detect-parse: a rule is wrong' | lib_run -- "suricata_log $mode" 2>&1 |
            sed -E 's/^\[[^]]*\] //; s/(\[ids\]) +/\1 /')
        check "ids: what Suricata prints gets the log's shape, and none loaded is $mode" same_text "$out" \
            "[INFO ] [ids] Suricata: This is Suricata version 8.0.9
[WARN ] [ids] Suricata: nfq: a queue is full
[$(printf '%-5s' "${mode^^}")] [ids] Suricata: detect: 1 rule files specified, but no rules were loaded!
[INFO ] [ids] Suricata: logopenfile: Error connecting to socket \"alerts.sock\": No such file or directory (will keep trying)
[ERROR] [ids] Suricata: detect-parse: a rule is wrong"
    done
    out=$(lib_run MODULES="$modules" PROCESSORS=1 -- "$load"'ipt_queue_rules fake_iptables')
    check "ids: a single processor has a single queue" contains "$out" \
        "-w -t raw -A VPN_QUEUE_IN -i vpns+ -j NFQUEUE --queue-num 800 --queue-bypass"
    out=$(lib_run IDS_ENABLED=false -- 'load_settings
        fake_iptables() { printf "%s\n" "$*"; }
        ipt_queue_rules fake_iptables')
    check "ids: iptables has no packet wait while the IDS is off" lacks "$out" "NFQUEUE"
    # The fake IPv4 command writes to a file, since apply_iptables discards
    # the source check's output, and fails each -C so each chain's jump goes
    # in; the IPv6 one writes nothing, so the order seen is one family's.
    check "ids: the iptables rules load with the IDS on" lib_run IDS_ENABLED=true \
        CONF_V4_NET=192.168.255.0/24 CONF_V6_NET= PANEL_FW_PORT= METRICS_FW_PORT= \
        IPT_LOG="$T/ids-iptables.log" -- 'load_settings
        iptables-legacy() { printf "%s\n" "$*" >>"$IPT_LOG"; [[ " $* " != *" -C "* ]]; }
        ip6tables-legacy() { :; }
        GROUP_POOLS=(); apply_iptables'
    out=$(cat "$T/ids-iptables.log" 2>&1)
    check "ids: iptables copies a packet from a tunnel once its source is checked" matches "$out" \
        'raw -I PREROUTING 1 -j VPN_SPOOF.*mangle -I PREROUTING 1 -j VPN_IDS_IN'
    check "ids: iptables has a packet from a tunnel wait after every other raw rule" contains "$out" \
        'raw -A PREROUTING -j VPN_QUEUE_IN'
    check "firewall: iptables accepts the pool's addresses from tunnels only, in replies too" matches "$out" \
        'VPN_FORWARD ! -i vpns\+ -s 192\.168\.255\.0/24 -j DROP.*VPN_FORWARD -m conntrack --ctstate RELATED,ESTABLISHED'
    out=$(lib_run IDS_ENABLED=true CONF_V4_NET=192.168.255.0/24 CONF_V6_NET= PANEL_FW_PORT= METRICS_FW_PORT= -- '
        load_settings; IDS_CAN_BLOCK=true
        iptables-legacy() { [[ " $* " != *" -C "* && " $* " != *" NFQUEUE "* ]]; }
        ip6tables-legacy() { :; }
        GROUP_POOLS=(); apply_iptables; printf "can block: %s\n" "$IDS_CAN_BLOCK"' 2>&1)
    check "ids: legacy iptables without packet queues loads, and nothing can be blocked" same_text "$out" \
        "can block: false"
    out=$(lib_run IDS_ENABLED=true -- 'load_settings; nft_filter_ruleset')
    check "ids: each packet from a tunnel is copied, but no faulty one of a TCP connection" contains "$out" \
        $'priority mangle; policy accept;\n        iifname "vpns*" ct state invalid tcp flags & (ack | rst) != 0 accept\n        iifname "vpns*" log group 8'
    check "ids: a packet's source is checked before it is copied" contains \
        "$(lib_run IDS_ENABLED=true -- 'load_settings; SOURCE_CHECK=true; nft_filter_ruleset')" \
        $'priority raw; policy accept;\n        iifname "vpns*" fib saddr . iif oif missing drop\n    }\n    chain ids_copies'
    check "ids: a packet between two clients is copied once" contains "$out" \
        'oifname "vpns*" iifname != "vpns*" log group 8'
    out=$(lib_run IDS_ENABLED=false -- 'load_settings; nft_filter_ruleset')
    check "ids: no packet is copied while the IDS is off" lacks "$out" "log group 8"
    out=$(lib_run IDS_RUNTIME_DIR=/run/ocserv/suricata CONF_V4_NET=192.168.255.0/24 \
        CONF_V6_NET=fd3e:7a0c:5b19::/48 -- 'GROUP_POOLS=(10.20.0.0/24); suricata_config')
    check "ids: the VPN pools are Suricata's home network" contains "$out" \
        'HOME_NET: "[192.168.255.0/24,fd3e:7a0c:5b19::/48,10.20.0.0/24]"'
    check "ids: everything else is the external network" contains "$out" 'EXTERNAL_NET: "!$HOME_NET"'
    check "ids: Suricata reads NFLOG group 8, with a receive buffer of 16 to 128 MiB" contains "$out" \
        $'nflog:\n  - group: 8\n    buffer-size: 16777216\n    max-size: 134217728'
    check "ids: alerts go to the socket in the runtime directory" contains "$out" \
        'filename: /run/ocserv/suricata/alerts/alerts.sock'
    check "ids: the rules come from the runtime directory" contains "$out" \
        'default-rule-path: /run/ocserv/suricata/rules'
    check "ids: Suricata opens no command socket" contains "$out" $'unix-command:\n  enabled: no'
    check "ids: a full queue lets packets pass, and so does a connection older than Suricata" contains "$out" \
        $'nfq:\n  mode: accept\n  fail-open: yes\n  batchcount: 64\nexception-policy: ignore\n'
    check "ids: a connection of which packets passed unseen goes on" contains "$out" $'stream:\n  drop-invalid: no\n'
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
    # A stand-in for ids-unpack that blocks what it is given when it may.
    local unpack='
        ocpanel() {
            [[ $1 == ids-unpack ]] || return 1
            printf "unpacked to block: %s\n" "$(printenv IDS_ACTIONS)"
            [[ $(printenv IDS_CAN_BLOCK) == true ]] || return 0
            case $(printenv IDS_UNCHECKED),$(printenv IDS_UNCHECKED_SERVER) in
                pass,pass) printf "pass\n" ;;
                drop,pass) printf "drop\n" ;;
                drop,drop) printf "drop_all\n" ;;
            esac >"$IDS_RUNTIME_DIR/inline"
        }
        nft() { cat >/dev/null; }
        load_settings; prepare_dirs; FW_BACKEND=nftables; prepare_ids
        printf "%s, then %s\n" "$(ids_mode)" "$FW_UNCHECKED"'
    out=$(lib_run IDS_ENABLED=true CONF_V4_NET=192.168.255.0/24 RUNTIME_DIR="$T/ids-run-inline" \
        IDS_ACTIONS='ET MALWARE=block' -- "$stubs IDS_CAN_BLOCK=true $unpack" 2>&1)
    check "ids: the start gives ocpanel the families that block" contains "$out" "unpacked to block: ET MALWARE=block"
    check "ids: the start says that Suricata checks packets before they pass" contains "$out" \
        "checks the tunnels' packets before they pass, netfilter queue 800"
    check "ids: Suricata then reads the queues, and what it cannot check passes" matches "$out" $'\npass, then pass$'
    check "ids: the start says nothing of traffic that waits" lacks "$out" "until Suricata has loaded its rules"
    out=$(lib_run IDS_ENABLED=true CONF_V4_NET=192.168.255.0/24 RUNTIME_DIR="$T/ids-run-drop" \
        IDS_ACTIONS='ET MALWARE=block' IDS_UNCHECKED=drop -- "$stubs IDS_CAN_BLOCK=true $unpack" 2>&1)
    check "ids: with drop, the start says that only the server's own traffic passes until Suricata has its rules" \
        contains "$out" "only VPN traffic to and from this server passes until Suricata has loaded its rules"
    check "ids: and the firewall drops what no program reads before ocserv starts" matches "$out" $'\ndrop, then drop$'
    out=$(lib_run IDS_ENABLED=true CONF_V4_NET=192.168.255.0/24 RUNTIME_DIR="$T/ids-run-drop-all" \
        IDS_ACTIONS='ET MALWARE=block' IDS_UNCHECKED=drop IDS_UNCHECKED_SERVER=drop -- \
        "$stubs IDS_CAN_BLOCK=true $unpack" 2>&1)
    check "ids: with the server's own traffic dropped too, the start says that nothing passes" contains "$out" \
        "no VPN traffic passes until Suricata has loaded its rules"
    check "ids: and the firewall then drops that, too" matches "$out" $'\ndrop_all, then drop_all$'
    out=$(lib_run IDS_ENABLED=true CONF_V4_NET=192.168.255.0/24 RUNTIME_DIR="$T/ids-run-unable" \
        IDS_ACTIONS='ET MALWARE=block' -- "$stubs IDS_CAN_BLOCK=false $unpack" 2>&1)
    check "ids: the start says when the kernel lets nothing be blocked" contains "$out" \
        "this kernel has no packet queues for nftables, so Suricata cannot block"
    check "ids: Suricata then reads copies" matches "$out" $'\ncopies, then pass$'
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

# The session hook refuses a connecting client on the admin panel's
# blocklist, one whose address cannot be checked, and one the panel's checks
# of the user, the device or the location refuse, before it logs the
# connection; without the panel it checks nothing. A stand-in ocpanel on
# PATH provides the verdicts.
unit_session_hook() {
    local hook=$REPO/rootfs/usr/local/libexec/ocserv-docker/session-hook bin=$T/hook-bin out
    mkdir -p "$bin" "$T/hook-events"
    printf '%s\n' '#!/bin/sh' \
        'if [ "$1" = log ]; then' \
        '    printf "%s\n" "$4"' \
        '    exit 0' \
        'fi' \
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
        'if [ "$1" = check-device ]; then' \
        '    case $USERNAME in' \
        '        lax) printf "%s\n" "the group staff needs a compliant device: LAPTOP-7 is not compliant in Entra ID"; exit 1 ;;' \
        '        free) printf "%s\n" "the device check could not run: the helper is away" ;;' \
        '        torn) printf "%s\n" "ocpanel: device-check.json cannot be read" >&2; exit 2 ;;' \
        '    esac' \
        '    exit 0' \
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
    check_fails "session hook: a device the device check refuses is refused" \
        "${run[@]}" USERNAME=lax IP_REAL=192.0.2.1 sh "$hook"
    out=$("${run[@]}" USERNAME=lax IP_REAL=192.0.2.1 sh "$hook" 2>&1) || true
    check "session hook: the device refusal is logged with its reason" contains "$out" \
        "refused user lax from 192.0.2.1: the group staff needs a compliant device: LAPTOP-7 is not compliant in Entra ID"
    check "session hook: a refused device is not logged as connected" lacks "$out" "connected from"
    out=$("${run[@]}" USERNAME=free IP_REAL=192.0.2.1 sh "$hook" 2>&1)
    check "session hook: a user who needs no device connects when the check cannot run" \
        contains "$out" "user free connected from 192.0.2.1"
    check "session hook: a device check that could not run is logged" contains "$out" \
        "user free from 192.0.2.1: the device check could not run: the helper is away"
    check_fails "session hook: a device check that fails refuses the session" \
        "${run[@]}" USERNAME=torn IP_REAL=192.0.2.1 sh "$hook"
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
        unit_render_extra_config unit_render_quotas unit_sessions unit_packet_bursts \
        unit_panel_settings unit_group_pools \
        unit_session_hook unit_validation unit_camouflage unit_ciphers unit_fips unit_helpers unit_firewall unit_stop unit_ids \
        unit_ddns unit_domain_names unit_device_check unit_networks unit_legacy; do
        section "$unit"
    done
}

readonly CLIENT_IMAGE=alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
readonly DEBIAN_CLIENT_IMAGE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
# The first process of a client or helper container: it idles until the
# container is removed, however long the run takes, and ends at once on SIGTERM.
readonly STAY_UP=(sh -c 'trap "exit 0" TERM INT; while :; do sleep 1 & wait $!; done')
# What a dialog of the panel's Apps page sends for an app with no extra checks.
readonly NO_CHECKS=(--data-urlencode confirm=none --data-urlencode device=none --data-urlencode when=always)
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
# the portal redirect / to their sign-in pages.
readonly TESTSSL_ACCEPTED="cert_chain_of_trust cert_revocation overall_grade HTTP_status_code"
readonly SMOKE_ID=ocsmoke$$
readonly SMOKE_NET=$SMOKE_ID-net
readonly SECURITY_NET=$SMOKE_ID-security
# A documentation range of RFC 5737, which belongs to no country and to no
# private range, for a client the country rules judge. docker-sftp's tests
# take 198.51.100.0/24 on the same test host, and podman lets one network
# use a subnet at a time.
readonly FAR_NET=$SMOKE_ID-far
readonly FAR_SUBNET=203.0.113.0/24
# The last documentation range, for the failover cluster's network, whose
# members and floating address take fixed addresses.
readonly FAILOVER_NET=$SMOKE_ID-failover
readonly FAILOVER_SUBNET=192.0.2.0/24
# A private range no other network here takes, for a server whose clients
# connect again by themselves and so need it at the same address.
readonly SESSIONS_NET=$SMOKE_ID-sessions
readonly SESSIONS_SUBNET=10.89.92.0/24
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
    "$ENGINE" network inspect "$SESSIONS_NET" >/dev/null 2>&1 &&
        "$ENGINE" network rm "$SESSIONS_NET" >/dev/null 2>&1
    return 0
}

# start_server <name> [<var>=<value>...] starts the image on a fresh config
# volume, unless the volume <name>-config already exists, which is then reused.
# The container joins ON_NET when that is set, else SMOKE_NET, at the address
# AT_IP and with the hardware address AT_MAC when those are set, and mounts
# MOUNT, as -v takes it, when that is set.
# Camouflage, intrusion detection and the location checks, which the image
# turns on by default, stay off unless a variable sets them or
# IMAGE_DEFAULTS=true.
start_server() {
    local name=$SMOKE_ID-$1 var camouflage=false ids=false location=false
    local -a envs=(-e "SRV_CN=$name") at=() mount=()
    shift
    for var in "$@"; do
        envs+=(-e "$var")
        case $var in
            CAMOUFLAGE_ENABLED=* | CAMOUFLAGE_SECRET=*) camouflage=true ;;
            IDS_ENABLED=*) ids=true ;;
            LOCATION_CHECKS=*) location=true ;;
        esac
    done
    if [[ ${IMAGE_DEFAULTS:-false} != true ]]; then
        [[ $camouflage == true ]] || envs+=(-e CAMOUFLAGE_ENABLED=false)
        [[ $ids == true ]] || envs+=(-e IDS_ENABLED=false)
        [[ $location == true ]] || envs+=(-e LOCATION_CHECKS=false)
    fi
    [[ -n ${AT_IP:-} ]] && at=(--ip "$AT_IP")
    [[ -n ${AT_MAC:-} ]] && at+=(--mac-address "$AT_MAC")
    [[ -n ${MOUNT:-} ]] && mount=(-v "$MOUNT")
    "$ENGINE" volume inspect "$name-config" >/dev/null 2>&1 || "$ENGINE" volume create "$name-config" >/dev/null
    "$ENGINE" run -d --name "$name" --hostname "$name" --network "${ON_NET:-$SMOKE_NET}" "${at[@]}" \
        "${SERVER_FLAGS[@]}" -v "$name-config:/config" "${mount[@]}" "${envs[@]}" "$IMAGE" >/dev/null
}

# start_without <capability> <name> [<var>=<value>...] starts a server as
# start_server does, without a capability docker-compose.yml adds.
start_without() {
    local without=$1 flag
    local -a flags=()
    shift
    for flag in "${SERVER_FLAGS[@]}"; do
        if [[ $flag == "$without" ]]; then
            # The option before the name goes too.
            unset 'flags[-1]'
        else
            flags+=("$flag")
        fi
    done
    local -a SERVER_FLAGS=("${flags[@]}")
    start_server "$@"
}

stop_server() {
    "$ENGINE" rm -f "$SMOKE_ID-$1" >/dev/null 2>&1
    return 0
}

# Waits until occtl connects to the server, printing progress every 10 seconds.
wait_ready() {
    local name=$SMOKE_ID-$1 i state
    for i in $(seq 1 90); do
        if "$ENGINE" exec "$name" occtl show status >/dev/null 2>&1; then
            return 0
        fi
        state=$("$ENGINE" inspect -f '{{.State.Status}}' "$name" 2>/dev/null || printf 'missing')
        if [[ $state != running ]]; then
            printf 'container %s is %s\n' "$name" "$state"
            server_logs "$1"
            return 1
        fi
        ((i % 10 == 0)) && note "waiting for $name: ${i} s, state $state" >&2
        sleep 1
    done
    printf '%s did not respond to occtl within 90 s\n' "$name"
    server_logs "$1"
    return 1
}

# A server's container log without its color codes, as the checks quote it
# and as this script prints it, since its own output has none.
server_logs() { "$ENGINE" logs "$SMOKE_ID-$1" 2>&1 | sed $'s/\e\\[[0-9;]*m//g'; }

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
        --sysctl net.ipv6.conf.default.disable_ipv6=0 "$image" "${STAY_UP[@]}" >/dev/null
    if [[ $kind == debian ]]; then
        "$ENGINE" exec -e DEBIAN_FRONTEND=noninteractive "$name" timeout 300 sh -c \
            'echo "Acquire::Retries \"3\";" >/etc/apt/apt.conf.d/retries && apt-get update -qq &&
                apt-get install -y -qq --no-install-recommends openconnect openssl iproute2 iputils-ping procps \
                    ca-certificates >/dev/null'
    else
        add_packages "$1" openconnect openssl curl iproute2 oath-toolkit-oathtool
    fi
    # Every curl in the client stops after 60 s, or 10 s without a connection.
    "$ENGINE" exec "$name" sh -c 'printf "max-time = 60\nconnect-timeout = 10\n" >/root/.curlrc'
}

client_exec() {
    local name=$SMOKE_ID-$1
    shift
    "$ENGINE" exec "$name" "$@"
}

# add_packages <client> <package>... installs Alpine packages in the client. It
# tries three times, 5 s apart: on rootless podman a container that joins the
# network can stop its DNS for the others for a moment.
add_packages() {
    local client=$1 try out=""
    shift
    for try in 1 2 3; do
        ((try == 1)) || sleep 5
        out=$(client_exec "$client" timeout 600 apk add --no-cache --quiet "$@" 2>&1) && return 0
    done
    printf '%s\n' "$out"
    return 1
}

# start_far_client <name> <address> starts an Alpine client at the address on
# FAR_NET, which it creates when missing.
start_far_client() {
    local name=$SMOKE_ID-$1
    "$ENGINE" network inspect "$FAR_NET" >/dev/null 2>&1 ||
        "$ENGINE" network create --subnet "$FAR_SUBNET" "$FAR_NET" >/dev/null || return 1
    "$ENGINE" run -d --name "$name" --network "$FAR_NET" --ip "$2" --cap-add NET_ADMIN \
        --device /dev/net/tun "$CLIENT_IMAGE" "${STAY_UP[@]}" >/dev/null || return 1
    add_packages "$1" openconnect openssl curl iproute2 || return 1
    "$ENGINE" exec "$name" sh -c 'printf "max-time = 60\nconnect-timeout = 10\n" >/root/.curlrc'
}

# attach_far <server> <address> attaches a running server to FAR_NET at the
# address.
attach_far() {
    "$ENGINE" network connect --ip "$2" "$FAR_NET" "$SMOKE_ID-$1"
}

# call_outside <client> <server> <address> has the client connect to the server
# from an address that is in none of the server's networks.
call_outside() {
    local to own
    to=$(server_ip "$2") || return 1
    own=$(server_ip "$1") || return 1
    client_exec "$1" ip addr replace "$3/32" dev lo &&
        client_exec "$1" ip route replace "$to/32" dev eth0 src "$3" &&
        server_exec "$2" ip route replace "$3/32" via "$own"
}

# call_inside <client> <server> <address> undoes what call_outside did with the
# address. The script of the VPN client can have removed the route to the
# server when the client disconnected; flush passes without a route too.
call_inside() {
    local to
    to=$(server_ip "$2") || return 1
    client_exec "$1" ip route flush "$to/32" &&
        client_exec "$1" ip addr del "$3/32" dev lo &&
        server_exec "$2" ip route flush "$3/32"
}

# pin_of <server> <client> prints the server key's pin-sha256 value, computed
# by the client with openssl from the server's certificate.
pin_of() {
    "$ENGINE" exec "$SMOKE_ID-$1" cat /config/certs/server-cert.pem \
        | "$ENGINE" exec -i "$SMOKE_ID-$2" sh -c \
            'openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64'
}

# fingerprint_of <server> <client> prints the sha1 of the server's whole
# certificate in lower-case hex, computed by the client with openssl.
fingerprint_of() {
    "$ENGINE" exec "$SMOKE_ID-$1" cat /config/certs/server-cert.pem \
        | "$ENGINE" exec -i "$SMOKE_ID-$2" sh -c 'openssl x509 -outform der | openssl dgst -sha1 -r' \
        | cut -d " " -f 1
}

# Prints a server container's address on the smoke network, or on ON_NET when
# that is set. Clients connect by address, so the checks do not depend on the
# engine's container DNS.
server_ip() {
    "$ENGINE" inspect -f "{{(index .NetworkSettings.Networks \"${ON_NET:-$SMOKE_NET}\").IPAddress}}" "$SMOKE_ID-$1"
}

# The options with which openconnect offers only the ciphers of Cisco's older
# udp channel, as Cisco Secure Client does.
CISCO_UDP="--dtls-ciphers=AES256-SHA:AES128-SHA --dtls12-ciphers=ECDHE-RSA-AES256-GCM-SHA384:AES256-GCM-SHA384"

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

# session_cookie <client> <server> [<url suffix>] signs the test user in
# without bringing a tunnel up, and prints the value of the session's webvpn
# cookie, or fails with openconnect's output. openconnect built with HPKE
# prints its reconnect key ahead of the cookie, as "openconnect_strapkey=...;
# webvpn=...".
session_cookie() {
    local out line cookie=
    out=$(client_exec "$1" sh -c "printf '%s\n' '$SMOKE_PASS' | timeout 20 openconnect --authenticate \
        --passwd-on-stdin --user='$SMOKE_USER' --servercert='pin-sha256:$(pin_of "$2" "$1")' \
        'https://$(server_ip "$2"):4443/${3:-}' 2>&1")
    while IFS= read -r line; do
        if [[ $line =~ ^COOKIE=\'?([^\']+)\'?$ ]]; then
            cookie=${BASH_REMATCH[1]}
        fi
    done <<<"$out"
    if [[ $cookie == *"webvpn="* ]]; then
        cookie=${cookie##*webvpn=}
        cookie=${cookie%%;*}
    fi
    if [[ -z $cookie ]]; then
        printf 'openconnect --authenticate printed no cookie: %s\n' "$out"
        return 1
    fi
    printf '%s\n' "$cookie"
}

# raw_request <client> <server> <request> sends the request, written as
# printf takes it, over TLS, and prints the reply up to the end of the
# connection with "now" for a well-formed date.
raw_request() {
    client_exec "$1" sh -c "printf '$3' | timeout 20 openssl s_client -quiet \
        -connect '$(server_ip "$2"):4443' 2>/dev/null" </dev/null | sed -E \
        's/^Date: (Mon|Tue|Wed|Thu|Fri|Sat|Sun), [0-9]{2} [A-Z][a-z]{2} 20[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} GMT/Date: now/'
}

# empty_site_reply <status> [<page title> [<header>]] prints the reply of an
# nginx 1.28 without a site, with "now" for its date. The page's title is
# the status unless one is given.
empty_site_reply() {
    local page
    page=$'<html>\r\n<head><title>'${2:-$1}$'</title></head>\r\n<body>\r\n<center><h1>'${2:-$1}
    page+=$'</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n'
    printf 'HTTP/1.1 %s\r\nServer: nginx\r\nDate: now\r\nContent-Type: text/html\r\n' "$1"
    printf 'Content-Length: %s\r\nConnection: close\r\n%s\r\n%s' "${#page}" "${3:+$3$'\r\n'}" "$page"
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

# guess_until_banned <client> <server> [<address>] signs in from the client with
# wrong passwords, up to 10 times, until the server's ban list has the address,
# the client's own one unless it is given. Each sign-in gives a wrong password
# at all three of ocserv's prompts, so ocserv refuses it and logs the refusal; a
# client that stops after one wrong password adds ban points but leaves no line
# in the log.
guess_until_banned() {
    local client=$1 server=$2 pin ip address i bans
    pin=$(pin_of "$server" "$client")
    ip=$(server_ip "$server")
    address=${3:-$(server_ip "$client")}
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

# udp_refused <client> <server> <byte> <packets> sends the server's VPN port
# that many packets, two a second, each a DTLS record that begins with the
# byte, written as printf takes it. It passes when the client meets the error
# of a closed port. The client needs bash.
udp_refused() {
    client_exec "$1" bash -c 'exec 3<>"/dev/udp/$0/4443" || exit 1
        for i in $(seq 1 "$2"); do
            printf "$1\xfe\xfd%100s" "" >&3 || exit 0
            sleep 0.5
        done 2>/dev/null
        exit 1' "$(server_ip "$2")" "$3" "$4"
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

# has_address <text> <address> passes when the text contains the address as a
# whole, not as the start of a longer one.
has_address() {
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
    start_without KILL weak
    check_fails "server: does not start where it could end no session" wait_ready weak
    check "server: its log then names the missing capability" contains "$(server_logs weak)" \
        "Run the container with --cap-add KILL"
    stop_server weak
    check "server: ocpasswd adds a user from standard input" add_user main
    out=$(server_logs main)
    check "server: IPv6 leak protection on" contains "$out" "IPv6 on (fd3e:7a0c:5b19::/48)"
    check "server: nftables firewall" contains "$out" "firewall: nftables"
    check "log: the start banner names the project, the company and the author" contains "$out" \
        $'ocpanel '"$(server_exec main ocpanel --version | cut -d ' ' -f 2)"$'\n'
    check "log: the banner names Variably Constant" contains "$out" "Variably Constant"
    check "log: the banner names Mark Newton" contains "$out" "Mark Newton"
    check "log: the entrypoint's lines have the log's shape" matches "$out" \
        '\[[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} [A-Z]+\] \[INFO \] \[entrypoint\] firewall: nftables'
    check "log: without the panel ocserv's lines have the log's shape too" contains "$out" \
        "[INFO ] [ocserv]     "
    out=$("$ENGINE" logs "$SMOKE_ID-main" 2>&1)
    check "log: the image colors its log in true color" contains "$out" $'\e[38;2;'
    out=$(server_exec main env NO_COLOR=1 ocpanel log info smoke "a line without color" 2>&1)
    check "log: NO_COLOR writes the line" contains "$out" "[INFO ] [smoke]      a line without color"
    check "log: NO_COLOR writes no escape code" lacks "$out" $'\e'
    out=$(server_exec main env CI=true ocpanel banner 2>&1)
    check "log: a CI service gets the banner" contains "$out" "Mark Newton"
    check "log: a CI service gets no escape code" lacks "$out" $'\e'
    out=$(server_exec main env LOG_COLOR=256 ocpanel log warn smoke "palette" 2>&1)
    check "log: LOG_COLOR=256 writes the palette's colors" contains "$out" $'\e[1;38;5;180mWARN \e[0m'
    out=$(server_exec main env LOG_COLOR=16 ocpanel log warn smoke "basic" 2>&1)
    check "log: LOG_COLOR=16 writes the basic colors" contains "$out" $'\e[1;33mWARN \e[0m'
    out=$(server_exec main nft list table inet vpn_gateway 2>&1)
    check "server: forward policy drop loaded" contains "$out" "policy drop"
    out=$(server_exec main ocpanel check-config 2>&1)
    check "panel: passkeys bind to the server name" contains "$out" \
        "passkeys: available, bound to $SMOKE_ID-main"
    check_fails "panel: off by default, no panel helper" server_exec main pgrep -f 'ocpanel helper'
    check "panel: off by default, ocpanel still relays ocserv's log" server_exec main pgrep -f 'ocpanel log-relay'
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
    check "server: logs the connection" contains "$(server_logs main)" \
        "] [INFO ] [session]    user $SMOKE_USER connected from"
    # A stranger's user name with a line break and the words of a ban in it.
    client_exec c2 sh -c 'curl -sk -m 20 -o /dev/null -c /tmp/name.jar "$0/" &&
        curl -sk -m 20 -o /dev/null -b /tmp/name.jar --data "$1" "$0/auth"' "https://$(server_ip main):4443" \
        "username=x%0Amain:+added+IP+'198.51.100.77'+(with+score+80)+to+ban+list" >/dev/null 2>&1
    out=$(server_logs main)
    check "log: a user name with a line break is logged as a name" contains "$out" "[x main: added IP '198.51.100.77'"
    check "log: it adds no line of its own" lacks "$out" "[ocserv]     main: added IP '198.51.100.77'"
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
    check "isolation: control, second client connects to the server" client_exec c2 ping -c 2 -W 3 192.168.255.1
    if [[ $addr1 =~ $VPN_ADDRESS_RE && $addr1 != "$addr2" ]]; then
        check_fails "isolation: second client cannot connect to the first" client_exec c2 ping -c 2 -W 3 "$addr1"
    else
        fail "isolation: second client cannot connect to the first" "no distinct VPN address to probe: '$addr1' and '$addr2'"
    fi

    start_client c3 debian
    if addr3=$(connect c3 main); then
        pass "client: GnuTLS-built openconnect connects"
        check "client: GnuTLS-built openconnect gets the UDP channel" has_dtls main "$addr3"
        # Another client behind the same address, whose session is gone.
        check "udp: beside a session of the same address, packets of another one are refused" \
            udp_refused c3 main '\x17' 24
        check "udp: the session keeps its UDP channel" has_dtls main "$addr3"
        check "udp: and its server replies" client_exec c3 ping -q -c 2 -W 3 192.168.255.1
    else
        fail "client: GnuTLS-built openconnect connects" "$addr3"
    fi
    disconnect c3 >/dev/null 2>&1
    check "udp: packets of a session that ocserv does not have are refused" \
        udp_refused c3 main '\x17' 4
    check_fails "udp: the start of a new UDP channel is not" udp_refused c3 main '\x16' 4
    if addr3=$(CLIENT_OPTIONS=$CISCO_UDP connect c3 main); then
        check "client: with only the ciphers of Cisco's older UDP channel, it gets that channel" \
            has_dtls main "$addr3"
    else
        fail "client: openconnect connects with only the ciphers of Cisco's older UDP channel" "$addr3"
    fi
    check "server: every worker sets up its signal stack" lacks "$(server_logs main)" "sigaltstack"
    check_fails "server: the image has no package manager" server_exec main sh -c 'command -v apk'
    # IMAGE_OIDC=true names the image built with single sign-on, which keeps
    # OpenSSL's libssl for cjose and libcurl. Both images have its libcrypto,
    # for the IPsec tunnels.
    out=$(server_exec main ocserv --version 2>&1)
    if [[ ${IMAGE_OIDC:-false} == true ]]; then
        check "server: ocserv is built with single sign-on" contains "$out" "oidc_auth"
    else
        check "server: ocserv is built without single sign-on" lacks "$out" "oidc_auth"
        check_fails "server: of OpenSSL the image has no libssl" \
            server_exec main test -e /usr/lib/libssl.so.3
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
    local out pin ip cookie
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
    if cookie=$(session_cookie c1 split); then
        out=$(client_exec c1 curl -sS -k --pinnedpubkey "sha256//$pin" --cookie "webvpn=$cookie" \
            -w '\nHTTP %{http_code}' "https://$ip:4443/profiles/servers.xml" 2>&1)
        if [[ $out == *"<HostName>Backup office</HostName>"* ]]; then
            pass "split: a signed-in client gets the profile listing the backup server"
        else
            fail "split: a signed-in client gets the profile listing the backup server" \
                "$out$(printf '\ncookie of %s characters; the server log ends:\n' "${#cookie}")$(server_logs split | tail -n 30)"
        fi
    else
        fail "split: a signed-in client gets the profile listing the backup server" "$cookie"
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
# session hook, and connects to the far host through the tunnel. What it sends
# through the tunnel to an address outside its routes, which no host has,
# the server rejects: the client sees a refused connection, where a forward
# would have ended without a reply. The disconnect takes the rules out.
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
    check "$label: the client connects to its route through the tunnel" contains "$out" "far page"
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

# A server with camouflage returns what an empty web server does for every
# request that has neither the secret nor a cookie the server has issued.
# ocserv reads the number of a security module, which count from 0, from the
# first two bytes of a cookie, so the made-up one begins with zeros. A client
# whose session is over gets a 401 for its old cookie, also from a restarted
# server: openconnect ends at that reply, and retries for minutes after others.
# A sign-in form is posted to an address with the secret, since openconnect
# posts it on a new connection when it has a certificate, as the client of the
# second server has one for its device.
smoke_camouflage() {
    local out made cookie label status request expected
    local tunnel='CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: a\r\n'
    start_server hidden CAMOUFLAGE_SECRET=smokesecret
    check "camouflage: server starts" wait_ready hidden || return 1
    check "camouflage: user added" add_user hidden
    made=$(client_exec c1 sh -c '{ printf "\0\0"; head -c 30 /dev/urandom; } | base64 -w 0')
    while IFS='|' read -r label status request; do
        out=$(raw_request c1 hidden "$request")
        expected=$(empty_site_reply "$status")
        [[ $request == HEAD* ]] && expected=$(printf '%s' "${expected%%<html>*}")
        check "camouflage: an empty web server's reply to $label" same_text "$out" "$expected"
    done < <(printf '%s\n' \
        'a visit|404 Not Found|GET / HTTP/1.1\r\nHost: a\r\n\r\n' \
        'a HEAD request|404 Not Found|HEAD / HTTP/1.1\r\nHost: a\r\n\r\n' \
        'an OPTIONS request|404 Not Found|OPTIONS / HTTP/1.1\r\nHost: a\r\n\r\n' \
        'a sign-in|404 Not Found|POST /auth HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n' \
        'a visit with a wrong secret|404 Not Found|GET /?smokesecrets HTTP/1.1\r\nHost: a\r\n\r\n' \
        'a visit that asks for a web socket|404 Not Found|GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n' \
        "a visit with a made-up cookie|404 Not Found|GET / HTTP/1.1\r\nHost: a\r\nCookie: webvpn=$made\r\n\r\n" \
        "a sign-in with a made-up cookie|404 Not Found|POST /auth HTTP/1.1\r\nHost: a\r\nCookie: webvpn=$made\r\nContent-Length: 0\r\n\r\n" \
        "a tunnel with a made-up cookie|405 Not Allowed|${tunnel}Cookie: webvpn=$made\r\n\r\n" \
        "a tunnel|405 Not Allowed|$tunnel\r\n" \
        'a TRACE request|405 Not Allowed|TRACE / HTTP/1.1\r\nHost: a\r\n\r\n' \
        'a request for a proxy|400 Bad Request|CONNECT 192.0.2.1:443 HTTP/1.1\r\nHost: 192.0.2.1:443\r\n\r\n' \
        'a request that is not HTTP|400 Bad Request|HELP\r\n\r\n')
    out=$(client_exec c1 curl -sk -D - -o /dev/null "https://$(server_ip hidden):4443/nothing?smokesecret" 2>&1)
    check "camouflage: with the secret, an unknown page gets a 404" contains "$out" "HTTP/1.1 404 "
    check "camouflage: that 404 names its content type" contains "$out" "Content-Type: text/html; charset=utf-8"
    check "camouflage: that 404 sends strict transport security" contains "$out" \
        "Strict-Transport-Security: max-age=31536000"
    check "camouflage: that 404 sends the resource policy" contains "$out" "Cross-Origin-Resource-Policy: same-origin"
    if cookie=$(session_cookie c1 hidden "?smokesecret"); then
        out=$(client_exec c1 curl -sk --cookie "webvpn=$cookie" \
            "https://$(server_ip hidden):4443/profiles/$SMOKE_ID-hidden.xml" 2>&1)
        check "camouflage: a signed-in client gets its AnyConnect profile without the secret" contains "$out" \
            "/?smokesecret</HostAddress>"
    else
        fail "camouflage: a signed-in client gets its AnyConnect profile without the secret" "$cookie"
    fi
    if cookie=$(session_cookie c1 hidden "?smokesecret") &&
        out=$(connect_with_cookie "webvpn=$cookie" c1 hidden); then
        pass "camouflage: a signed-in client connects without the secret"
    else
        fail "camouflage: a signed-in client connects without the secret" "$cookie"$'\n'"$out"
    fi
    disconnect c1 >/dev/null
    out=$(raw_request c1 hidden "${tunnel}Cookie: webvpn=$cookie\r\n\r\n")
    check "camouflage: a 401 for the cookie of a session that ended" contains "$out" \
        "HTTP/1.1 401 Cookie is not acceptable"
    if out=$(connect c1 hidden "?smokesecret"); then
        pass "camouflage: client with the secret connects"
    else
        fail "camouflage: client with the secret connects" "$out"
    fi
    disconnect c1 >/dev/null
    out=$(client_exec c1 curl -sk -A 'AnyConnect Linux_64 4.10.07073' -H 'X-Transcend-Version: 1' \
        --data '<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="init"></config-auth>' \
        "https://$(server_ip hidden):4443/?smokesecret" 2>&1)
    check "camouflage: the sign-in form is posted to an address with the secret" contains "$out" \
        'action="/auth?smokesecret"'
    check "camouflage: a CA issues a certificate for the client's device" \
        issue_device_certs c1 laptop=0b2f4f0e-8a5e-4a37-9d1c-2f6f6f0f7a11 || return 1
    client_exec c1 cat /tmp/devices-cert.pem |
        "$ENGINE" exec -i "$SMOKE_ID-hidden" sh -c 'cat > /config/certs/devices.pem' || return 1
    stop_server hidden
    start_server hidden CAMOUFLAGE_SECRET=smokesecret "CAMOUFLAGE_REALM=Members only" \
        OCSERV_CONF_DEVICE_CA_CERT=/config/certs/devices.pem
    check "camouflage: server starts with a realm" wait_ready hidden || return 1
    if out=$(connect_with_cert /tmp/laptop c1 hidden "?smokesecret"); then
        pass "camouflage: a client with a certificate for its device connects"
    else
        fail "camouflage: a client with a certificate for its device connects" "$out"
    fi
    disconnect c1 >/dev/null
    out=$(raw_request c1 hidden 'GET / HTTP/1.1\r\nHost: a\r\n\r\n')
    check "camouflage: with a realm, the reply of a web server that wants a password" same_text "$out" \
        "$(empty_site_reply "401 Unauthorized" "401 Authorization Required" \
            'WWW-Authenticate: Basic realm="Members only"')"
    out=$(raw_request c1 hidden "$tunnel\r\n")
    check "camouflage: with a realm, an empty web server's reply to a tunnel" same_text "$out" \
        "$(empty_site_reply "405 Not Allowed")"
    out=$(raw_request c1 hidden "${tunnel}Cookie: webvpn=$cookie\r\n\r\n")
    check "camouflage: a restarted server returns a 401 for a cookie from before" contains "$out" \
        "HTTP/1.1 401 Cookie is not acceptable"
    stop_server hidden
}

# A new server started with the image's defaults and the panel: camouflage
# with a secret the server makes, intrusion detection and the location
# checks.
smoke_defaults() {
    local code out secret pid ip base=https://$SMOKE_ID-defaults:8443
    IMAGE_DEFAULTS=true start_server defaults PANEL_ENABLED=true "PANEL_LAN_NETWORKS=$(server_ip c1)/32"
    check "defaults: server starts" wait_ready defaults || return 1
    check "defaults: user added" add_user defaults
    secret=$(server_exec defaults cat /config/camouflage-secret 2>&1)
    check "defaults: the server made a camouflage secret" matches "$secret" '^[0-9a-f]{32}$'
    out=$(server_exec defaults stat -c '%a' /config/camouflage-secret 2>&1)
    check "defaults: the camouflage secret is its owner's alone" test "$out" == 600
    ip=$(server_ip defaults)
    code=$(client_exec c1 curl -sk -o /dev/null -w '%{http_code}' "https://$ip:4443/" 2>&1)
    check "defaults: returns 404 without the secret" test "$code" == 404
    out=$(client_exec c1 sh -c "openssl s_client -connect $ip:4443 -nameopt RFC2253 </dev/null 2>&1")
    check "defaults: the certificate names the server alone" contains "$out" \
        $'\nsubject=CN='"$SMOKE_ID"$'-defaults\nissuer=CN='"$SMOKE_ID"$'-defaults CA\n'
    if out=$(connect c1 defaults "?$secret"); then
        pass "defaults: client with the secret connects"
    else
        fail "defaults: client with the secret connects" "$out"
    fi
    disconnect c1 >/dev/null
    out=$(server_exec defaults cat "/run/ocserv/$SMOKE_ID-defaults.xml" 2>&1)
    check "defaults: the AnyConnect profile turns captive portal detection off" contains "$out" \
        '<DisableCaptivePortalDetection UserControllable="false">true</DisableCaptivePortalDetection>'
    check "defaults: the AnyConnect profile gives the address with the secret" contains "$out" \
        "<HostAddress>$SMOKE_ID-defaults:4443/?$secret</HostAddress>"
    out=$(server_exec defaults bash -c '
        for lib in common settings; do . "/usr/local/lib/ocserv-docker/$lib.sh"; done
        for order in "$DEFAULT_TLS_PRIORITIES" "$DEFAULT_TLS_PRIORITIES$CHACHA20_FIRST"; do
            while read -r name ciphers; do
                [[ $name == Ciphers: ]] || continue
                printf "first %s\n" "${ciphers%%,*}"
                tr -d " " <<<"$ciphers" | tr , "\n" | sort | tr "\n" " "
                echo
            done < <(gnutls-cli --list --priority "$order" 2>&1)
        done' 2>&1)
    check "defaults: with AES instructions, AES-GCM comes first" contains "$out" "first AES-256-GCM"
    check "defaults: without them, ChaCha20-Poly1305 comes first" contains "$out" "first CHACHA20-POLY1305"
    check "defaults: both orders have the same ciphers" test \
        "$(grep -v '^first ' <<<"$out" | sort -u | grep -c 'AES-128-GCM.*CHACHA20-POLY1305')" == 1
    pid=$(server_exec defaults cat /run/ocserv/suricata/suricata.pid 2>&1)
    check "defaults: Suricata runs" server_exec defaults test -d "/proc/$pid"
    out=$(server_exec defaults cat /config/panel/country-rules.json 2>&1)
    check "defaults: a new server's country rule blocks" contains "$out" '"rule": "block"'
    check "defaults: it blocks Iran and North Korea" matches "$out" '"IR",[[:space:]]+"KP"'
    check "defaults: the country rules load at start" server_exec defaults nft list table inet vpn_countries
    out=$(server_logs defaults)
    check "defaults: the log says what the country rules block" contains "$out" \
        "country rules: a new server blocks IR, KP"
    check "defaults: no sign-in goes through unchecked" lacks "$out" "without a location check"
    check "defaults: the panel's first admin signs in" panel_sign_in defaults c1 smoke-defaults-password-1 ||
        return 1
    out=$(client_exec c1 curl -sS -m 20 --cacert /tmp/defaults-ca.pem \
        --resolve "$SMOKE_ID-defaults:8443:$ip" -b /tmp/defaults.jar "$base/bans/locations" 2>&1)
    check "defaults: the location checks are on, waiting for their first download" contains "$out" \
        "Waiting for data"
    stop_server defaults
}

# Post-quantum key exchange and keys: the image's GnuTLS offers ML-KEM; with
# CERT_KEY_TYPE=mldsa65 the VPN port negotiates X25519MLKEM768 with a client
# that offers it alone and signs with the server's ML-DSA-65 key, a client
# with classical groups alone still connects and gets P-384 ahead of P-256 and
# X25519, and the image's CA and the
# panel's key stay P-384. Then the owner
# replaces the image's CA, picking ML-DSA-65 of the two kinds the dialog
# offers, and retires the old one: a client trusting the new CA alone
# verifies the VPN server and opens the panel, whose key stays P-384.
smoke_pq() {
    local out ip admin csrf base=https://$SMOKE_ID-pq:8443
    local -a web=()
    admin=$(server_ip c1)
    start_server pq CERT_KEY_TYPE=mldsa65 PANEL_ENABLED=true "PANEL_LAN_NETWORKS=$admin/32"
    check "post-quantum: the server starts with CERT_KEY_TYPE=mldsa65" wait_ready pq || return 1
    out=$(server_exec pq gnutls-cli --list 2>&1)
    check "post-quantum: the image's GnuTLS offers X25519-MLKEM768" contains "$out" "GROUP-X25519-MLKEM768"
    ip=$(server_ip pq)
    out=$(client_exec c1 sh -c "openssl s_client -connect $ip:4443 -groups X25519MLKEM768 </dev/null 2>&1")
    check "post-quantum: a client offering X25519MLKEM768 alone negotiates it" contains "$out" \
        "Negotiated TLS1.3 group: X25519MLKEM768"
    check "post-quantum: the server signs with its ML-DSA-65 key" contains "$out" "Peer signature type: mldsa65"
    out=$(client_exec c1 sh -c "openssl s_client -connect $ip:4443 -groups X25519 </dev/null 2>&1")
    check "post-quantum: a client with classical groups alone still connects" contains "$out" \
        "Peer Temp Key: X25519"
    check "post-quantum: that client also verifies the ML-DSA-65 signature" contains "$out" \
        "Peer signature type: mldsa65"
    out=$(client_exec c1 sh -c "openssl s_client -connect $ip:4443 -groups P-256:X25519:P-384 </dev/null 2>&1")
    check "post-quantum: a client with classical groups alone gets P-384 before P-256 and X25519" \
        contains "$out" "Peer Temp Key: ECDH, secp384r1"
    # Whether each openconnect build connects to the ML-DSA-65 server key is
    # recorded, not judged: it is what the panel's ML-DSA warning names.
    check "post-quantum: user added" add_user pq
    local client library
    for client in c1 c3; do
        library=$(client_exec "$client" sh -c 'openconnect --version 2>&1' | grep -m 1 -o -E 'Using [A-Za-z]+ [0-9.]+')
        if connect "$client" pq >/dev/null; then
            note "post-quantum: openconnect on $client ($library) connects to the ML-DSA-65 server key"
        else
            note "post-quantum: openconnect on $client ($library) does not connect to the ML-DSA-65 server key: $(client_exec "$client" tail -n 2 /tmp/openconnect.log | tr '\n' ' ')"
        fi
        disconnect "$client" >/dev/null 2>&1
    done
    out=$(server_exec pq certtool --certificate-info --infile /config/certs/ca.pem 2>&1)
    check "post-quantum: the image's CA stays P-384" contains "$out" "SECP384R1"
    out=$(server_exec pq certtool --certificate-info --infile /config/panel/tls/cert.pem 2>&1)
    check "post-quantum: the panel's key stays P-384" contains "$out" "SECP384R1"

    web=(client_exec c1 curl -sS -m 60 --cacert /tmp/pq-ca.pem
        --resolve "$SMOKE_ID-pq:8443:$ip" -b /tmp/pq.jar -c /tmp/pq.jar)
    server_exec pq cat /config/certs/ca.pem | "$ENGINE" exec -i "$SMOKE_ID-c1" sh -c 'cat > /tmp/pq-ca.pem'
    check "post-quantum: the panel responds" within 60 "${web[@]}" -o /dev/null -f "$base/login"
    check "post-quantum: the owner signs in" panel_sign_in pq c1 smoke-pq-password-1 || return 1
    out=$("${web[@]}" "$base/certificates" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    check "post-quantum: the new CA's dialog offers P-384 first, picked" contains "$out" \
        'name="kind" value="p384" checked'
    check "post-quantum: and ML-DSA-65" contains "$out" 'name="kind" value="mldsa65">'
    out=$("${web[@]}" -H "Origin: $base" --data-urlencode "csrf=$csrf" --data-urlencode kind=mldsa65 \
        "$base/certificates/image-ca/replace" 2>&1)
    check "post-quantum: ML-DSA-65 without its warning accepted is refused" contains "$out" \
        "Accept the warning first"
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode kind=mldsa65 --data-urlencode accept=yes \
        "$base/certificates/image-ca/replace" 2>&1)
    check "post-quantum: the panel makes the new CA on ML-DSA-65" \
        test "$out" == "303 $base/certificates?done=image_ca_replaced"
    server_exec pq cat /config/certs/ca-next.pem | "$ENGINE" exec -i "$SMOKE_ID-c1" sh -c 'cat > /tmp/pq-new-ca.pem'
    out=$(client_exec c1 openssl x509 -in /tmp/pq-new-ca.pem -noout -text 2>&1)
    check "post-quantum: the new CA's key is ML-DSA-65" contains "$out" "ML-DSA-65"
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode accept=yes "$base/certificates/image-ca/retire" 2>&1)
    check "post-quantum: the panel retires the old CA" \
        test "$out" == "303 $base/certificates?done=image_ca_retired"
    out=$(client_exec c1 sh -c "openssl s_client -connect $ip:4443 -CAfile /tmp/pq-new-ca.pem \
        -verify_return_error </dev/null 2>&1")
    check "post-quantum: a client trusting the ML-DSA-65 CA alone verifies the VPN server" \
        contains "$out" "Verify return code: 0 (ok)"
    check "post-quantum: a client trusting the ML-DSA-65 CA alone opens the panel" within 60 \
        client_exec c1 curl -sS -m 20 -o /dev/null -f --cacert /tmp/pq-new-ca.pem \
        --resolve "$SMOKE_ID-pq:8443:$ip" "$base/login"
    out=$(server_exec pq certtool --certificate-info --infile /config/panel/tls/cert.pem 2>&1)
    check "post-quantum: the panel's key stays P-384 under the ML-DSA-65 CA" contains "$out" "SECP384R1"
    stop_server pq
}

# FIPS_MODE: ocserv's GnuTLS runs in its strict mode, which refuses a TLS 1.2
# client without the extended master secret; the VPN port speaks TLS 1.3 and
# 1.2 over P-384 with AES-GCM and refuses a client that offers only X25519,
# X25519MLKEM768 or ChaCha20; the admin panel's port takes P-384 alone with
# AES-GCM and refuses a client that offers only P-256, X25519 or ChaCha20;
# each openconnect build connects; Debian's GnuTLS build gets no udp channel,
# since its priority string contains %COMPAT, which leaves out the extended
# master secret that strict mode also requires for dtls 1.2; a client with
# only the ciphers of Cisco's older udp channel connects without that channel;
# and a server whose key is ML-DSA-65 does not start with FIPS_MODE on, saying
# why.
smoke_fips() {
    local out ip client library addr admin
    admin=$(server_ip c1)
    start_server fips FIPS_MODE=true PANEL_ENABLED=true "PANEL_LAN_NETWORKS=$admin/32"
    check "fips: the server starts with FIPS_MODE=true" wait_ready fips || return 1
    check "fips: the start log says GnuTLS runs in strict FIPS mode" contains "$(server_logs fips)" \
        "FIPS mode: GnuTLS in strict FIPS mode with FIPS-approved TLS algorithms"
    ip=$(server_ip fips)
    out=$(client_exec c1 sh -c "openssl s_client -connect $ip:4443 </dev/null 2>&1")
    check "fips: a default TLS 1.3 client gets P-384" contains "$out" "Peer Temp Key: ECDH, secp384r1"
    check "fips: and AES-256-GCM" contains "$out" "TLS_AES_256_GCM_SHA384"
    out=$(client_exec c1 sh -c "openssl s_client -connect $ip:4443 -tls1_2 </dev/null 2>&1")
    check "fips: a TLS 1.2 client gets ECDHE-ECDSA with AES-256-GCM" contains "$out" \
        "ECDHE-ECDSA-AES256-GCM-SHA384"
    check_fails "fips: the server refuses a client that offers only X25519" client_exec c1 sh -c \
        "openssl s_client -connect $ip:4443 -groups X25519 </dev/null >/dev/null 2>&1"
    check_fails "fips: the server refuses a client that offers only X25519MLKEM768" client_exec c1 sh -c \
        "openssl s_client -connect $ip:4443 -groups X25519MLKEM768 </dev/null >/dev/null 2>&1"
    check_fails "fips: the server refuses a client that offers only ChaCha20" client_exec c1 sh -c \
        "openssl s_client -connect $ip:4443 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 </dev/null >/dev/null 2>&1"
    check_fails "fips: a TLS 1.2 client without the extended master secret is refused, as strict FIPS mode requires" \
        server_exec fips sh -c "gnutls-cli --insecure -p 4443 \
            --priority 'NORMAL:-VERS-ALL:+VERS-TLS1.2:%NO_SESSION_HASH' localhost </dev/null >/dev/null 2>&1"
    check "fips: the panel responds" within 60 client_exec c1 sh -c \
        "openssl s_client -connect $ip:8443 </dev/null >/dev/null 2>&1"
    out=$(client_exec c1 sh -c "openssl s_client -connect $ip:8443 </dev/null 2>&1")
    check "fips: the panel's port gets P-384" contains "$out" "Peer Temp Key: ECDH, secp384r1"
    check "fips: and AES-256-GCM there" contains "$out" "TLS_AES_256_GCM_SHA384"
    check_fails "fips: the panel refuses a client that offers only P-256" client_exec c1 sh -c \
        "openssl s_client -connect $ip:8443 -groups P-256 </dev/null >/dev/null 2>&1"
    check_fails "fips: the panel refuses a client that offers only X25519" client_exec c1 sh -c \
        "openssl s_client -connect $ip:8443 -groups X25519 </dev/null >/dev/null 2>&1"
    check_fails "fips: the panel refuses a client that offers only ChaCha20" client_exec c1 sh -c \
        "openssl s_client -connect $ip:8443 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 </dev/null >/dev/null 2>&1"
    check "fips: user added" add_user fips
    for client in c1 c3; do
        library=$(client_exec "$client" sh -c 'openconnect --version 2>&1' | grep -m 1 -o -E 'Using [A-Za-z]+ [0-9.]+')
        if addr=$(connect "$client" fips); then
            pass "fips: openconnect on $client ($library) connects"
            if [[ $library == *GnuTLS* ]]; then
                check_fails "fips: openconnect on $client ($library) gets no UDP channel" has_dtls fips "$addr"
            fi
        else
            fail "fips: openconnect on $client ($library) connects" "$addr"
        fi
        disconnect "$client" >/dev/null 2>&1
    done
    if addr=$(CLIENT_OPTIONS=$CISCO_UDP connect c3 fips); then
        pass "fips: openconnect connects with only the ciphers of Cisco's older UDP channel"
        check_fails "fips: and does not get that channel" has_dtls fips "$addr"
    else
        fail "fips: openconnect connects with only the ciphers of Cisco's older UDP channel" "$addr"
    fi
    disconnect c3 >/dev/null 2>&1
    stop_server fips

    start_server fipskey CERT_KEY_TYPE=mldsa65
    check "fips: a server with an ML-DSA-65 key starts with FIPS_MODE off" wait_ready fipskey || return 1
    stop_server fipskey
    start_server fipskey FIPS_MODE=true
    check_fails "fips: that server does not start with FIPS_MODE=true" wait_ready fipskey
    check "fips: and its log says why" contains "$(server_logs fipskey)" \
        "FIPS_MODE=true needs a P-384 or P-256 server key, but the key in /config/certs/server-cert.pem is ML-DSA-65"
    stop_server fipskey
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
        [[ $out == *"serving https on port 8443"* ]] && break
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

# panel_json <server> <client> <path> prints the panel's response to the
# signed-in client's request for <path>, with the client's cookie jar and CA
# from panel_sign_in.
panel_json() {
    client_exec "$2" curl -sS -m 20 --cacert "/tmp/$1-ca.pem" \
        --resolve "$SMOKE_ID-$1:8443:$(server_ip "$1")" -b "/tmp/$1.jar" \
        "https://$SMOKE_ID-$1:8443$3"
}

# panel_json_has <server> <client> <path> <text> passes when the panel's
# response for <path> contains <text>, and else prints the response.
panel_json_has() {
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
    check "panel restart: the panel serves" within 30 logged prestart "serving https on port 8443" ||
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
        panel_json_has prestart c1 /api/events '"kind":"connection"' || return 1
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

# client_process <client> prints the process ID of the client's openconnect.
client_process() { client_exec "$1" pgrep -x openconnect; }

# went_on <client> <process> <address> passes when the client's openconnect is
# still that process, its tunnel has that address and the server replies
# through it.
went_on() {
    local out
    out="$(client_process "$1") $(client_exec "$1" ip -4 -o addr show dev tun0 2>&1)"
    if [[ $out == "$2 "* ]] && has_address "$out" "$3" >/dev/null &&
        client_exec "$1" ping -q -c 1 -W 2 192.168.255.1 >/dev/null 2>&1; then
        return 0
    fi
    printf 'process %s with %s is now: %s; openconnect says:\n' "$2" "$3" "$out"
    client_exec "$1" tail -n 8 /tmp/openconnect.log
    return 1
}

# has_session_files <server> <number> [<ending>] passes when /config/sessions in
# the server has that number of files named by a digest, with the ending when
# one is given.
has_session_files() {
    local out
    out=$(server_exec "$1" sh -c "ls /config/sessions | grep -c -E '^[0-9a-f]{64}${3:-}\$'")
    [[ $out == "$2" ]] && return 0
    printf '%s session files, not %s\n' "$out" "$2"
    return 1
}

# move_sessions <server> <directory> starts a server that has crashed again,
# with its sessions as the copies of another server, and has that server last
# seen <age> ago when a third argument gives a time, as touch -d takes it.
move_sessions() {
    "$ENGINE" run --rm -v "$SMOKE_ID-$1-config:/config" "$CLIENT_IMAGE" sh -c '
        mkdir -p -m 700 /config/peer-sessions && mv /config/sessions "/config/peer-sessions/$0" &&
        touch ${1:+-d "$1"} "/config/peer-sessions/$0/alive"' "$2" "${3:-}" &&
        "$ENGINE" start "$SMOKE_ID-$1" >/dev/null
}

# Sessions across a stop: two clients stay connected through a restart, a stop
# as systemd does it and a crash of the server, each with its process, its
# session and its address, and one through a move to a server that has only a
# copy of its session. The files
# with the sessions are root's alone and have no cookie. Refused are a session
# its user has ended, one an admin ends before its client is back, one whose
# time is over, and one whose server has been away for too long, whatever other
# server is there; their clients end.
smoke_sessions() {
    local ON_NET=$SESSIONS_NET out cookie raw one two process1 process2 name=$SMOKE_ID-sess
    "$ENGINE" network create --subnet "$SESSIONS_SUBNET" "$SESSIONS_NET" >/dev/null || return 1
    "$ENGINE" network connect "$SESSIONS_NET" "$SMOKE_ID-c1" >/dev/null || return 1
    "$ENGINE" network connect "$SESSIONS_NET" "$SMOKE_ID-c2" >/dev/null || return 1
    AT_IP=${SESSIONS_SUBNET%.*}.10 AT_MAC=02:00:5e:00:53:10 start_server sess \
        OCSERV_CONF_SESSION_PEER_DIR=/config/peer-sessions COOKIE_TIMEOUT=30
    check "sessions: the server starts" wait_ready sess || return 1
    check "sessions: a user is added" add_user sess
    check "sessions: and another" add_named_user sess other
    cookie=$(session_cookie c1 sess) || {
        fail "sessions: the first client signs in" "$cookie"
        return 1
    }
    one=$(connect_with_cookie "webvpn=$cookie" c1 sess) || {
        fail "sessions: the first client connects" "$one"
        return 1
    }
    two=$(connect c2 sess "" "" other) || {
        fail "sessions: the second client connects" "$two"
        return 1
    }
    process1=$(client_process c1)
    process2=$(client_process c2)
    check "sessions: the session of each client is saved" within 10 has_session_files sess 2
    out=$(client_exec c1 sh -c 'printf %s "$0" | base64 -d | sha256sum' "$cookie")
    check "sessions: a session's file has its cookie's digest for a name" \
        server_exec sess test -s "/config/sessions/${out%% *}"
    raw=$(client_exec c1 sh -c 'printf %s "$0" | base64 -d | od -A n -v -t x1 | tr -d " \n"' "$cookie")
    out=$(server_exec sess sh -c 'cat /config/sessions/* | od -A n -v -t x1 | tr -d " \n"')
    check "sessions: no file has a cookie" lacks "$out" "${raw:-no cookie}"
    out=$(server_exec sess sh -c 'stat -c "%U %a" /config/sessions; stat -c "%U %a" /config/sessions/* | sort -u')
    check "sessions: only root reads them" test "$out" == $'root 700\nroot 600'

    "$ENGINE" restart "$name" >/dev/null
    check "sessions: the server starts again" wait_ready sess || return 1
    check "sessions: the first client goes on after a restart" within 60 went_on c1 "$process1" "$one"
    check "sessions: and the second" within 60 went_on c2 "$process2" "$two"
    check "sessions: the log names the session" logged sess "going on with the saved session of user '$SMOKE_USER'"

    # systemd sends its stop signal to every process of a service. This is the
    # order in which the main process has told its workers nothing yet.
    server_exec sess sh -c 'pkill -TERM ocserv-worker; sleep 0.3; pkill -TERM ocserv'
    "$ENGINE" wait "$name" >/dev/null
    "$ENGINE" start "$name" >/dev/null
    check "sessions: the server starts after a signal to each process" wait_ready sess || return 1
    check "sessions: the first client goes on after it" within 60 went_on c1 "$process1" "$one"
    check "sessions: and so does the second" within 60 went_on c2 "$process2" "$two"

    "$ENGINE" kill "$name" >/dev/null
    "$ENGINE" start "$name" >/dev/null
    check "sessions: the server starts after a crash" wait_ready sess || return 1
    check "sessions: the first client goes on after a crash" within 60 went_on c1 "$process1" "$one"
    check "sessions: and the second one too" within 60 went_on c2 "$process2" "$two"

    client_exec c2 pkill -INT -x openconnect
    check "sessions: the second client signs off" tun_gone c2
    check "sessions: its session is no longer saved" within 10 has_session_files sess 1
    check "sessions: and is marked as ended for the other servers" has_session_files sess 1 .ended

    # As a server that takes over: the sessions there are copies.
    "$ENGINE" kill "$name" >/dev/null
    move_sessions sess other
    check "sessions: a server with a copy alone starts" wait_ready sess || return 1
    check "sessions: the client goes on there" within 60 went_on c1 "$process1" "$one"
    check "sessions: the log says where the session is from" logged sess "from another server"
    client_exec c1 pkill -INT -x openconnect
    check "sessions: the client signs off there" tun_gone c1
    "$ENGINE" restart "$name" >/dev/null
    check "sessions: the server with the copy starts again" wait_ready sess || return 1
    check "sessions: it still has the copy" server_exec sess sh -c \
        'ls /config/peer-sessions/other | grep -q -E "^[0-9a-f]{64}$"'
    check_fails "sessions: the cookie of a session that has ended is refused" \
        connect_with_cookie "webvpn=$cookie" c1 sess

    # A client whose process is halted cannot come back.
    out=$(connect c2 sess "" "" other) || {
        fail "sessions: the second client connects again" "$out"
        return 1
    }
    client_exec c2 pkill -STOP -x openconnect
    "$ENGINE" restart "$name" >/dev/null
    check "sessions: the server starts while a client is away" wait_ready sess || return 1
    check "sessions: that client's session is saved" has_session_files sess 1
    server_exec sess occtl terminate user other >/dev/null 2>&1
    check "sessions: an admin ends it" has_session_files sess 0
    client_exec c2 pkill -CONT -x openconnect
    check "sessions: its client ends once it is back" within 40 tun_gone c2

    out=$(connect c2 sess "" "" other) || {
        fail "sessions: the second client connects a third time" "$out"
        return 1
    }
    "$ENGINE" stop -t 20 "$name" >/dev/null
    note "sessions: the server stays away for longer than COOKIE_TIMEOUT"
    sleep 50
    "$ENGINE" start "$name" >/dev/null
    check "sessions: the server starts after the time of its sessions" wait_ready sess || return 1
    check "sessions: none is left" has_session_files sess 0
    check "sessions: and only those that ended before are marked" has_session_files sess 2 .ended
    check "sessions: the client ends" within 40 tun_gone c2

    # A server that crashed ten minutes ago, beside one seen just now.
    cookie=$(session_cookie c1 sess) || {
        fail "sessions: the first client signs in again" "$cookie"
        return 1
    }
    out=$(connect_with_cookie "webvpn=$cookie" c1 sess) || {
        fail "sessions: the first client connects again" "$out"
        return 1
    }
    "$ENGINE" kill "$name" >/dev/null
    client_exec c1 pkill -TERM -x openconnect
    move_sessions sess gone "$(date -u -d '10 minutes ago' '+%Y-%m-%d %H:%M:%S')"
    check "sessions: a server with the copy of one that is gone starts" wait_ready sess || return 1
    server_exec sess touch /config/peer-sessions/other/alive
    check_fails "sessions: the cookie of a session on a server that is gone is refused" \
        connect_with_cookie "webvpn=$cookie" c1 sess
    check "sessions: for its time is over" logged sess "session open but with non-existing SID"

    stop_server sess
    "$ENGINE" network disconnect "$SESSIONS_NET" "$SMOKE_ID-c1" >/dev/null 2>&1
    "$ENGINE" network disconnect "$SESSIONS_NET" "$SMOKE_ID-c2" >/dev/null 2>&1
    "$ENGINE" network rm "$SESSIONS_NET" >/dev/null 2>&1
    return 0
}

# file_from <client> <address> loads what listens on port 9001 there into
# /tmp/file, and file_to sends that file to port 9002. Alpine's clients have
# curl and nc, Debian's has bash.
file_from() {
    client_exec "$1" sh -c 'if command -v curl >/dev/null; then
            curl -sS --http0.9 -o /tmp/file "http://$0:9001/"
        else
            bash -c "exec 3<>/dev/tcp/$0/9001; cat <&3 >/tmp/file"
        fi' "$2"
}
file_to() {
    client_exec "$1" sh -c 'if command -v nc >/dev/null; then
            nc -w 20 "$0" 9002 </tmp/file
        else
            bash -c "cat /tmp/file >/dev/tcp/$0/9002"
        fi' "$2"
}

# The average size of the packets that a server's vpns0 has passed on in the
# direction: tx to the client, rx from it.
packet_size() {
    server_exec "$1" sh -c 'cd /sys/class/net/vpns0/statistics
        echo $(($(cat "$0_bytes") / $(cat "$0_packets")))' "$2"
}

# Whether a server's vpns0 has the header of packet bursts, by the kernel's
# flag IFF_VNET_HDR.
passes_bursts() {
    local flags
    flags=$(server_exec "$1" cat /sys/class/net/vpns0/tun_flags) || return 1
    ((flags & 0x4000))
}

# Packet bursts: a file goes through the tunnel to the client and back and is
# the same afterwards, over the TLS channel and over DTLS, and the TUN device
# has passed large packets. With PACKET_BURSTS=false it passes them one by one.
smoke_packet_bursts() {
    local out client channel size direction digest far_ip=203.0.113.31 far=$SMOKE_ID-burstsfar bursts
    local base=https://$SMOKE_ID-bursts:8443 shown
    local -a web
    check "packet bursts: the far client starts" start_far_client burstsfar "$far_ip" || return 1
    digest=$("$ENGINE" exec "$far" sh -c 'head -c 40000000 /dev/urandom >/tmp/file; sha256sum </tmp/file')
    for bursts in true false; do
        start_server bursts PACKET_BURSTS=$bursts PANEL_ENABLED=true "PANEL_LAN_NETWORKS=$(server_ip c2)/32"
        check "packet bursts $bursts: the server starts" wait_ready bursts || return 1
        check "packet bursts $bursts: the server joins the far network" attach_far bursts 203.0.113.32 || return 1
        add_user bursts >/dev/null
        check "packet bursts $bursts: the panel's first admin signs in" \
            panel_sign_in bursts c2 smoke-bursts-password-1 || return 1
        web=(client_exec c2 curl -sS -m 20 --cacert /tmp/bursts-ca.pem
            --resolve "$SMOKE_ID-bursts:8443:$(server_ip bursts)" -b /tmp/bursts.jar)
        shown='On, no session now'
        [[ $bursts == true ]] || shown=Off
        check "packet bursts $bursts: the panel's Speed card shows it without a session" \
            page_has /settings/connections "<dt>Packet bursts</dt><dd>$shown</dd>"
        check "packet bursts $bursts: and the processor's AES instructions" \
            page_has /settings/connections '<dt>AES in the processor</dt>'
        for client in c1 c3; do
            channel=TLS
            [[ $client == c3 ]] && channel=DTLS
            out=$(connect "$client" bursts) || {
                fail "packet bursts $bursts: the client connects over $channel" "$out"
                return 1
            }
            if [[ $channel == DTLS ]]; then
                check "packet bursts $bursts: the session uses DTLS" has_dtls bursts "$out"
            else
                check "packet bursts $bursts: the session uses TLS alone" \
                    test "$(dtls_cipher bursts "$out")" == "(no-dtls)"
            fi
            if [[ $bursts == true ]]; then
                check "packet bursts: the TUN device passes them for $channel" passes_bursts bursts
                check "packet bursts: the panel's Speed card counts the session over $channel" \
                    page_has /settings/connections '<dt>Packet bursts</dt><dd>In use by 1 of 1 session</dd>'
            else
                check_fails "packet bursts: the TUN device passes none with PACKET_BURSTS=false" passes_bursts bursts
            fi
            "$ENGINE" exec -d "$far" sh -c 'nc -l -p 9001 </tmp/file >/dev/null'
            "$ENGINE" exec -d "$far" sh -c 'rm -f /tmp/back; nc -l -p 9002 >/tmp/part; mv /tmp/part /tmp/back'
            sleep 1
            out=$(file_from "$client" "$far_ip" 2>&1; client_exec "$client" sh -c 'sha256sum </tmp/file' 2>&1)
            check "packet bursts $bursts: a file arrives unharmed over $channel" test "$out" == "$digest"
            file_to "$client" "$far_ip" >/dev/null 2>&1
            check "packet bursts $bursts: the far client has a file from there" within 10 \
                "$ENGINE" exec "$far" test -e /tmp/back
            out=$("$ENGINE" exec "$far" sh -c 'sha256sum </tmp/back' 2>&1)
            check "packet bursts $bursts: which is the same" test "$out" == "$digest"
            for direction in tx rx; do
                size=$(packet_size bursts "$direction")
                note "packet bursts $bursts: $channel, $direction: ${size:-no} bytes for each packet"
                if [[ $bursts == true ]]; then
                    check "packet bursts: the TUN device has passed large packets, $direction" \
                        test "${size:-0}" -gt 1500
                else
                    check "packet bursts: none is larger than the tunnel's MTU, $direction" \
                        test "${size:-9999}" -lt 1500
                fi
            done
            disconnect "$client" >/dev/null 2>&1
        done
        stop_server bursts
    done
    "$ENGINE" rm -f "$far" >/dev/null 2>&1
    "$ENGINE" network inspect "$FAR_NET" >/dev/null 2>&1 && "$ENGINE" network rm "$FAR_NET" >/dev/null 2>&1
    return 0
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
        [[ $out == *"serving the VPN user portal on port 8444"* ]] && break
        sleep 1
    done
    check "portal: the web process serves the portal" contains "$out" \
        "serving the VPN user portal on port 8444"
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
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' "$base/" 2>&1)
    check "portal: a user with nothing to open lands on Connect" test "$out" == "303 $base/connect"
    out=$("${web[@]}" "$base/connect" 2>&1)
    check "portal: the Connect page shows how to connect" contains "$out" "Connect to the VPN"
    check "portal: the Connect page gives the server key's pin" contains "$out" "pin-sha256:$(pin_of portal c1)"
    check "portal: and the certificate's fingerprint, for clients that show no pin" contains "$out" \
        "SHA-1 fingerprint instead: <span class=\"mono wrap-any\">$(fingerprint_of portal c1)</span>"
    check "portal: with no Apps tab for that user" lacks "$out" '>Apps</a>'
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
    out=$("${web[@]}" "$base/connect" 2>&1)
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
    check "portal: a code from the new key saves it" test "$out" == "303 $base/connect?done=key"
    out=$("${web[@]}" "$base/connect?done=key" 2>&1)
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

# The address the portal's continue page $1 sends the browser on to, with
# its escaped ampersands put back.
continued_to() {
    local page=$1 amp='&'
    [[ $page == *'http-equiv="refresh" content="0;url='* ]] || return 1
    page=${page#*http-equiv=\"refresh\" content=\"0;url=}
    page=${page%%\"*}
    page=${page//&#38;/"$amp"}
    printf '%s\n' "$page"
}

# leads_to <address> <curl command>... passes when the request the command
# makes is redirected to the address with a 303, and else prints the response.
leads_to() {
    local want=$1 out
    shift
    out=$("$@" -o /dev/null -w '%{http_code} %{redirect_url}' 2>&1)
    [[ $out == "303 $want" ]] && return 0
    printf 'responded %s, not 303 %s\n' "$out" "$want"
    return 1
}

# entered_at <portal address> <curl command>... opens a web app as a browser
# signed in at the portal does. The portal's page has a code, which its form
# posts to the web apps' port, and the page there sets the app's sign-in and
# goes on. Prints the address it goes on to, or the page that did not.
entered_at() {
    local way=$1 page action code amp='&'
    shift
    page=$("$@" "$way" 2>&1)
    if [[ $page != *'data-submit-on-load'* ]]; then
        printf 'the portal gave no code: %s\n' "$page"
        return 1
    fi
    action=${page#*method=\"post\" action=\"}
    action=${action%%\"*}
    action=${action//&#38;/"$amp"}
    code=${page#*name=\"code\" value=\"}
    code=${code%%\"*}
    page=$("$@" -H "Origin: ${way%%/open/*}" --data-urlencode "code=$code" "$action" 2>&1)
    printf '%s' "${action%%/__ocpanel/*}"
    continued_to "$page" && return 0
    printf ' took no code: %s\n' "$page"
    return 1
}

# apps_certificate <address> <name> prints the subject, the issuer and the
# names of the certificate the web apps' port at the address serves for the
# name, as c1's openssl reads it.
apps_certificate() {
    client_exec c1 sh -c 'openssl s_client -connect "$0:8448" -servername "$1" </dev/null 2>/dev/null |
        openssl x509 -noout -subject -issuer -ext subjectAltName' "$1" "$2"
}

# file_checks <label> <argument>... runs file_share.py with the arguments in
# the apps container and counts each of its checks as one of this suite's.
file_checks() {
    local label=$1 outcome name detail said=none ran=0
    shift
    while IFS=$'\t' read -r outcome name detail; do
        if [[ $outcome == END ]]; then
            said=$name
        elif [[ $outcome == PASS ]]; then
            ran=$((ran + 1))
            pass "$label: $name"
        else
            ran=$((ran + 1))
            fail "$label: $name" "$detail"
        fi
    done < <(client_exec apps python3 -u /tmp/file_share.py "$@")
    check "$label: every check ran" test "$said" == "$ran"
}

# The panel, the portal and the web apps' port behind a proxy that gives each a
# name of its own, which PANEL_PUBLIC_URL, PANEL_PORTAL_PUBLIC_URL and
# PANEL_PORTAL_APPS_PUBLIC_URL set. curl stands in for the proxy: each port gets
# the requests for its public name. An admin and a VPN user sign in there and
# send forms from there, what leads from one port to another names the public
# address, and each port still replies at the server's own name and at no other.
smoke_public_addresses() {
    local out ip csrf name password=smoke-public-password-1 own=https://$SMOKE_ID-public
    local panel=https://panel.example.com portal=https://portal.example.com apps=https://apps.example.com
    start_server public PANEL_ENABLED=true PANEL_PORTAL_ENABLED=true "PANEL_LAN_NETWORKS=$(server_ip c1)/32" \
        "PANEL_PUBLIC_URL=$panel" "PANEL_PORTAL_PUBLIC_URL=$portal" "PANEL_PORTAL_APPS_PUBLIC_URL=$apps"
    check "public addresses: the server starts" wait_ready public || return 1
    check "public addresses: a VPN user is added" add_user public
    check "public addresses: the owner signs in at the server's own name" \
        panel_sign_in public c1 "$password" || return 1
    ip=$(server_ip public)
    local -a web=(client_exec c1 curl -sSk -m 20 -b /tmp/public-names.jar -c /tmp/public-names.jar
        --connect-to "panel.example.com:443:$ip:8443" --connect-to "portal.example.com:443:$ip:8444"
        --connect-to "apps.example.com:443:$ip:8448" --connect-to "$SMOKE_ID-public::$ip:")
    local -a code=("${web[@]}" -o /dev/null -w '%{http_code}')
    local -a leads=("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}')
    client_exec c1 cp /dev/null /tmp/public-names.jar

    out=$("${leads[@]}" -H "Origin: $panel" --data-urlencode name=admin \
        --data-urlencode "password=$password" "$panel/login" 2>&1)
    check "public addresses: the owner signs in at the panel's" test "$out" == "303 $panel/"
    out=$("${web[@]}" "$panel/groups" 2>&1)
    check "public addresses: the session opens the panel's pages there" contains "$out" "Create group"
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${leads[@]}" -H "Origin: $panel" --data-urlencode "csrf=$csrf" --data-urlencode name=public \
        "$panel/groups" 2>&1)
    check "public addresses: a form sent from there makes a group" test "${out%% *}" == 303
    check "public addresses: and leads on there" contains "$out" "303 $panel/"
    out=$("${code[@]}" -H "Origin: $own:8443" --data-urlencode "csrf=$csrf" --data-urlencode name=other \
        "$panel/groups" 2>&1)
    check "public addresses: a form sent from the server's own name is another site's there" test "$out" == 403

    out=$("${leads[@]}" -H "Origin: $portal" --data-urlencode "name=$SMOKE_USER" \
        --data-urlencode "password=$SMOKE_PASS" "$portal/login" 2>&1)
    check "public addresses: a VPN user signs in at the portal's" test "$out" == "303 $portal/"
    out=$("${web[@]}" "$portal/connect" 2>&1)
    check "public addresses: the session opens the portal's pages there" contains "$out" "Connect to the VPN"
    out=$("${leads[@]}" "$apps/" 2>&1)
    check "public addresses: the root of the web apps' port leads to the portal's" test "$out" == "303 $portal/"

    for name in 8443 8444 8448; do
        out=$("${code[@]}" "$own:$name/login" 2>&1)
        check "public addresses: port $name still replies at the server's own name" lacks "$out" 421
        out=$("${code[@]}" -H "Host: elsewhere.example" "$own:$name/login" 2>&1)
        check "public addresses: port $name replies at no other name" test "$out" == 421
    done
    out="$("${code[@]}" -H "Host: portal.example.com" "$panel/login" 2>&1) \
$("${code[@]}" -H "Host: panel.example.com" "$portal/login" 2>&1) \
$("${code[@]}" -H "Host: portal.example.com" "$apps/" 2>&1)"
    check "public addresses: nor at another port's public name" test "$out" == "421 421 421"
    stop_server public
}

# Web apps, on their own port beside the portal. A container stands in for two
# internal apps, plain HTTP on 8080 and HTTPS with a self-signed certificate
# on 8443. Each replies with what it was sent, redirects /go into itself,
# sets a cookie of its own and an __Host- cookie, tells the browser to clear
# the host's cookies, and echoes a WebSocket message with the Origin and
# Cookie it saw. The owner adds a VPN user, a rule that lets the user connect to
# both ports, and the two apps, the HTTPS one pinned through the panel's
# certificate dialog. The user's portal session then opens each app only
# through the web apps' port, which keeps the panel's and the portal's
# cookies from the apps; a form from another origin, a path that climbs out
# of an app and a request with no portal session are turned away; a rule that
# refuses an app says why; and signing out of the portal ends the apps too.
# The same container runs Xpra with its HTML5 client and xterm: listed as a
# web app, its page and its WebSocket, with the binary protocol Xpra's client
# requests, pass through the proxy. It is also the host of a terminal, of two
# file shares, whose pages file_share.py uses as a browser would, and of two
# desktops.
# Two apps then open at host names of their own, one with a certificate the
# image's CA issues and one with the admin's, which a mounted volume has, and
# every other under a domain set on the Settings page.
smoke_web_apps() {
    local out ip csrf pin digest token apps_ip client_ip name folder user=apps-user password=smoke-apps-password-1
    local admin_password=smoke-apps-admin-password-1 panel=https://$SMOKE_ID-webapps:8443
    local base=https://$SMOKE_ID-webapps:8444 apps=https://$SMOKE_ID-webapps:8448
    "$ENGINE" run -d --name "$SMOKE_ID-apps" --network "$SMOKE_NET" "$CLIENT_IMAGE" "${STAY_UP[@]}" \
        >/dev/null || return 1
    # Everything the apps container runs is installed here, before any server
    # starts on the network: on rootless podman a new container's setup can stop
    # the network's DNS for the containers already on it.
    check "web apps: the stand-in apps, sshd, Samba, a VNC server, xrdp and Xpra are installed" \
        add_packages apps python3 openssl openssh-server \
        openssh-keygen samba-server samba-common-tools tigervnc xrdp xpra xpra-webclient xterm dbus xauth ||
        return 1
    check "web apps: the HTTPS app makes itself a certificate" client_exec apps openssl req -x509 \
        -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=apps.internal \
        -keyout /tmp/key.pem -out /tmp/cert.pem || return 1
    printf '%s\n' \
        'import base64, hashlib, http.server, ssl, threading' \
        'NAMES = ["Host", "Cookie", "Origin", "X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host", "X-Forwarded-Prefix"]' \
        'class App(http.server.BaseHTTPRequestHandler):' \
        '    protocol_version = "HTTP/1.1"' \
        '    def log_message(self, *args):' \
        '        pass' \
        '    def respond(self, body):' \
        '        lines = ["method=" + self.command, "path=" + self.path]' \
        '        lines += [name.lower() + "=" + self.headers.get(name, "-") for name in NAMES]' \
        '        text = ("\n".join(lines + ["body=" + body]) + "\n").encode()' \
        '        self.send_response(200)' \
        '        self.send_header("Content-Type", "text/plain")' \
        '        self.send_header("Content-Length", str(len(text)))' \
        '        self.send_header("Set-Cookie", "sid=1; Path=/base/")' \
        '        self.send_header("Set-Cookie", "__Host-app=2; Path=/; Secure")' \
        '        self.send_header("Clear-Site-Data", "\"cookies\"")' \
        '        self.end_headers()' \
        '        self.wfile.write(text)' \
        '    def do_GET(self):' \
        '        if self.headers.get("Upgrade", "").lower() == "websocket":' \
        '            return self.echo()' \
        '        if self.path == "/base/go":' \
        '            self.send_response(302)' \
        '            self.send_header("Location", "%s://%s/base/landed" % (self.server.scheme, self.headers["Host"]))' \
        '            self.send_header("Content-Length", "0")' \
        '            self.end_headers()' \
        '            return' \
        '        self.respond("")' \
        '    def do_POST(self):' \
        '        self.respond(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode())' \
        '    def echo(self):' \
        '        key = self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"' \
        '        self.send_response(101)' \
        '        self.send_header("Upgrade", "websocket")' \
        '        self.send_header("Connection", "Upgrade")' \
        '        self.send_header("Sec-WebSocket-Accept", base64.b64encode(hashlib.sha1(key.encode()).digest()).decode())' \
        '        self.end_headers()' \
        '        self.wfile.flush()' \
        '        head = self.rfile.read(2)' \
        '        mask = self.rfile.read(4)' \
        '        data = bytes(byte ^ mask[at % 4] for at, byte in enumerate(self.rfile.read(head[1] & 127)))' \
        '        seen = " origin=%s cookie=%s" % (self.headers.get("Origin", "-"), self.headers.get("Cookie", "-"))' \
        '        reply = data + seen.encode()' \
        '        frame = bytes([129, len(reply)]) if len(reply) < 126 else bytes([129, 126]) + len(reply).to_bytes(2, "big")' \
        '        self.wfile.write(frame + reply)' \
        '        self.wfile.flush()' \
        '        self.close_connection = True' \
        'def serve(port, scheme, context):' \
        '    server = http.server.ThreadingHTTPServer(("0.0.0.0", port), App)' \
        '    server.scheme = scheme' \
        '    if context:' \
        '        server.socket = context.wrap_socket(server.socket, server_side=True)' \
        '    server.serve_forever()' \
        'context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)' \
        'context.load_cert_chain("/tmp/cert.pem", "/tmp/key.pem")' \
        'threading.Thread(target=serve, args=(8080, "http", None), daemon=True).start()' \
        'serve(8443, "https", context)' |
        "$ENGINE" exec -i "$SMOKE_ID-apps" sh -c 'cat > /tmp/apps.py' || return 1
    printf '%s\n' \
        'import base64, os, socket, ssl, sys' \
        'host, address, port, path, cookie, origin = sys.argv[1:7]' \
        'protocol = sys.argv[7] if len(sys.argv) > 7 else None' \
        'context = ssl.create_default_context(cafile="/tmp/image-ca.pem")' \
        'stream = context.wrap_socket(socket.create_connection((address, int(port)), timeout=20), server_hostname=host)' \
        'key = base64.b64encode(os.urandom(16)).decode()' \
        'request = "GET %s HTTP/1.1\r\nHost: %s:%s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" % (path, host, port)' \
        'request += "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nOrigin: %s\r\nCookie: %s\r\n" % (key, origin, cookie)' \
        'request += "Sec-WebSocket-Protocol: %s\r\n\r\n" % protocol if protocol else "\r\n"' \
        'stream.sendall(request.encode())' \
        'head = b""' \
        'while not head.endswith(b"\r\n\r\n"):' \
        '    byte = stream.recv(1)' \
        '    if not byte:' \
        '        break' \
        '    head += byte' \
        'status = head.split(b"\r\n")[0].decode()' \
        'print(status)' \
        'if " 101 " not in status + " ":' \
        '    sys.exit(1)' \
        'if protocol:' \
        '    chosen = [line.split(":", 1)[1].strip() for line in head.decode().split("\r\n") if line.lower().startswith("sec-websocket-protocol:")]' \
        '    print("protocol: %s" % ", ".join(chosen))' \
        '    sys.exit(0)' \
        'message = b"ping through the proxy"' \
        'mask = os.urandom(4)' \
        'stream.sendall(bytes([129, 128 | len(message)]) + mask + bytes(byte ^ mask[at % 4] for at, byte in enumerate(message)))' \
        'length = stream.recv(2)[1] & 127' \
        'if length == 126:' \
        '    length = int.from_bytes(stream.recv(2), "big")' \
        'data = b""' \
        'while len(data) < length:' \
        '    data += stream.recv(length - len(data))' \
        'print(data.decode())' |
        "$ENGINE" exec -i "$SMOKE_ID-apps" sh -c 'cat > /tmp/ws_echo.py' || return 1
    "$ENGINE" exec -d "$SMOKE_ID-apps" sh -c 'python3 /tmp/apps.py >/tmp/apps.log 2>&1'
    check "web apps: the stand-in apps listen" within 20 client_exec apps sh -c 'netstat -ltn | grep -q ":8443 "' ||
        return 1
    apps_ip=$(server_ip apps)
    client_ip=$(server_ip c1)
    "$ENGINE" volume create "$SMOKE_ID-apps-certificate" >/dev/null
    check "app host names: the admin makes a certificate for one of them" "$ENGINE" run --rm --entrypoint sh \
        -v "$SMOKE_ID-apps-certificate:/apps-certificate" "$IMAGE" -c '
        set -e
        printf "cn = \"Admin web apps\"\ndns_name = given.example.test\nexpiration_days = 30\ntls_www_server\n" >/tmp/apps.tmpl
        certtool --generate-privkey --key-type=ecdsa --curve=secp256r1 \
            --outfile /apps-certificate/key.pem >/dev/null 2>&1
        certtool --generate-self-signed --load-privkey /apps-certificate/key.pem --template /tmp/apps.tmpl \
            --outfile /apps-certificate/certificate.pem >/dev/null 2>&1' || return 1
    MOUNT=$SMOKE_ID-apps-certificate:/apps-certificate:ro start_server webapps PANEL_ENABLED=true \
        PANEL_PORTAL_ENABLED=true "PANEL_LAN_NETWORKS=$client_ip/32" \
        PANEL_PORTAL_APPS_CERT=/apps-certificate/certificate.pem PANEL_PORTAL_APPS_KEY=/apps-certificate/key.pem
    check "web apps: server starts with the portal" wait_ready webapps || return 1
    check "web apps: the web apps' port serves" within 30 logged webapps \
        "serving the portal's web apps on port 8448" || return 1
    check "web apps: the owner signs in" panel_sign_in webapps c1 "$admin_password" || return 1
    ip=$(server_ip webapps)
    server_exec webapps cat /config/certs/ca.pem | "$ENGINE" exec -i "$SMOKE_ID-apps" sh -c 'cat > /tmp/image-ca.pem'
    local -a admin=(client_exec c1 curl -sS -m 20 --cacert /tmp/webapps-ca.pem
        --resolve "$SMOKE_ID-webapps:8443:$ip" -b /tmp/webapps.jar -c /tmp/webapps.jar)
    local -a web=(client_exec c1 curl -sS -m 20 --cacert /tmp/webapps-ca.pem
        --resolve "$SMOKE_ID-webapps:8444:$ip" --resolve "$SMOKE_ID-webapps:8448:$ip"
        -b /tmp/webapps-portal.jar -c /tmp/webapps-portal.jar)
    local -a fresh=(client_exec c1 curl -sS -m 20 --cacert /tmp/webapps-ca.pem
        --resolve "$SMOKE_ID-webapps:8444:$ip" --resolve "$SMOKE_ID-webapps:8448:$ip"
        -b /tmp/webapps-fresh.jar -c /tmp/webapps-fresh.jar)
    client_exec c1 cp /dev/null /tmp/webapps-portal.jar
    client_exec c1 cp /dev/null /tmp/webapps-fresh.jar
    out=$("${admin[@]}" "$panel/users" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${admin[@]}" -H "Origin: $panel" --data-urlencode "csrf=$csrf" --data-urlencode change=add \
        --data-urlencode "name=$user" --data-urlencode groups= --data-urlencode password_choice=type \
        --data-urlencode "password=$password" --data-urlencode email= "$panel/users/change" 2>&1)
    check "web apps: the owner adds a VPN user" contains "$out" "Onboarding kit for $user"
    out=$("${admin[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $panel" \
        --data-urlencode "csrf=$csrf" --data-urlencode id= --data-urlencode action=allow \
        --data-urlencode from=user --data-urlencode "from_value=$user" --data-urlencode to=network \
        --data-urlencode "to_value=$apps_ip/32" --data-urlencode service=entries \
        --data-urlencode tcp=8080,8443 --data-urlencode udp= --data-urlencode service_name= \
        --data-urlencode when=always --data-urlencode place=top --data-urlencode remark= \
        "$panel/firewall/rules/add" 2>&1)
    check "web apps: the owner lets the user connect to both apps" test "$out" == "303 $panel/firewall?done=edited"
    out=$("${admin[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $panel" \
        --data-urlencode "csrf=$csrf" --data-urlencode tab=rules "$panel/firewall/apply" 2>&1)
    check "web apps: the owner applies the firewall policy" test "$out" == "303 $panel/firewall?done=applied"
    out=$("${admin[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $panel" \
        --data-urlencode "csrf=$csrf" "${NO_CHECKS[@]}" --data-urlencode was= --data-urlencode name=plain \
        --data-urlencode "title=Plain app" --data-urlencode "target=http://$apps_ip:8080/base/" \
        --data-urlencode "users=$user" --data-urlencode groups= --data-urlencode pin= "$panel/web-apps" 2>&1)
    check "web apps: the owner adds an HTTP app" test "$out" == "303 $panel/web-apps?done=saved"
    out=$("${admin[@]}" "$panel/web-apps" 2>&1)
    check "web apps: the panel's Apps page opens in Details" contains "$out" \
        'value="details" aria-label="Details" aria-pressed="true"'
    check "web apps: where the app's row names its kind" contains "$out" '<td data-label="Kind">Web app</td>'
    out=$("${admin[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $panel" \
        --data-urlencode "csrf=$csrf" --data-urlencode view=icons "$panel/web-apps/view" 2>&1)
    check "web apps: the owner switches the Apps page to Icons" test "$out" == "303 $panel/web-apps"
    out=$("${admin[@]}" "$panel/web-apps" 2>&1)
    check "web apps: the page keeps Icons for the owner" contains "$out" \
        'value="icons" aria-label="Icons" aria-pressed="true"'
    check "web apps: where the app's tile opens its dialog" contains "$out" \
        'commandfor="edit-1-dialog" command="show-modal" aria-haspopup="dialog"'
    out=$("${admin[@]}" -H "Origin: $panel" \
        --data-urlencode "csrf=$csrf" "${NO_CHECKS[@]}" --data-urlencode was= --data-urlencode name=secure \
        --data-urlencode "title=Secure app" --data-urlencode "target=https://$apps_ip:8443/base/" \
        --data-urlencode "users=$user" --data-urlencode groups= --data-urlencode pin= "$panel/web-apps" 2>&1)
    check "web apps: an HTTPS app no public CA vouches for asks the owner to trust it" contains "$out" \
        "Trust this certificate?"
    pin=${out##*'<dt>SHA-256</dt><dd class="mono wrap-any">'}
    pin=${pin%%<*}
    digest=$(client_exec apps sh -c 'openssl x509 -in /tmp/cert.pem -outform der | sha256sum' 2>&1)
    check "web apps: the dialog shows the certificate's SHA-256" test "$pin" == "${digest%% *}"
    out=$("${admin[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $panel" \
        --data-urlencode "csrf=$csrf" "${NO_CHECKS[@]}" --data-urlencode was= --data-urlencode name=secure \
        --data-urlencode "title=Secure app" --data-urlencode "target=https://$apps_ip:8443/base/" \
        --data-urlencode "users=$user" --data-urlencode groups= --data-urlencode "pin=$pin" "$panel/web-apps" 2>&1)
    check "web apps: trusting the certificate saves the app with its pin" test "$out" == "303 $panel/web-apps?done=saved"

    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "name=$user" --data-urlencode "password=$password" "$base/login" 2>&1)
    check "web apps: the user signs in to the portal" test "$out" == "303 $base/"
    out=$("${web[@]}" "$base/" 2>&1)
    check "web apps: the portal links each app at the web apps' port" contains "$out" \
        "href=\"$apps/apps/plain/\""
    check "web apps: under its title" contains "$out" '>Plain app</span>'
    check "web apps: the portal opens on its Apps tab" contains "$out" '<h1 class="h1">Apps</h1>'
    out=$("${web[@]}" -D - "$apps/apps/plain/page?x=1" 2>&1)
    check "web apps: the session opens the HTTP app under its base" contains "$out" "path=/base/page?x=1"
    check "web apps: the request to the app names the app's own host" contains "$out" "host=$apps_ip:8080"
    check "web apps: the app gets no panel or portal cookie" contains "$out" "cookie=-"
    check "web apps: the app gets the client's address" contains "$out" \
        "x-forwarded-for=$client_ip"
    check "web apps: and the prefix" contains "$out" "x-forwarded-prefix=/apps/plain"
    check "web apps: the app's cookie stays under its prefix" contains "$out" \
        "set-cookie: sid=1; Path=/apps/plain/; Secure"
    check "web apps: the app's __Host- cookie is renamed to stay there" contains "$out" \
        "set-cookie: __Secure-ochost-app=2; Path=/apps/plain/; Secure"
    check "web apps: an app cannot clear the host's cookies" lacks "$out" "clear-site-data"
    out=$("${web[@]}" "$apps/apps/plain/again" 2>&1)
    check "web apps: the app's own cookie comes back to it" matches "$out" 'cookie=.*sid=1'
    check "web apps: its __Host- cookie under its own name" matches "$out" 'cookie=.*__Host-app=2'
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' "$apps/apps/plain/go" 2>&1)
    check "web apps: a redirect into the app stays under its prefix" test "$out" == "302 $apps/apps/plain/landed"
    out=$("${web[@]}" -H "Origin: $apps" --data-urlencode said=hello "$apps/apps/plain/form" 2>&1)
    check "web apps: a form from the app's own pages goes to it" contains "$out" "body=said=hello"
    check "web apps: with the app's own origin" contains "$out" "origin=http://$apps_ip:8080"
    out=$("${web[@]}" -o /dev/null -w '%{http_code}' -H "Origin: https://elsewhere.example" \
        --data-urlencode said=hello "$apps/apps/plain/form" 2>&1)
    check "web apps: a form from another origin is refused" test "$out" == 403
    out=$("${web[@]}" -o /dev/null -w '%{http_code}' --path-as-is "$apps/apps/plain/%2e%2e/x" 2>&1)
    check "web apps: a path that climbs out of the app is refused" test "$out" == 400
    out=$("${web[@]}" "$apps/apps/secure/" 2>&1)
    check "web apps: the pinned HTTPS app responds" contains "$out" "host=$apps_ip:8443"
    token=$(client_exec c1 awk '$6 == "__Host-ocportal" { print $7 }' /tmp/webapps-portal.jar)
    out=$(client_exec apps python3 /tmp/ws_echo.py "$SMOKE_ID-webapps" "$ip" 8448 /apps/plain/socket \
        "__Host-ocportal=$token" "$apps" 2>&1)
    check "web apps: a WebSocket switches through the proxy" contains "$out" "101 Switching Protocols"
    check "web apps: its messages pass both ways, with the app's own origin and no portal cookie" \
        contains "$out" "ping through the proxy origin=http://$apps_ip:8080 cookie=-"
    out=$(client_exec apps python3 /tmp/ws_echo.py "$SMOKE_ID-webapps" "$ip" 8448 /apps/plain/socket \
        "__Host-ocportal=$token" "https://elsewhere.example" 2>&1)
    check "web apps: a WebSocket from another origin is refused" contains "$out" "403"
    out=$("${web[@]}" -o /dev/null -w '%{http_code}' -H "Host: elsewhere.example" "$apps/apps/plain/" 2>&1)
    check "web apps: the web apps' port replies only at its own name" test "$out" == 421
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' "$apps/" 2>&1)
    check "web apps: the port's root leads to the portal" test "$out" == "303 $base/"
    out=$("${web[@]}" -o /dev/null -w '%{http_code}' "$base/apps/plain/" 2>&1)
    check "web apps: the portal's own port serves no app" test "$out" == 404
    out=$("${fresh[@]}" -o /dev/null -w '%{http_code}' "$apps/apps/plain/" 2>&1)
    check "web apps: a request without a portal session, and for no page, gets a 401" test "$out" == 401
    check "web apps: a page without a portal session leads to the portal" \
        leads_to "$base/open/plain?to=page%3Fx%3D2" "${fresh[@]}" -H "Accept: text/html" "$apps/apps/plain/page?x=2"
    out=$(continued_to "$("${fresh[@]}" "$base/open/plain?to=page%3Fx%3D2" 2>&1)")
    check "web apps: the portal's own page goes on, as a browser from another site needs" \
        test "$out" == "/open/plain/continue?to=page%3Fx%3D2"
    check "web apps: to the sign-in" leads_to "$base/login" "${fresh[@]}" "$base$out"
    check "web apps: the user signs in on the way to the app" leads_to "$base/open" "${fresh[@]}" \
        -H "Origin: $base" --data-urlencode "name=$user" --data-urlencode "password=$password" "$base/login"
    check "web apps: the sign-in goes on to the app" leads_to "$base/open/plain/continue?to=page%3Fx%3D2" \
        "${fresh[@]}" "$base/open"
    out=$(entered_at "$base/open/plain/continue?to=page%3Fx%3D2" "${fresh[@]}" 2>&1)
    check "web apps: at the very page that was opened" test "$out" == "$apps/apps/plain/page?x=2"
    check "web apps: and the app serves it" contains "$("${fresh[@]}" "$out" 2>&1)" "path=/base/page?x=2"

    out=$("${admin[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $panel" \
        --data-urlencode "csrf=$csrf" --data-urlencode id= --data-urlencode action=deny \
        --data-urlencode from=user --data-urlencode "from_value=$user" --data-urlencode to=network \
        --data-urlencode "to_value=$apps_ip/32" --data-urlencode service=entries \
        --data-urlencode tcp=8443 --data-urlencode udp= --data-urlencode service_name= \
        --data-urlencode when=always --data-urlencode place=top --data-urlencode remark= \
        "$panel/firewall/rules/add" 2>&1)
    check "web apps: the owner adds a rule refusing the HTTPS app" test "$out" == "303 $panel/firewall?done=edited"
    "${admin[@]}" -o /dev/null -H "Origin: $panel" --data-urlencode "csrf=$csrf" --data-urlencode tab=rules \
        "$panel/firewall/apply" >/dev/null 2>&1
    "${fresh[@]}" -o /dev/null -H "Origin: $base" --data-urlencode "name=$user" \
        --data-urlencode "password=$password" "$base/login" >/dev/null 2>&1
    out=$("${fresh[@]}" -w '\n%{http_code}' "$apps/apps/secure/" 2>&1)
    check "web apps: a new session cannot open the refused app, and sees why" contains "$out" \
        "Cannot connect to the web app secure: the firewall policy blocks it."
    check "web apps: as a 502" contains "$out" $'\n502'
    out=$("${fresh[@]}" "$apps/apps/plain/" 2>&1)
    check "web apps: the HTTP app still serves that session" contains "$out" "host=$apps_ip:8080"

    client_exec apps mkdir -p -m 700 /run/user/0
    "$ENGINE" exec -d "$SMOKE_ID-apps" sh -c 'XDG_RUNTIME_DIR=/run/user/0 xpra start :100 --bind=none \
        --bind-tcp=0.0.0.0:14500 --html=on --start=xterm --daemon=no --mdns=no --pulseaudio=no \
        --notifications=no --webcam=no --printing=no --dbus-launch= --systemd-run=no >/tmp/xpra.log 2>&1'
    if ! check "Linux apps: Xpra serves xterm with its HTML5 client" within 90 client_exec apps sh -c \
        'wget -qO- http://127.0.0.1:14500/ | grep -q "xpra websockets client"'; then
        client_exec apps tail -n 30 /tmp/xpra.log
        return 1
    fi
    out=$("${admin[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $panel" \
        --data-urlencode "csrf=$csrf" --data-urlencode id= --data-urlencode action=allow \
        --data-urlencode from=user --data-urlencode "from_value=$user" --data-urlencode to=network \
        --data-urlencode "to_value=$apps_ip/32" --data-urlencode service=entries \
        --data-urlencode tcp=14500 --data-urlencode udp= --data-urlencode service_name= \
        --data-urlencode when=always --data-urlencode place=top --data-urlencode remark= \
        "$panel/firewall/rules/add" 2>&1)
    check "Linux apps: the owner lets the user connect to Xpra" test "$out" == "303 $panel/firewall?done=edited"
    "${admin[@]}" -o /dev/null -H "Origin: $panel" --data-urlencode "csrf=$csrf" --data-urlencode tab=rules \
        "$panel/firewall/apply" >/dev/null 2>&1
    out=$("${admin[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $panel" \
        --data-urlencode "csrf=$csrf" "${NO_CHECKS[@]}" --data-urlencode was= --data-urlencode name=xterm \
        --data-urlencode "title=Linux terminal" --data-urlencode "target=http://$apps_ip:14500/" \
        --data-urlencode "users=$user" --data-urlencode groups= --data-urlencode pin= "$panel/web-apps" 2>&1)
    check "Linux apps: the owner lists Xpra as a web app" test "$out" == "303 $panel/web-apps?done=saved"
    "${fresh[@]}" -o /dev/null -H "Origin: $base" --data-urlencode "name=$user" \
        --data-urlencode "password=$password" "$base/login" >/dev/null 2>&1
    out=$("${fresh[@]}" "$apps/apps/xterm/" 2>&1)
    check "Linux apps: the proxy serves Xpra's HTML5 client" contains "$out" "xpra websockets client"
    token=$(client_exec c1 awk '$6 == "__Host-ocportal" { print $7 }' /tmp/webapps-fresh.jar)
    out=$(client_exec apps python3 /tmp/ws_echo.py "$SMOKE_ID-webapps" "$ip" 8448 /apps/xterm/ \
        "__Host-ocportal=$token" "$apps" binary 2>&1)
    check "Linux apps: Xpra's WebSocket switches through the proxy" contains "$out" "101 Switching Protocols"
    check "Linux apps: with the binary protocol its client requests" contains "$out" "protocol: binary"

    local fingerprint terminal_password=smoke-ssh-password-1
    check "terminals: the SSH host gets its keys and a user" client_exec apps sh -c \
        "ssh-keygen -A >/dev/null && adduser -D -s /bin/sh tester && echo 'tester:$terminal_password' | chpasswd" ||
        return 1
    "$ENGINE" exec -d "$SMOKE_ID-apps" /usr/sbin/sshd -D -e
    check "terminals: the SSH host listens" within 20 client_exec apps sh -c 'netstat -ltn | grep -q ":22 "' ||
        return 1
    fingerprint=$(client_exec apps ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256 2>&1)
    fingerprint=${fingerprint#* }
    fingerprint=${fingerprint%% *}
    printf '%s\n' \
        'import base64, json, os, socket, ssl, sys' \
        'host, address, port, path, cookie, origin, user, password = sys.argv[1:9]' \
        'context = ssl.create_default_context(cafile="/tmp/image-ca.pem")' \
        'stream = context.wrap_socket(socket.create_connection((address, int(port)), timeout=30), server_hostname=host)' \
        'key = base64.b64encode(os.urandom(16)).decode()' \
        'request = "GET %s HTTP/1.1\r\nHost: %s:%s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" % (path, host, port)' \
        'request += "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nOrigin: %s\r\nCookie: %s\r\n\r\n" % (key, origin, cookie)' \
        'stream.sendall(request.encode())' \
        'head = b""' \
        'while not head.endswith(b"\r\n\r\n"):' \
        '    byte = stream.recv(1)' \
        '    if not byte:' \
        '        break' \
        '    head += byte' \
        'status = head.split(b"\r\n")[0].decode()' \
        'print(status, flush=True)' \
        'if " 101 " not in status + " ":' \
        '    sys.exit(1)' \
        'def exactly(size):' \
        '    data = b""' \
        '    while len(data) < size:' \
        '        chunk = stream.recv(size - len(data))' \
        '        if not chunk:' \
        '            raise EOFError("the socket closed")' \
        '        data += chunk' \
        '    return data' \
        'def send(opcode, data):' \
        '    mask = os.urandom(4)' \
        '    size = bytes([128 | len(data)]) if len(data) < 126 else bytes([254]) + len(data).to_bytes(2, "big")' \
        '    stream.sendall(bytes([128 | opcode]) + size + mask + bytes(byte ^ mask[at % 4] for at, byte in enumerate(data)))' \
        'def receive():' \
        '    first, second = exactly(2)' \
        '    size = second & 127' \
        '    if size == 126:' \
        '        size = int.from_bytes(exactly(2), "big")' \
        '    elif size == 127:' \
        '        size = int.from_bytes(exactly(8), "big")' \
        '    return first & 15, exactly(size)' \
        'sign_in = {"type": "connect", "user": user, "cols": 80, "rows": 24}' \
        'if len(sys.argv) > 9:' \
        '    sign_in.update(key=open(sys.argv[9]).read(), passphrase=password)' \
        'else:' \
        '    sign_in.update(password=password)' \
        'send(1, json.dumps(sign_in).encode())' \
        'output = b""' \
        'while True:' \
        '    opcode, data = receive()' \
        '    if opcode == 8:' \
        '        sys.exit(1)' \
        '    if opcode == 2:' \
        '        output += data' \
        '        if b"42smoke" in output:' \
        '            print("output ok", flush=True)' \
        '            send(2, b"exit\n")' \
        '            output = b""' \
        '        continue' \
        '    message = json.loads(data)' \
        '    print("message", message["type"], flush=True)' \
        '    if message["type"] == "hostkey":' \
        '        print("fingerprint", message["fingerprint"], flush=True)' \
        '        send(1, b"{\"type\": \"accept\"}")' \
        '    elif message["type"] == "connected":' \
        '        send(2, b"echo $((6*7))smoke\n")' \
        '    elif message["type"] in ("failed", "closed"):' \
        '        print(message["type"], message["message"], flush=True)' \
        '        break' |
        "$ENGINE" exec -i "$SMOKE_ID-apps" sh -c 'cat > /tmp/terminal.py' || return 1
    out=$("${admin[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $panel" \
        --data-urlencode "csrf=$csrf" --data-urlencode id= --data-urlencode action=allow \
        --data-urlencode from=user --data-urlencode "from_value=$user" --data-urlencode to=network \
        --data-urlencode "to_value=$apps_ip/32" --data-urlencode service=entries \
        --data-urlencode tcp=22 --data-urlencode udp= --data-urlencode service_name= \
        --data-urlencode when=always --data-urlencode place=top --data-urlencode remark= \
        "$panel/firewall/rules/add" 2>&1)
    check "terminals: the owner lets the user connect to the SSH host" test "$out" == "303 $panel/firewall?done=edited"
    "${admin[@]}" -o /dev/null -H "Origin: $panel" --data-urlencode "csrf=$csrf" --data-urlencode tab=rules \
        "$panel/firewall/apply" >/dev/null 2>&1
    out=$("${admin[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $panel" \
        --data-urlencode "csrf=$csrf" "${NO_CHECKS[@]}" --data-urlencode was= --data-urlencode name=shell \
        --data-urlencode "title=Shell host" --data-urlencode "host=$apps_ip" --data-urlencode port= \
        --data-urlencode "users=$user" --data-urlencode groups= "$panel/web-apps/ssh" 2>&1)
    check "terminals: the owner adds an SSH host" test "$out" == "303 $panel/web-apps?done=saved"
    out=$("${web[@]}" "$base/" 2>&1)
    check "terminals: the portal lists the terminal" contains "$out" 'href="/ssh/shell/"'
    check "terminals: under its title" contains "$out" '>Shell host</span>'
    out=$("${web[@]}" -D - -o /dev/null "$base/ssh/shell/" 2>&1)
    check "terminals: the terminal's page admits style elements" contains "$out" \
        "style-src-elem 'self' 'unsafe-inline'"
    out=$(client_exec apps python3 /tmp/terminal.py "$SMOKE_ID-webapps" "$ip" 8444 /ssh/shell/socket \
        "__Host-ocportal=$token" "$base" tester "$terminal_password" 2>&1)
    check "terminals: the socket switches" contains "$out" "101 Switching Protocols"
    check "terminals: the host key is shown with its fingerprint" contains "$out" "fingerprint $fingerprint"
    check "terminals: the password signs in and the shell responds" contains "$out" "output ok"
    check "terminals: exit ends the terminal and says why" contains "$out" \
        "closed The shell exited with status 0."
    out=$(client_exec apps python3 /tmp/terminal.py "$SMOKE_ID-webapps" "$ip" 8444 /ssh/shell/socket \
        "__Host-ocportal=$token" "$base" tester "$terminal_password" 2>&1)
    check "terminals: the accepted host key is remembered" lacks "$out" "message hostkey"
    check "terminals: and the shell responds again" contains "$out" "output ok"
    check "terminals: the host's user gets a key with a passphrase" client_exec apps sh -c \
        "ssh-keygen -q -t ed25519 -N '$terminal_password' -f /tmp/terminal-key &&
            install -d -o tester -m 700 /home/tester/.ssh &&
            install -o tester -m 600 /tmp/terminal-key.pub /home/tester/.ssh/authorized_keys"
    out=$(client_exec apps python3 /tmp/terminal.py "$SMOKE_ID-webapps" "$ip" 8444 /ssh/shell/socket \
        "__Host-ocportal=$token" "$base" tester "$terminal_password" /tmp/terminal-key 2>&1)
    check "terminals: a key file signs in and the shell responds" contains "$out" "output ok"
    out=$(client_exec apps python3 /tmp/terminal.py "$SMOKE_ID-webapps" "$ip" 8444 /ssh/shell/socket \
        "__Host-ocportal=$token" "$base" tester wrong-passphrase /tmp/terminal-key 2>&1)
    check "terminals: a wrong passphrase is reported" contains "$out" "failed The key file could not be used."
    out=$(client_exec apps python3 /tmp/terminal.py "$SMOKE_ID-webapps" "$ip" 8444 /ssh/shell/socket \
        "__Host-ocportal=$token" "https://elsewhere.example" tester "$terminal_password" 2>&1)
    check "terminals: a socket from another origin is refused" contains "$out" "403"
    out=$("${admin[@]}" "$panel/audit" 2>&1)
    check "terminals: the audit log records the start" contains "$out" \
        "Opened a terminal to the SSH host shell"
    check "terminals: and the end, with the host's account" contains "$out" \
        "Closed the terminal to the SSH host shell as tester"

    local over file_password=smoke-files-password-1
    local -a first=(--fingerprint "$fingerprint")
    for name in file_host.sh file_share.py; do
        "$ENGINE" exec -i "$SMOKE_ID-apps" sh -c "cat > /tmp/$name" <"$REPO/tests/$name" || return 1
    done
    check "file shares: the apps container has a folder it offers over SFTP and SMB" \
        client_exec apps sh /tmp/file_host.sh "$file_password" || return 1
    out=$("${admin[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $panel" \
        --data-urlencode "csrf=$csrf" --data-urlencode id= --data-urlencode action=allow \
        --data-urlencode from=user --data-urlencode "from_value=$user" --data-urlencode to=network \
        --data-urlencode "to_value=$apps_ip/32" --data-urlencode service=entries \
        --data-urlencode tcp=445 --data-urlencode udp= --data-urlencode service_name= \
        --data-urlencode when=always --data-urlencode place=top --data-urlencode remark= \
        "$panel/firewall/rules/add" 2>&1)
    check "file shares: the owner lets the user connect to the SMB server" \
        test "$out" == "303 $panel/firewall?done=edited"
    "${admin[@]}" -o /dev/null -H "Origin: $panel" --data-urlencode "csrf=$csrf" --data-urlencode tab=rules \
        "$panel/firewall/apply" >/dev/null 2>&1
    for over in sftp smb; do
        # A path on the server over SFTP, and one in the share over SMB.
        folder=
        [[ $over == sftp ]] && folder=/srv/team
        out=$("${admin[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $panel" \
            --data-urlencode "csrf=$csrf" "${NO_CHECKS[@]}" --data-urlencode was= \
            --data-urlencode "name=team-$over" --data-urlencode "title=Team files over ${over^^}" \
            --data-urlencode "over=$over" --data-urlencode "host=$apps_ip" --data-urlencode port= \
            --data-urlencode share=team --data-urlencode "folder=$folder" --data-urlencode encrypt=on \
            --data-urlencode "users=$user" --data-urlencode groups= "$panel/web-apps/files" 2>&1)
        check "file shares: the owner adds one over ${over^^}" test "$out" == "303 $panel/web-apps?done=saved"
        out=$("${web[@]}" "$base/" 2>&1)
        check "file shares: the portal lists it" contains "$out" "href=\"/files/team-$over/\""
        out=$("${web[@]}" "$base/files/team-$over/" 2>&1)
        check "file shares: its page opens" contains "$out" "data-socket=\"/files/team-$over/socket\""
        [[ $over == smb ]] && first=()
        file_checks "file shares over ${over^^}" use --portal "$base" --connect "$ip" --ca /tmp/image-ca.pem \
            --share "team-$over" --over "$over" --cookie "__Host-ocportal=$token" \
            --account filer --password "$file_password" "${first[@]}"
    done
    out=$(client_exec apps python3 /tmp/ws_echo.py "$SMOKE_ID-webapps" "$ip" 8444 /files/team-smb/socket \
        "__Host-ocportal=$token" "https://elsewhere.example" 2>&1)
    check "file shares: a socket from another origin is refused" contains "$out" "403"
    out=$("${admin[@]}" "$panel/audit" 2>&1)
    check "file shares: the audit log records an upload with the host's account" matches "$out" \
        'Uploaded /[^<]*Bericht 2026\.bin \([^<]*\) to the file share team-smb as filer'
    check "file shares: and the page's end" contains "$out" "Closed the file share team-smb as filer after"

    "$ENGINE" exec -d "$SMOKE_ID-apps" sh -c \
        'Xvnc :1 -rfbport 5901 -SecurityTypes None -geometry 800x600 -depth 24 >/tmp/xvnc.log 2>&1'
    check "desktops: the VNC server listens" within 20 client_exec apps sh -c 'netstat -ltn | grep -q ":5901 "' || {
        client_exec apps cat /tmp/xvnc.log
        return 1
    }
    printf '%s\n' \
        'import base64, os, socket, ssl, struct, sys' \
        'host, address, port, path, cookie, origin = sys.argv[1:7]' \
        'context = ssl.create_default_context(cafile="/tmp/image-ca.pem")' \
        'stream = context.wrap_socket(socket.create_connection((address, int(port)), timeout=30), server_hostname=host)' \
        'key = base64.b64encode(os.urandom(16)).decode()' \
        'request = "GET %s HTTP/1.1\r\nHost: %s:%s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" % (path, host, port)' \
        'request += "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nOrigin: %s\r\nCookie: %s\r\n\r\n" % (key, origin, cookie)' \
        'stream.sendall(request.encode())' \
        'head = b""' \
        'while not head.endswith(b"\r\n\r\n"):' \
        '    byte = stream.recv(1)' \
        '    if not byte:' \
        '        break' \
        '    head += byte' \
        'status = head.split(b"\r\n")[0].decode()' \
        'print(status, flush=True)' \
        'if " 101 " not in status + " ":' \
        '    sys.exit(1)' \
        'def exactly(size):' \
        '    data = b""' \
        '    while len(data) < size:' \
        '        chunk = stream.recv(size - len(data))' \
        '        if not chunk:' \
        '            raise EOFError("the socket closed")' \
        '        data += chunk' \
        '    return data' \
        'def send(opcode, data):' \
        '    mask = os.urandom(4)' \
        '    stream.sendall(bytes([128 | opcode, 128 | len(data)]) + mask + bytes(byte ^ mask[at % 4] for at, byte in enumerate(data)))' \
        'def receive():' \
        '    first, second = exactly(2)' \
        '    size = second & 127' \
        '    if size == 126:' \
        '        size = int.from_bytes(exactly(2), "big")' \
        '    elif size == 127:' \
        '        size = int.from_bytes(exactly(8), "big")' \
        '    return first & 15, exactly(size)' \
        'def closed(data):' \
        '    print("closed", int.from_bytes(data[:2], "big"), data[2:].decode(errors="replace"), flush=True)' \
        'pending = [b""]' \
        'def read(size):' \
        '    while len(pending[0]) < size:' \
        '        opcode, data = receive()' \
        '        if opcode == 8:' \
        '            closed(data)' \
        '            sys.exit(1)' \
        '        if opcode == 2:' \
        '            pending[0] += data' \
        '    taken, pending[0] = pending[0][:size], pending[0][size:]' \
        '    return taken' \
        'print("server version", read(12).decode().strip(), flush=True)' \
        'send(2, b"RFB 003.008\n")' \
        'types = list(read(read(1)[0]))' \
        'print("security types", " ".join(map(str, types)), flush=True)' \
        'send(2, bytes([1]))' \
        'print("security result", struct.unpack(">I", read(4))[0], flush=True)' \
        'send(2, bytes([1]))' \
        'width, height = struct.unpack(">HH", read(4))' \
        'read(16)' \
        'read(struct.unpack(">I", read(4))[0])' \
        'print("desktop %dx%d" % (width, height), flush=True)' \
        'send(8, (1000).to_bytes(2, "big"))' \
        'while True:' \
        '    opcode, data = receive()' \
        '    if opcode == 8:' \
        '        closed(data)' \
        '        break' |
        "$ENGINE" exec -i "$SMOKE_ID-apps" sh -c 'cat > /tmp/viewer.py' || return 1
    out=$("${admin[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $panel" \
        --data-urlencode "csrf=$csrf" --data-urlencode id= --data-urlencode action=allow \
        --data-urlencode from=user --data-urlencode "from_value=$user" --data-urlencode to=network \
        --data-urlencode "to_value=$apps_ip/32" --data-urlencode service=entries \
        --data-urlencode tcp=5901 --data-urlencode udp= --data-urlencode service_name= \
        --data-urlencode when=always --data-urlencode place=top --data-urlencode remark= \
        "$panel/firewall/rules/add" 2>&1)
    check "desktops: the owner lets the user connect to the desktop" test "$out" == "303 $panel/firewall?done=edited"
    "${admin[@]}" -o /dev/null -H "Origin: $panel" --data-urlencode "csrf=$csrf" --data-urlencode tab=rules \
        "$panel/firewall/apply" >/dev/null 2>&1
    out=$("${admin[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $panel" \
        --data-urlencode "csrf=$csrf" "${NO_CHECKS[@]}" --data-urlencode was= --data-urlencode name=desk \
        --data-urlencode "title=Smoke desktop" --data-urlencode "host=$apps_ip" --data-urlencode port=5901 \
        --data-urlencode "users=$user" --data-urlencode groups= "$panel/web-apps/vnc" 2>&1)
    check "desktops: the owner adds a VNC desktop" test "$out" == "303 $panel/web-apps?done=saved"
    out=$("${web[@]}" "$base/" 2>&1)
    check "desktops: the portal lists the desktop" contains "$out" 'href="/vnc/desk/"'
    check "desktops: under its title" contains "$out" '>Smoke desktop</span>'
    out=$("${web[@]}" -D - -o /dev/null "$base/vnc/desk/" 2>&1)
    check "desktops: the viewer's page admits its import map by its hash" contains "$out" \
        "script-src 'self' 'sha256-"
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{content_type}' "$base/assets/novnc-1.7.0/core/rfb.js" 2>&1)
    check "desktops: noVNC's modules are served" test "$out" == "200 text/javascript; charset=utf-8"
    out=$(client_exec apps python3 /tmp/viewer.py "$SMOKE_ID-webapps" "$ip" 8444 /vnc/desk/socket \
        "__Host-ocportal=$token" "$base" 2>&1)
    check "desktops: the socket switches" contains "$out" "101 Switching Protocols"
    check "desktops: the relay passes the VNC server's greeting" contains "$out" "server version RFB 003.008"
    check "desktops: and its sign-in" contains "$out" "security result 0"
    check "desktops: and the desktop" contains "$out" "desktop 800x600"
    check "desktops: the relay closes with the viewer" contains "$out" "closed 1000"
    out=$(client_exec apps python3 /tmp/viewer.py "$SMOKE_ID-webapps" "$ip" 8444 /vnc/desk/socket \
        "__Host-ocportal=$token" "https://elsewhere.example" 2>&1)
    check "desktops: a socket from another origin is refused" contains "$out" "403"
    out=$("${admin[@]}" "$panel/audit" 2>&1)
    check "desktops: the audit log records the start" contains "$out" "Opened the VNC desktop desk"
    check "desktops: and the end" contains "$out" "Closed the VNC desktop desk after"
    # \{name}{=action} \{string}{=login}, percent-encoded.
    out=$("${admin[@]}" "$panel/audit?pattern=%5C%7Bname%7D%7B%3Daction%7D%20%5C%7Bstring%7D%7B%3Dlogin%7D" 2>&1)
    check "audit: a pattern finds the sign-ins" matches "$out" '[0-9]+ matching line'
    check "audit: and leaves out the desktop's entries" lacks "$out" "Opened the VNC desktop desk"
    out=$("${admin[@]}" "$panel/audit?pattern=%5CI%7Bin%3A" 2>&1)
    check "audit: a pattern that cannot be read says why" contains "$out" "The pattern could not be read"

    "$ENGINE" exec -d "$SMOKE_ID-apps" sh -c 'xrdp --nodaemon >/tmp/xrdp.log 2>&1'
    check "RDP desktops: the RDP server listens" within 20 client_exec apps sh -c 'netstat -ltn | grep -q ":3389 "' || {
        client_exec apps cat /tmp/xrdp.log
        return 1
    }
    printf '%s\n' \
        'import base64, hashlib, os, socket, ssl, sys' \
        'host, address, port, path, cookie, origin = sys.argv[1:7]' \
        'def tlv(tag, content):' \
        '    size = len(content)' \
        '    if size < 128:' \
        '        return bytes([tag, size]) + content' \
        '    raw = size.to_bytes((size.bit_length() + 7) // 8, "big")' \
        '    return bytes([tag, 128 | len(raw)]) + raw + content' \
        'def parse(data):' \
        '    items, at = [], 0' \
        '    while at < len(data):' \
        '        tag, size = data[at], data[at + 1]' \
        '        at += 2' \
        '        if size & 128:' \
        '            count = size & 127' \
        '            size = int.from_bytes(data[at:at + count], "big")' \
        '            at += count' \
        '        items.append((tag, data[at:at + size]))' \
        '        at += size' \
        '    return items' \
        'confirm_request = bytes([3, 0, 0, 19, 14, 224, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0])' \
        'request = tlv(0x30, tlv(0xA0, tlv(0x02, (3390).to_bytes(2, "big"))) + tlv(0xA2, tlv(0x0C, host.encode()))' \
        '    + tlv(0xA3, tlv(0x0C, b"portal")) + tlv(0xA6, tlv(0x04, confirm_request)))' \
        'context = ssl.create_default_context(cafile="/tmp/image-ca.pem")' \
        'stream = context.wrap_socket(socket.create_connection((address, int(port)), timeout=30), server_hostname=host)' \
        'key = base64.b64encode(os.urandom(16)).decode()' \
        'upgrade = "GET %s HTTP/1.1\r\nHost: %s:%s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" % (path, host, port)' \
        'upgrade += "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nOrigin: %s\r\nCookie: %s\r\n\r\n" % (key, origin, cookie)' \
        'stream.sendall(upgrade.encode())' \
        'head = b""' \
        'while not head.endswith(b"\r\n\r\n"):' \
        '    byte = stream.recv(1)' \
        '    if not byte:' \
        '        break' \
        '    head += byte' \
        'status = head.split(b"\r\n")[0].decode()' \
        'print(status, flush=True)' \
        'if " 101 " not in status + " ":' \
        '    sys.exit(1)' \
        'def exactly(count):' \
        '    data = b""' \
        '    while len(data) < count:' \
        '        part = stream.recv(count - len(data))' \
        '        if not part:' \
        '            sys.exit("the socket closed early")' \
        '        data += part' \
        '    return data' \
        'mask = os.urandom(4)' \
        'size = len(request)' \
        'frame = bytes([130]) + (bytes([128 | size]) if size < 126 else bytes([254]) + size.to_bytes(2, "big"))' \
        'stream.sendall(frame + mask + bytes(byte ^ mask[at % 4] for at, byte in enumerate(request)))' \
        'first, second = exactly(2)' \
        'size = second & 127' \
        'if size == 126:' \
        '    size = int.from_bytes(exactly(2), "big")' \
        'elif size == 127:' \
        '    size = int.from_bytes(exactly(8), "big")' \
        'payload = exactly(size)' \
        'if first & 15 == 8:' \
        '    print("closed %d" % int.from_bytes(payload[:2], "big"), flush=True)' \
        '    sys.exit(1)' \
        'fields = dict(parse(parse(payload)[0][1]))' \
        'if 0xA1 in fields:' \
        '    error = dict(parse(parse(fields[0xA1])[0][1]))' \
        '    print("error 0x%04x" % int.from_bytes(parse(error[0xA0])[0][1], "big"), flush=True)' \
        '    sys.exit(1)' \
        'confirm = parse(fields[0xA6])[0][1]' \
        'if confirm[11:12] == b"\x02":' \
        '    print("protocol %d" % int.from_bytes(confirm[15:19], "little"), flush=True)' \
        'chain = [content for _, content in parse(parse(fields[0xA7])[0][1])]' \
        'print("certificates %d" % len(chain), flush=True)' \
        'print("sha256 " + base64.b64encode(hashlib.sha256(chain[0]).digest()).decode(), flush=True)' |
        "$ENGINE" exec -i "$SMOKE_ID-apps" sh -c 'cat > /tmp/rdcleanpath.py' || return 1
    out=$("${admin[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $panel" \
        --data-urlencode "csrf=$csrf" --data-urlencode id= --data-urlencode action=allow \
        --data-urlencode from=user --data-urlencode "from_value=$user" --data-urlencode to=network \
        --data-urlencode "to_value=$apps_ip/32" --data-urlencode service=entries \
        --data-urlencode tcp=3389 --data-urlencode udp= --data-urlencode service_name= \
        --data-urlencode when=always --data-urlencode place=top --data-urlencode remark= \
        "$panel/firewall/rules/add" 2>&1)
    check "RDP desktops: the owner lets the user connect to the desktop" test "$out" == "303 $panel/firewall?done=edited"
    "${admin[@]}" -o /dev/null -H "Origin: $panel" --data-urlencode "csrf=$csrf" --data-urlencode tab=rules \
        "$panel/firewall/apply" >/dev/null 2>&1
    out=$("${admin[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $panel" \
        --data-urlencode "csrf=$csrf" "${NO_CHECKS[@]}" --data-urlencode was= --data-urlencode name=lab \
        --data-urlencode "title=Smoke RDP desktop" --data-urlencode "host=$apps_ip" --data-urlencode port=3389 \
        --data-urlencode "users=$user" --data-urlencode groups= "$panel/web-apps/rdp" 2>&1)
    check "RDP desktops: the owner adds an RDP desktop" test "$out" == "303 $panel/web-apps?done=saved"
    out=$("${web[@]}" "$base/" 2>&1)
    check "RDP desktops: the portal lists the desktop" contains "$out" 'href="/rdp/lab/"'
    check "RDP desktops: under its title" contains "$out" '>Smoke RDP desktop</span>'
    local rdp_fingerprint rdp_certificate
    rdp_fingerprint=$(client_exec apps openssl x509 -in /etc/xrdp/cert.pem -noout -fingerprint -sha256 2>&1)
    rdp_fingerprint=${rdp_fingerprint#*=}
    rdp_certificate=$(client_exec apps sh -c \
        'openssl x509 -in /etc/xrdp/cert.pem -outform der | openssl dgst -sha256 -binary | openssl base64 -A' 2>&1)
    out=$("${web[@]}" -D - "$base/rdp/lab/" 2>&1)
    check "RDP desktops: the viewer's page admits WebAssembly and its import map by its hash" contains "$out" \
        "script-src 'self' 'wasm-unsafe-eval' 'sha256-"
    check "RDP desktops: the page shows the desktop's certificate" contains "$out" "$rdp_fingerprint"
    check "RDP desktops: marked new" contains "$out" ">New</span>"
    check "RDP desktops: the page opens the whole desktop" contains "$out" 'data-program=""'
    check "RDP desktops: in ocpanel's client, its WebAssembly linked with its integrity" contains "$out" \
        'data-wasm-integrity="sha384-'
    check "RDP desktops: the page connects to the portal alone" contains "$out" "connect-src 'self';"
    out=$(client_exec apps python3 /tmp/rdcleanpath.py "$SMOKE_ID-webapps" "$ip" 8444 /rdp/lab/socket \
        "__Host-ocportal=$token" "$base" 2>&1)
    check "RDP desktops: the socket waits for the user to accept the certificate" contains "$out" " 403 "
    out=$("${web[@]}" -o /dev/null -w '%{http_code}' -H "Origin: $base" \
        --data-urlencode "certificate=sha256 $rdp_certificate" "$base/rdp/lab/trust" 2>&1)
    check "RDP desktops: the user accepts the certificate" test "$out" == 204
    out=$(client_exec apps python3 /tmp/rdcleanpath.py "$SMOKE_ID-webapps" "$ip" 8444 /rdp/lab/socket \
        "__Host-ocportal=$token" "$base" 2>&1)
    check "RDP desktops: the socket switches" contains "$out" "101 Switching Protocols"
    check "RDP desktops: the gateway agrees TLS with the desktop" contains "$out" "protocol 1"
    check "RDP desktops: and passes on the desktop's certificate" contains "$out" "sha256 $rdp_certificate"
    out=$(client_exec apps python3 /tmp/rdcleanpath.py "$SMOKE_ID-webapps" "$ip" 8444 /rdp/lab/socket \
        "__Host-ocportal=$token" "https://elsewhere.example" 2>&1)
    check "RDP desktops: a socket from another origin is refused" contains "$out" " 403 "
    out=$("${admin[@]}" "$panel/audit" 2>&1)
    check "RDP desktops: the audit log records the accepted certificate" contains "$out" \
        "Accepted the certificate $rdp_fingerprint of the RDP desktop lab"
    check "RDP desktops: the start" contains "$out" "Opened the RDP desktop lab"
    check "RDP desktops: and the end" contains "$out" "Closed the RDP desktop lab after"

    out=$("${admin[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $panel" \
        --data-urlencode "csrf=$csrf" "${NO_CHECKS[@]}" --data-urlencode was= --data-urlencode name=term \
        --data-urlencode "title=Smoke remote app" --data-urlencode "host=$apps_ip" --data-urlencode port=3389 \
        --data-urlencode "users=$user" --data-urlencode groups= --data-urlencode program=xterm \
        "$panel/web-apps/rdp" 2>&1)
    check "remote apps: the owner adds an RDP entry that names a program" \
        test "$out" == "303 $panel/web-apps?done=saved"
    out=$("${web[@]}" "$base/" 2>&1)
    check "remote apps: the portal lists it under Remote apps" contains "$out" '>Remote apps</h2>'
    check "remote apps: at its RDP path" contains "$out" 'href="/rdp/term/"'
    out=$("${web[@]}" "$base/rdp/term/" 2>&1)
    check "remote apps: its page names the program" contains "$out" 'data-program="xterm"'
    check "remote apps: and links the client's WebAssembly with its integrity" contains "$out" \
        'data-wasm-integrity="sha384-'
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{content_type}' "$base/assets/remoteapp/remoteapp.js" 2>&1)
    check "remote apps: the client's module is served" test "$out" == "200 text/javascript; charset=utf-8"
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{content_type}' \
        "$base/assets/remoteapp/remoteapp_bg.wasm" 2>&1)
    check "remote apps: and its WebAssembly" test "$out" == "200 application/wasm"
    out=$("${web[@]}" -o /dev/null -w '%{http_code}' -H "Origin: $base" \
        --data-urlencode "certificate=sha256 $rdp_certificate" "$base/rdp/term/trust" 2>&1)
    check "remote apps: the user accepts the host's certificate" test "$out" == 204
    out=$(client_exec apps python3 /tmp/rdcleanpath.py "$SMOKE_ID-webapps" "$ip" 8444 /rdp/term/socket \
        "__Host-ocportal=$token" "$base" 2>&1)
    check "remote apps: the gateway agrees TLS with the host" contains "$out" "protocol 1"
    out=$("${admin[@]}" "$panel/audit" 2>&1)
    check "remote apps: the audit log names the remote app and its program" contains "$out" \
        "Opened the remote app term (xterm on $apps_ip)"

    local name wiki=https://wiki.example.test:8448 plain=https://plain.apps.example.test:8448
    local -a named=("${web[@]}" --resolve "wiki.example.test:8448:$ip"
        --resolve "plain.apps.example.test:8448:$ip" --resolve "nobody.example.test:8448:$ip")
    for name in wiki given; do
        check "app host names: the owner adds an app at $name.example.test" \
            leads_to "$panel/web-apps?done=saved" "${admin[@]}" -H "Origin: $panel" \
            --data-urlencode "csrf=$csrf" "${NO_CHECKS[@]}" --data-urlencode was= --data-urlencode "name=$name" \
            --data-urlencode "title=App $name" --data-urlencode "target=http://$apps_ip:8080/base/" \
            --data-urlencode "host=$name.example.test" --data-urlencode "users=$user" \
            --data-urlencode groups= --data-urlencode pin= "$panel/web-apps"
    done
    check "app host names: a client that trusts the image's CA trusts the certificate the name gets" \
        within 20 "${named[@]}" -o /dev/null "$wiki/"
    check "app host names: the certificate is for that name" contains \
        "$(apps_certificate "$ip" wiki.example.test 2>&1)" "DNS:wiki.example.test"
    check "app host names: the certificates and their key are root's alone" test \
        "$(server_exec webapps stat -c '%a %U' /config/panel/tls/apps.pem 2>&1)" == "600 root"
    check "app host names: a name the admin's own certificate covers is served with that one" contains \
        "$(apps_certificate "$ip" given.example.test 2>&1)" "subject=CN=Admin web apps"
    check "app host names: the Apps page misses no certificate" lacks \
        "$("${admin[@]}" "$panel/web-apps" 2>&1)" "No certificate covers"
    check "app host names: the portal links the app through a page of its own" contains \
        "$("${named[@]}" "$base/" 2>&1)" 'href="/open/wiki"'
    check "app host names: a page opened at the name leads to the portal first" \
        leads_to "$base/open/wiki?to=%2Fother%3Fx%3D1" "${named[@]}" -H "Accept: text/html" "$wiki/other?x=1"
    out=$(entered_at "$base/open/wiki?to=%2Fother%3Fx%3D1" "${named[@]}" 2>&1)
    check "app host names: the portal goes on to that very page" test "$out" == "$wiki/other?x=1"
    out=$("${named[@]}" -D - "$wiki/other?x=1" 2>&1)
    check "app host names: the app serves a path outside its address" contains "$out" "path=/other?x=1"
    check "app host names: its request names the app's own host" contains "$out" "host=$apps_ip:8080"
    check "app host names: and the name the browser used" contains "$out" "x-forwarded-host=wiki.example.test:8448"
    check "app host names: and no prefix" contains "$out" "x-forwarded-prefix=-"
    check "app host names: the app gets no cookie of ocpanel's" contains "$out" "cookie=-"
    check "app host names: its own cookie keeps its name and path" contains "$out" \
        "set-cookie: __Host-app=2; Path=/; Secure"
    token=$(client_exec c1 awk '$1 ~ /wiki\.example\.test$/ && $6 == "__Host-ocapp" { print $7 }' \
        /tmp/webapps-portal.jar)
    out=$(client_exec apps python3 /tmp/ws_echo.py wiki.example.test "$ip" 8448 /socket \
        "__Host-ocapp=$token" "$wiki" 2>&1)
    check "app host names: a WebSocket passes, with the app's own origin and without the sign-in" \
        contains "$out" "ping through the proxy origin=http://$apps_ip:8080 cookie=-"
    out=$("${named[@]}" -k -w '\n%{http_code}' "https://nobody.example.test:8448/" 2>&1)
    check "app host names: a name no app has is refused" contains "$out" \
        "No web app opens at this address. Open your apps from the portal at $base."
    check "app host names: as a 421" contains "$out" $'\n421'
    check "app host names: the audit log records the opening" contains "$("${admin[@]}" "$panel/audit" 2>&1)" \
        "Opened the web app wiki (http://$apps_ip:8080/base/) at $apps_ip"

    check "app host names: the owner sets a domain for every app" \
        leads_to "$panel/settings/user-portal?done=saved" "${admin[@]}" -H "Origin: $panel" \
        --data-urlencode "csrf=$csrf" --data-urlencode tab=user-portal \
        --data-urlencode PORTAL_APPS_DOMAIN=apps.example.test "$panel/settings"
    check "app host names: a client that trusts the image's CA trusts an app under the domain" \
        within 20 "${named[@]}" -o /dev/null "$plain/"
    check "app host names: by one certificate for the whole domain" contains \
        "$(apps_certificate "$ip" plain.apps.example.test 2>&1)" "DNS:*.apps.example.test"
    check "app host names: the app's path leads to its name" within 40 leads_to "$plain/base/again" \
        "${named[@]}" -H "Accept: text/html" "$apps/apps/plain/again"
    out=$(entered_at "$base/open/plain" "${named[@]}" 2>&1)
    check "app host names: where the portal opens it" test "$out" == "$plain/base/"
    check "app host names: and the app serves it" contains "$("${named[@]}" "$out" 2>&1)" "path=/base/"

    out=$("${web[@]}" "$base/" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    "${web[@]}" -o /dev/null -H "Origin: $base" --data-urlencode "csrf=$csrf" "$base/logout" >/dev/null 2>&1
    check "web apps: signed out of the portal, an app's page leads to the portal" \
        leads_to "$base/open/plain" "${web[@]}" -H "Accept: text/html" "$apps/apps/plain/"
    out=$("${named[@]}" -o /dev/null -w '%{http_code}' "$wiki/other" 2>&1)
    check "app host names: signing out of the portal ends the app at its name too" test "$out" == 401
    stop_server webapps
    "$ENGINE" rm -f "$SMOKE_ID-apps" >/dev/null 2>&1
}

# grows <client> <file> passes when the client's file gets larger within 4 s,
# and else prints its size.
grows() {
    local before after
    before=$(client_exec "$1" stat -c %s "$2" 2>&1)
    sleep 4
    after=$(client_exec "$1" stat -c %s "$2" 2>&1)
    [[ $before != "$after" ]] && return 0
    printf '%s stays at %s\n' "$2" "$after"
    return 1
}

# start_held_app <label> starts a container named held with held_app.py on its
# port 8080. The label begins the names of its checks.
start_held_app() {
    "$ENGINE" run -d --name "$SMOKE_ID-held" --network "$SMOKE_NET" "$CLIENT_IMAGE" "${STAY_UP[@]}" \
        >/dev/null || return 1
    check "$1: Python for the stand-in app is installed" \
        add_packages held python3 || return 1
    "$ENGINE" exec -i "$SMOKE_ID-held" sh -c 'cat > /tmp/held_app.py' <"$REPO/tests/held_app.py" || return 1
    "$ENGINE" exec -d "$SMOKE_ID-held" sh -c 'python3 /tmp/held_app.py serve 8080 >/tmp/app.log 2>&1'
    check "$1: the stand-in app listens" within 20 client_exec held sh -c 'netstat -ltn | grep -q ":8080 "'
}

# The extra checks of web apps, and what ends on a day: a web app a user may
# open until today, and a firewall rule whose last day is today. Midnight on
# the server comes a few minutes after it starts. After it the app is gone from
# the portal and its open WebSocket ends, and so does the connection the rule
# let through, while the one another rule allows goes on. By then the code of
# the sign-in is too old for the app that needs a recent one, so the portal
# asks for another. An app outside its hours says when it opens.
smoke_app_checks() {
    local out ip app_ip client_ip csrf token code port now midnight east sign=- zone today open_day
    local vpn_user=smoke-checks-vpn password=smoke-checks-admin-password-1
    local base=https://$SMOKE_ID-checks:8443 portal=https://$SMOKE_ID-checks:8444
    local apps=https://$SMOKE_ID-checks:8448
    local secret=3132333435363738393031323334353637383930
    local vpn_secret=3039383736353433323130393837363534333231
    start_held_app "app checks" || return 1
    for port in 9000 9001; do
        "$ENGINE" exec -d "$SMOKE_ID-held" sh -c "nc -l -p $port >/tmp/$port"
    done
    app_ip=$(server_ip held)
    client_ip=$(server_ip c1)
    # The first full minute at least 150 s from now is midnight in the
    # server's time zone, which is some minutes east of UTC, or west below 0.
    now=$(date +%s)
    midnight=$(((now + 209) / 60 * 60))
    east=$((1440 - midnight / 60 % 1440))
    ((east > 720)) && east=$((east - 1440))
    ((east < 0)) && sign=+
    zone=$(printf '<smoke>%s%02d:%02d' "$sign" "$((${east#-} / 60))" "$((${east#-} % 60))")
    today=$(date -u -d "@$((midnight - 60 + east * 60))" +%F)
    open_day=$(LC_ALL=C date -u -d "@$((midnight + east * 60 + 3 * 86400))" +%A)

    mkdir -p "$T/seed"
    rm -f -- "$T/seed/"*
    printf 'HOTP/T30 %s - %s\n' "$SMOKE_USER" "$secret" "$vpn_user" "$vpn_secret" >"$T/seed/users.oath"
    seed_volume checks
    start_server checks PANEL_ENABLED=true PANEL_PORTAL_ENABLED=true "PANEL_LAN_NETWORKS=$client_ip/32" "TZ=$zone"
    check "app checks: server starts with the portal" wait_ready checks || return 1
    check "app checks: the web apps' port serves" within 30 logged checks \
        "serving the portal's web apps on port 8448" || return 1
    check "app checks: a user of the portal is added" add_user checks
    check "app checks: a user of the VPN is added" add_named_user checks "$vpn_user"
    check "app checks: the owner signs in" panel_sign_in checks c1 "$password" || return 1
    ip=$(server_ip checks)
    server_exec checks cat /config/certs/ca.pem | "$ENGINE" exec -i "$SMOKE_ID-held" sh -c 'cat > /tmp/image-ca.pem'
    local -a web=(client_exec c1 curl -sS -m 20 --cacert /tmp/checks-ca.pem
        --resolve "$SMOKE_ID-checks:8443:$ip" -b /tmp/checks.jar -c /tmp/checks.jar)
    local -a visitor=(client_exec c1 curl -sS -m 20 --cacert /tmp/checks-ca.pem
        --resolve "$SMOKE_ID-checks:8444:$ip" --resolve "$SMOKE_ID-checks:8448:$ip"
        -b /tmp/checks-portal.jar -c /tmp/checks-portal.jar)
    client_exec c1 cp /dev/null /tmp/checks-portal.jar
    out=$("${web[@]}" "$base/web-apps" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}

    # The starting policy has rules 1 and 2. Rule 3 is for the apps, 4 for the
    # connection that goes on, and 5 ends today.
    out=$(sites_post /firewall/rules/change id=2 change=remove)
    check "app checks: the owner removes the rule that allows everything" \
        test "$out" == "303 $base/firewall?done=edited"
    out=$(sites_post /firewall/rules/add action=allow from=user "from_value=$SMOKE_USER" to=network \
        "to_value=$app_ip/32" service=entries tcp=8080 when=always place=top)
    check "app checks: the owner lets the portal's user connect to the apps" \
        test "$out" == "303 $base/firewall?done=edited"
    out=$(sites_post /firewall/rules/add action=allow from=user "from_value=$vpn_user" to=network \
        "to_value=$app_ip/32" service=entries tcp=9001 when=always place=top)
    check "app checks: and the VPN's user to one port" test "$out" == "303 $base/firewall?done=edited"
    out=$(sites_post /firewall/rules/add action=allow from=user "from_value=$vpn_user" to=network \
        "to_value=$app_ip/32" service=entries tcp=8080,9000 when=always "last_day=$today" place=top)
    check "app checks: and to two more until today" test "$out" == "303 $base/firewall?done=edited"
    out=$(sites_post /firewall/apply)
    check "app checks: the owner applies the rules" test "$out" == "303 $base/firewall?done=applied"

    local -a app=(was= "target=http://$app_ip:8080/" "users=$SMOKE_USER" groups= pin= device=none)
    out=$(sites_post /web-apps "${app[@]}" name=ending "title=Ending app" confirm=none when=always \
        "user_last_day:$SMOKE_USER=$today")
    check "app checks: the owner adds a web app the user may open until today" \
        test "$out" == "303 $base/web-apps?done=saved"
    out=$(sites_post /web-apps "${app[@]}" name=coded "title=Coded app" confirm=confirm confirm_minutes=1 \
        when=always)
    check "app checks: one that needs a passkey or code of the last minute" \
        test "$out" == "303 $base/web-apps?done=saved"
    out=$(sites_post /web-apps "${app[@]}" name=closed "title=Closed app" confirm=none when=scheduled \
        "day=$open_day" start=09:00 end=10:00)
    check "app checks: and one that opens on another day" test "$out" == "303 $base/web-apps?done=saved"

    "${visitor[@]}" -o /dev/null -H "Origin: $portal" --data-urlencode "name=$SMOKE_USER" \
        --data-urlencode "password=$SMOKE_PASS" "$portal/login" >/dev/null 2>&1
    code=$(client_exec c1 oathtool --totp "$secret")
    out=$("${visitor[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $portal" \
        --data-urlencode "code=$code" "$portal/code" 2>&1)
    check "app checks: the user signs in to the portal with a code" test "$out" == "303 $portal/"
    out=$("${visitor[@]}" "$portal/" 2>&1)
    check "app checks: the portal lists the app that ends today" contains "$out" '>Ending app</span>'
    check "app checks: and marks the one outside its hours" contains "$out" '<span class="hint">Closed now</span>'
    out=$("${visitor[@]}" "$apps/apps/closed/" 2>&1)
    check "app checks: which says when it opens" contains "$out" \
        "Cannot connect to the web app closed: it opens $open_day from 09:00 until 10:00 (server time, now "
    out=$("${visitor[@]}" "$apps/apps/coded/" 2>&1)
    check "app checks: the sign-in's code opens the app that needs one" contains "$out" "path=/"
    out=$("${visitor[@]}" "$apps/apps/ending/" 2>&1)
    check "app checks: the app that ends today opens" contains "$out" "path=/"
    token=$(client_exec c1 awk '$6 == "__Host-ocportal" { print $7 }' /tmp/checks-portal.jar)
    "$ENGINE" exec -d "$SMOKE_ID-held" sh -c "python3 /tmp/held_app.py hold --url '$apps/apps/ending/socket' \
        --address '$ip' --cookie '__Host-ocportal=$token' --ca /tmp/image-ca.pem >/tmp/hold.log 2>&1"
    check "app checks: and so does a WebSocket of it" within 20 \
        client_exec held grep -q '101 Switching Protocols' /tmp/hold.log

    if out=$(connect c1 checks "" "$vpn_secret" "$vpn_user"); then
        pass "app checks: the VPN's user connects"
    else
        fail "app checks: the VPN's user connects" "$out"
        return 1
    fi
    client_exec c1 ip route replace "$app_ip/32" dev tun0
    check "app checks: the rule that ends today opens a port through the VPN" \
        client_exec c1 curl -sS -m 10 -o /dev/null "http://$app_ip:8080/"
    for port in 9000 9001; do
        "$ENGINE" exec -d "$SMOKE_ID-c1" timeout 900 sh -c \
            "while :; do echo tick; sleep 1; done | nc $app_ip $port"
    done
    check "app checks: data goes through a connection of that rule" within 10 grows held /tmp/9000
    check "app checks: and through one of the other rule" within 10 grows held /tmp/9001
    check "app checks: all of that was before midnight on the server" test "$(date +%s)" -lt "$midnight"

    note "app checks: midnight on the server is in $((midnight - $(date +%s))) s"
    while (($(date +%s) < midnight)); do
        sleep 1
    done
    check "app checks: the end of the rule ends the connection it let through" within 30 \
        logged checks "that rule 5 let through until its last day"
    check_fails "app checks: no more data goes through it" grows held /tmp/9000
    check "app checks: while the other rule's connection goes on" grows held /tmp/9001
    check_fails "app checks: the ended rule opens its port no more" \
        client_exec c1 curl -sS -m 5 -o /dev/null "http://$app_ip:8080/"
    out=$("${web[@]}" "$base/firewall" 2>&1)
    check "app checks: the Firewall page marks the rule as ended" contains "$out" \
        '<span class="pill pill-mute">Ended</span>'
    check "app checks: the app's open WebSocket ends" within 45 client_exec held grep -q ended /tmp/hold.log
    out=$("${visitor[@]}" "$portal/" 2>&1)
    check "app checks: the app is gone from the portal" lacks "$out" '>Ending app</span>'
    out=$("${visitor[@]}" -o /dev/null -w '%{http_code}' "$apps/apps/ending/" 2>&1)
    check "app checks: and opens no more" test "$out" == 404
    check "app checks: the audit log names the access that ended" within 70 logged checks \
        "the user $SMOKE_USER's access to the web app ending has ended: its last day was $today"

    check "app checks: more than a minute after its last use, the other app needs a code again" leads_to \
        "$portal/confirm?to=%2Fapps%2Fcoded%2F" "${visitor[@]}" -H "Accept: text/html" "$apps/apps/coded/"
    out=$("${visitor[@]}" "$portal/confirm?to=%2Fapps%2Fcoded%2F" 2>&1)
    check "app checks: the portal asks for it" contains "$out" "Confirm it is you to open this app."
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${visitor[@]}" -H "Origin: $portal" --data-urlencode "csrf=$csrf" --data-urlencode to=/apps/coded/ \
        --data-urlencode code=000000 "$portal/confirm" 2>&1)
    check "app checks: a wrong code is refused" contains "$out" "That code did not match."
    code=$(client_exec c1 oathtool --totp "$secret")
    out=$("${visitor[@]}" -H "Origin: $portal" --data-urlencode "csrf=$csrf" --data-urlencode to=/apps/coded/ \
        --data-urlencode "code=$code" "$portal/confirm" 2>&1)
    check "app checks: the right one leads to the app" test "$(continued_to "$out")" == "$apps/apps/coded/"
    out=$("${visitor[@]}" "$apps/apps/coded/" 2>&1)
    check "app checks: which opens" contains "$out" "path=/"
    disconnect c1 >/dev/null 2>&1
    stop_server checks
    "$ENGINE" rm -f "$SMOKE_ID-held" >/dev/null 2>&1
}

# issue_device_certs <client> <name>=<device ID>... makes a root CA in the
# client and a CA below it, /tmp/devices-cert.pem, which issues a certificate
# for each device: /tmp/<name>-cert.pem, with its key /tmp/<name>-key.pem.
issue_device_certs() {
    local client=$1
    shift
    client_exec "$client" sh -euc '
        cd /tmp
        new="-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes"
        printf "basicConstraints=critical,CA:true\nkeyUsage=critical,keyCertSign\n" >ca.ext
        printf "extendedKeyUsage=clientAuth\n" >device.ext
        issue() {
            openssl req $new -subj "/CN=$2" -keyout "$1-key.pem" -out "$1.csr"
            openssl x509 -req -in "$1.csr" -CA "$3-cert.pem" -CAkey "$3-key.pem" -days 2 \
                -extfile "$4" -out "$1-cert.pem"
        }
        openssl req -x509 $new -days 2 -subj "/CN=Smoke root" -keyout root-key.pem -out root-cert.pem
        issue devices "Smoke devices" root ca.ext
        for device in "$@"; do issue "${device%%=*}" "${device#*=}" devices device.ext; done' sh "$@"
}

# The device check, for a group and for a web app. The names of Microsoft's
# services lead back into the server, where nothing listens, so each lookup
# fails at once and the last result decides while it is at most 24 hours old.
# The volume has the files of a server whose lookups worked before: the
# results, the group staff and a web app, both in need of a compliant device.
# No other group can begin to need one now. The owner sets the CA that issues
# the devices' certificates, without the root above it. Members of staff then
# connect only from a compliant device, and other users from any. The result
# for c2's device passes the 24 hours while c2 is connected, which ends its
# session. The web app opens once the browser on c1 has been at the page inside
# the VPN that finds its device out. The portal admits c1's own address and none
# of the VPN's, and c1 has a split tunnel, whose routes do not name the server:
# that page opens, and nothing else of the portal does. The app closes when c1
# disconnects.
smoke_device_check() {
    local out ip app_ip client_ip csrf asked link token now part
    local laptop=0b2f4f0e-8a5e-4a37-9d1c-2f6f6f0f7a11 phone=7c1d9e52-3f06-4b8a-a1e4-5d2c8f90b633
    local tablet=e5a80c37-91bd-4f2e-8c65-0a7b3d14f9c8 user=smoke-staff colleague=smoke-colleague
    local password=smoke-device-admin-password-1 to=%2Fapps%2Fneeds%2F
    local base=https://$SMOKE_ID-device:8443 portal=https://$SMOKE_ID-device:8444
    local apps=https://$SMOKE_ID-device:8448
    start_held_app "device check" || return 1
    app_ip=$(server_ip held)
    client_ip=$(server_ip c1)
    check "device check: a CA below a root issues the devices' certificates" \
        issue_device_certs c1 "laptop=$laptop" "phone=$phone" "tablet=$tablet" || return 1
    for part in cert key; do
        client_exec c1 cat "/tmp/tablet-$part.pem" |
            "$ENGINE" exec -i "$SMOKE_ID-c2" sh -c "cat > '/tmp/tablet-$part.pem'"
    done

    local -a flags=("${SERVER_FLAGS[@]}" --add-host login.microsoftonline.com:127.0.0.1
        --add-host graph.microsoft.com:127.0.0.1)
    local -a SERVER_FLAGS=("${flags[@]}")
    now=$(date +%s)
    out=$(printf '%s"%s":{"found":{"at":%s,"standing":{"state":"%s"},"name":"%s","system":""}}' \
        '{' "$laptop" "$now" compliant SMOKE-LAPTOP , "$phone" "$now" not_compliant SMOKE-PHONE \
        , "$tablet" "$((now - 86400 + 120))" compliant SMOKE-TABLET)
    "$ENGINE" volume create "$SMOKE_ID-device-config" >/dev/null
    "$ENGINE" run --rm -v "$SMOKE_ID-device-config:/config" "$CLIENT_IMAGE" sh -euc '
        umask 077
        mkdir /config/panel
        cd /config/panel
        printf "%s\n" "$1" >device-results.json
        printf "%s\n" "{\"groups\":[\"staff\"]}" >device-check.json
        printf "{\"needs\":{\"title\":\"Office app\",\"target\":\"http://%s:8080/\"," "$2" >web-apps.json
        printf "%s\n" "\"groups\":[\"staff\"],\"checks\":{\"device\":true}}}" >>web-apps.json' \
        sh "$out}" "$app_ip" || return 1
    start_server device PANEL_ENABLED=true PANEL_PORTAL_ENABLED=true "PANEL_LAN_NETWORKS=$client_ip/32" \
        "PANEL_PORTAL_NETWORKS=$client_ip/32,$app_ip/32" TUNNEL_MODE=split-include \
        TUNNEL_ROUTES=10.99.0.0/16 DEVICE_CHECK_TENANT=example.com \
        DEVICE_CHECK_CLIENT_ID=3d6f0b1c-52a7-4e98-b0c4-8f1e7a925d60 \
        DEVICE_CHECK_CLIENT_SECRET=smoke-device-secret DEVICE_CHECK_MINUTES=1
    check "device check: server starts with the portal" wait_ready device || return 1
    check "device check: the web apps' port serves" within 30 logged device \
        "serving the portal's web apps on port 8448" || return 1
    check "device check: a member of staff is added" add_named_user device "$user" staff
    check "device check: and another" add_named_user device "$colleague" staff
    check "device check: and a user in no group" add_user device
    check "device check: the owner signs in" panel_sign_in device c1 "$password" || return 1
    ip=$(server_ip device)
    server_exec device cat /config/certs/ca.pem | "$ENGINE" exec -i "$SMOKE_ID-held" sh -c 'cat > /tmp/image-ca.pem'
    local -a web=(client_exec c1 curl -sS -m 20 --cacert /tmp/device-ca.pem
        --resolve "$SMOKE_ID-device:8443:$ip" -b /tmp/device.jar -c /tmp/device.jar)
    local -a visitor=(client_exec c1 curl -sS -m 20 --cacert /tmp/device-ca.pem
        --resolve "$SMOKE_ID-device:8444:$ip" --resolve "$SMOKE_ID-device:8448:$ip"
        -b /tmp/device-portal.jar -c /tmp/device-portal.jar)
    client_exec c1 cp /dev/null /tmp/device-portal.jar

    out=$("${web[@]}" "$base/settings/device-check" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --form-string "csrf=$csrf" -F file=@/tmp/devices-cert.pem "$base/settings/device-check/ca" 2>&1)
    check "device check: the owner sets the CA of the devices" \
        test "$out" == "303 $base/settings/device-check?done=device-ca"
    out=$("${web[@]}" -H "Origin: $base" --data-urlencode "csrf=$csrf" --data-urlencode needed=on \
        "$base/groups/guests/device" 2>&1)
    check "device check: no other group can need a compliant device while none can be looked up" \
        contains "$out" "so no group can need a compliant device yet"
    if out=$(connect_with_cert /tmp/tablet c2 device "" "" "$colleague"); then
        pass "device check: a device whose result is almost 24 hours old connects"
    else
        fail "device check: a device whose result is almost 24 hours old connects" \
            "$out$(printf '\nthe server log ends:\n')$(server_logs device | tail -n 30)"
    fi
    check_fails "device check: a member without a device's certificate is refused" \
        connect c1 device "" "" "$user"
    check "device check: and the log says why" logged device \
        "the group staff needs a compliant device: the client sent no certificate from the devices' CA"
    check_fails "device check: a device that is not compliant is refused" \
        connect_with_cert /tmp/phone c1 device "" "" "$user"
    check "device check: under its name in Entra ID" logged device \
        "the group staff needs a compliant device: the device SMOKE-PHONE is not compliant in Entra ID"
    if out=$(connect c1 device); then
        pass "device check: a user in no group connects without one"
    else
        fail "device check: a user in no group connects without one" "$out"
    fi
    disconnect c1 >/dev/null 2>&1

    out=$(sites_post /firewall/rules/add action=allow from=group from_value=staff to=network \
        "to_value=$app_ip/32" service=entries tcp=8080 when=always place=top)
    check "device check: the owner lets staff connect to the web app" \
        test "$out" == "303 $base/firewall?done=edited"
    out=$(sites_post /firewall/apply)
    check "device check: and applies the rule" test "$out" == "303 $base/firewall?done=applied"
    out=$("${web[@]}" "$base/settings/device-check" 2>&1)
    check "device check: the tab lists the web app that needs a compliant device" contains "$out" \
        '<li>Office app <span class="cell-sub">'
    out=$("${visitor[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $portal" \
        --data-urlencode "name=$user" --data-urlencode "password=$SMOKE_PASS" "$portal/login" 2>&1)
    check "device check: the member signs in to the portal" test "$out" == "303 $portal/"
    check "device check: the app leads to the portal's page for the device" leads_to \
        "$portal/confirm?to=$to" "${visitor[@]}" -H "Accept: text/html" "$apps/apps/needs/"
    out=$("${visitor[@]}" "$portal/confirm?to=$to" 2>&1)
    check "device check: which tells a user who is not connected to connect" contains "$out" \
        "Connect this device, then try again."

    if out=$(connect_with_cert /tmp/laptop c1 device "" "" "$user"); then
        pass "device check: the member connects from a compliant device"
    else
        fail "device check: the member connects from a compliant device" \
            "$out$(printf '\nthe server log ends:\n')$(server_logs device | tail -n 30)"
        return 1
    fi
    out=$("${web[@]}" "$base/sessions" 2>&1)
    check "device check: the Sessions page names the device" contains "$out" '<div class="cell-sub">SMOKE-LAPTOP</div>'
    out=$("${web[@]}" "$base/" 2>&1)
    check "device check: the dashboard says that no device can be looked up" contains "$out" \
        "The device check cannot look devices up"
    out=$("${visitor[@]}" "$portal/confirm?to=$to" 2>&1)
    check "device check: the portal's page names the one inside the VPN" contains "$out" \
        "The check opens a page at 192.168.255.1, inside the VPN."
    asked=${out#*name=\"csrf\" value=\"}
    asked=${asked%%\"*}
    out=$("${visitor[@]}" -H "Origin: $portal" --data-urlencode "csrf=$asked" --data-urlencode to=/apps/needs/ \
        --data-urlencode at=192.168.255.1 "$portal/confirm/device" 2>&1)
    link=$(continued_to "$out")
    check "device check: its button leads there" matches "$link" '^http://192\.168\.255\.1:8444/device/'
    check "device check: through a split tunnel too" contains "$(route_dev c1 -4 192.168.255.1)" "dev tun0"
    check_fails "device check: outside the VPN there is no such page" \
        client_exec c1 curl -sS -m 10 -o /dev/null "${link/192.168.255.1/$ip}"
    check_fails "device check: and inside it, nothing else of a portal that admits no VPN address" \
        client_exec c1 curl -sS -m 10 -o /dev/null --cacert /tmp/device-ca.pem \
        --resolve "$SMOKE_ID-device:8444:192.168.255.1" "$portal/"
    link=$(client_exec c1 curl -sS -o /dev/null -w '%{http_code} %{redirect_url}' "$link" 2>&1)
    check "device check: the page finds the device out and sends the browser back" contains "$link" \
        "303 $portal/confirm/device?to=$to&device=$laptop&proof="
    out=$("${visitor[@]}" "${link#303 }" 2>&1)
    check "device check: the portal takes the proof" leads_to "$portal/confirm?to=$to" \
        "${visitor[@]}" "$portal$(continued_to "$out")"
    out=$("${visitor[@]}" "$portal/confirm?to=$to" 2>&1)
    check "device check: and leads to the app" test "$(continued_to "$out")" == "$apps/apps/needs/"
    out=$("${visitor[@]}" "$apps/apps/needs/" 2>&1)
    check "device check: which opens" contains "$out" "path=/"
    token=$(client_exec c1 awk '$6 == "__Host-ocportal" { print $7 }' /tmp/device-portal.jar)
    "$ENGINE" exec -d "$SMOKE_ID-held" sh -c "python3 /tmp/held_app.py hold --url '$apps/apps/needs/socket' \
        --address '$ip' --cookie '__Host-ocportal=$token' --ca /tmp/image-ca.pem >/tmp/hold.log 2>&1"
    check "device check: and so does a WebSocket of it" within 20 \
        client_exec held grep -q '101 Switching Protocols' /tmp/hold.log
    out=$(server_exec device cat /config/panel/audit.log 2>&1)
    check "device check: the audit log names the device" contains "$out" \
        "found that the user's browser runs on the device SMOKE-LAPTOP ($laptop)"

    disconnect c1 >/dev/null 2>&1
    check "device check: the WebSocket ends with the device's VPN session" within 45 \
        client_exec held grep -q ended /tmp/hold.log
    check "device check: and the app leads to the portal's page again" leads_to \
        "$portal/confirm?to=$to" "${visitor[@]}" -H "Accept: text/html" "$apps/apps/needs/"
    check "device check: the result of more than 24 hours ends the other member's session" within 240 \
        logged device "the device $tablet could not be checked, and there is no result for it from the last 24 hours"
    check "device check: whose tunnel goes" tun_gone c2
    disconnect c2 >/dev/null 2>&1
    stop_server device
    "$ENGINE" rm -f "$SMOKE_ID-held" >/dev/null 2>&1
    return 0
}

# page_has <path> <text> passes when the panel's page contains the text, as the
# admin sites_post posts as sees it.
page_has() {
    local out
    out=$("${web[@]}" "$base$1" 2>&1)
    contains "$out" "$2"
}

# Domain names in the firewall policy, on a server with a split tunnel. The VPN
# gives its clients a DNS server of the smoke network, which has the address of
# one single name in the rules and of names below two domains. ocpanel looks the
# single name up itself, and the user the rule is for gets a route to its
# address. The address of a name below a domain gets into its rule while the DNS
# server's reply to the client waits in the firewall, a datagram and one inside
# a connection alike, so the client's first packet to it already passes: a
# connection that needs a second one takes more than the 0.8 s it has here. What
# a DNS server the VPN does not give its clients replies opens nothing. A new
# address of the single name counts from the next lookup on, beside the earlier
# one, and a server that starts while the DNS server is gone still has both.
smoke_domain_names() {
    local out app_ip dns_ip client_ip ip csrf rule kind name port
    local user=smoke-names password=smoke-names-admin-password-1
    local base=https://$SMOKE_ID-names:8443
    local serve='dnsmasq --user=root --no-resolv --no-hosts --addn-hosts=/tmp/names --local-ttl=5'
    local -a first=(client_exec c1 curl -sS --connect-timeout 0.8 -o /dev/null)
    start_held_app "domain names" || return 1
    "$ENGINE" run -d --name "$SMOKE_ID-dns" --network "$SMOKE_NET" "$CLIENT_IMAGE" "${STAY_UP[@]}" \
        >/dev/null || return 1
    check "domain names: the DNS server is installed" \
        add_packages dns dnsmasq busybox-extras || return 1
    check "domain names: and another, which the VPN does not give its clients" \
        add_packages held dnsmasq || return 1
    check "domain names: and the client's lookup tool" \
        add_packages c1 bind-tools || return 1
    app_ip=$(server_ip held)
    dns_ip=$(server_ip dns)
    client_ip=$(server_ip c1)
    check "domain names: the DNS server has the names, and web servers on three ports" client_exec dns sh -euc '
        printf "%s\n" "$1 one.smoke.test" "$2 a.below.test" "$2 b.over-tcp.test" >/tmp/names
        mkdir /tmp/www
        for port in 8080 8081 8082; do httpd -p "$port" -h /tmp/www; done
        '"$serve" sh "$app_ip" "$dns_ip" || return 1
    check "domain names: the other one gives a name below one of the domains an address of its own" \
        client_exec held sh -euc "echo '$app_ip c.below.test' >/tmp/names; $serve" || return 1
    "$ENGINE" exec -d "$SMOKE_ID-held" python3 -m http.server --directory /var/empty 8081

    local -a settings=(PANEL_ENABLED=true "PANEL_LAN_NETWORKS=$client_ip/32" "DNS_SERVERS=$dns_ip"
        TUNNEL_MODE=split-include TUNNEL_ROUTES=10.99.0.0/16)
    start_server names "${settings[@]}"
    check "domain names: server starts" wait_ready names || return 1
    check "domain names: a VPN user is added" add_named_user names "$user"
    check "domain names: the owner signs in" panel_sign_in names c1 "$password" || return 1
    ip=$(server_ip names)
    local -a web=(client_exec c1 curl -sS -m 20 --cacert /tmp/names-ca.pem
        --resolve "$SMOKE_ID-names:8443:$ip" -b /tmp/names.jar -c /tmp/names.jar)
    out=$("${web[@]}" "$base/firewall" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$(sites_post /firewall/rules/change id=2 change=remove)
    check "domain names: the owner removes the rule that allows everything" \
        test "$out" == "303 $base/firewall?done=edited"
    for rule in "network $dns_ip/32 53" "network $app_ip/32 53" "domain one.smoke.test 8080" \
        "domain *.below.test 8081" "domain *.over-tcp.test 8082"; do
        read -r kind name port <<<"$rule"
        out=$(sites_post /firewall/rules/add action=allow from=user "from_value=$user" "to=$kind" \
            "to_value=$name" service=entries "tcp=$port" "udp=$port" when=always place=end)
        check "domain names: the owner lets the user connect to $name on port $port" \
            test "$out" == "303 $base/firewall?done=edited"
    done
    out=$(sites_post /firewall/apply)
    check "domain names: and applies the rules" test "$out" == "303 $base/firewall?done=applied"

    check "domain names: ocpanel looks the single name up at once" within 15 \
        page_has "/firewall/domain?name=one.smoke.test" ">$app_ip</td>"
    check "domain names: and gives the user a route to its address" within 10 \
        server_exec names grep -qx "route = $app_ip/32" "/config/config-per-user/$user"
    if out=$(connect c1 names "" "" "$user"); then
        pass "domain names: the user connects"
    else
        fail "domain names: the user connects" "$out"
        return 1
    fi
    check "domain names: the device takes the route" contains "$(route_dev c1 -4 "$app_ip")" "dev tun0"
    check "domain names: and opens the single name's address" "${first[@]}" "http://$app_ip:8080/"

    check_fails "domain names: the address of a name below a domain is closed before a lookup" \
        "${first[@]}" "http://$dns_ip:8081/"
    check "domain names: the client's first packet after its lookup passes" client_exec c1 sh -euc '
        test "$(dig +short a.below.test "@$1")" = "$1"
        curl -sS --connect-timeout 0.8 -o /dev/null "http://$1:8081/"' sh "$dns_ip"
    check "domain names: the panel lists the address with its name" within 5 \
        page_has "/firewall/domain?name=*.below.test" ">a.below.test</td>"
    check_fails "domain names: a name of the other domain is still closed" "${first[@]}" "http://$dns_ip:8082/"
    check "domain names: and passes at once after a lookup over TCP" client_exec c1 sh -euc '
        test "$(dig +tcp +short b.over-tcp.test "@$1")" = "$1"
        curl -sS --connect-timeout 0.8 -o /dev/null "http://$1:8082/"' sh "$dns_ip"
    out=$(client_exec c1 dig +short c.below.test "@$app_ip" 2>&1)
    check "domain names: the other DNS server gives an address too" test "$out" == "$app_ip"
    check_fails "domain names: which opens nothing" "${first[@]}" "http://$app_ip:8081/"
    check "domain names: where a web server listens" client_exec held sh -c 'netstat -ltn | grep -q ":8081 "'

    check_fails "domain names: the single name's next address is closed so far" "${first[@]}" "http://$dns_ip:8080/"
    client_exec dns sh -euc 'echo "$1 one.smoke.test" >/tmp/names; pkill -HUP dnsmasq' sh "$dns_ip"
    check "domain names: and opens within the minute between two lookups" within 75 \
        "${first[@]}" "http://$dns_ip:8080/"
    check "domain names: the earlier one stays open" "${first[@]}" "http://$app_ip:8080/"
    check "domain names: nothing kept ocpanel from reading the replies" \
        lacks "$(server_logs names)" "domain names in the firewall"
    disconnect c1 >/dev/null 2>&1

    client_exec dns pkill dnsmasq
    # An orderly stop saves the addresses found in the last seconds.
    "$ENGINE" stop -t 10 "$SMOKE_ID-names" >/dev/null 2>&1
    stop_server names
    start_server names "${settings[@]}"
    check "domain names: a new server starts on the volume while the DNS server is gone" wait_ready names || return 1
    if out=$(connect c1 names "" "" "$user"); then
        pass "domain names: the user connects to it"
        check "domain names: both addresses of the single name are open: the first" \
            "${first[@]}" "http://$app_ip:8080/"
        check "domain names: and the second" "${first[@]}" "http://$dns_ip:8080/"
    else
        fail "domain names: the user connects to it" "$out"
    fi
    disconnect c1 >/dev/null 2>&1
    stop_server names
    "$ENGINE" rm -f "$SMOKE_ID-held" "$SMOKE_ID-dns" >/dev/null 2>&1
    return 0
}

# The user portal as an OpenID Connect provider, with Grafana and Gitea as
# real apps and a stand-in app for back-channel logout, all on HTTPS in one
# container. The owner registers the three on the Apps page and reads
# each secret once. A VPN user signs in to the portal, then to Grafana, which
# is set up with each endpoint and PKCE, and to Gitea, which reads the
# discovery document and makes the user's account at the first sign-in.
# The stand-in exchanges a code for tokens; the user's sign-out at the portal
# then goes to it as a back-channel logout and ends its access token.
smoke_sso() {
    local out ip apps_ip client_ip csrf location code token challenge page
    local grafana_secret gitea_secret stand_secret
    local user=sso-user password=smoke-sso-password-1 admin_password=smoke-sso-admin-password-1
    local panel=https://$SMOKE_ID-sso:8443 base=https://$SMOKE_ID-sso:8444
    local grafana=https://grafana.test:3000 gitea=https://gitea.test:3001
    local verifier=smoke-sso-verifier-0123456789-abcdefghijklmnopqrstuvwxyz
    "$ENGINE" run -d --name "$SMOKE_ID-ssoapps" --network "$SMOKE_NET" "$CLIENT_IMAGE" "${STAY_UP[@]}" \
        >/dev/null || return 1
    check "single sign-on: Grafana, Gitea and the stand-in's tools are installed" \
        add_packages ssoapps grafana gitea python3 openssl || return 1
    check "single sign-on: the apps make themselves a certificate" client_exec ssoapps openssl req -x509 \
        -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=grafana.test \
        -addext "subjectAltName=DNS:grafana.test,DNS:gitea.test" \
        -keyout /tmp/apps-key.pem -out /tmp/apps-cert.pem || return 1
    client_exec ssoapps cat /tmp/apps-cert.pem | "$ENGINE" exec -i "$SMOKE_ID-c1" sh -c 'cat > /tmp/sso-apps-ca.pem'
    printf '%s\n' \
        'import http.server' \
        'class App(http.server.BaseHTTPRequestHandler):' \
        '    def log_message(self, *args):' \
        '        pass' \
        '    def do_POST(self):' \
        '        body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()' \
        '        with open("/tmp/backchannel.log", "a") as log:' \
        '            log.write("%s %s %s\n" % (self.path, self.headers.get("Content-Type", "-"), body))' \
        '        self.send_response(200)' \
        '        self.send_header("Content-Length", "0")' \
        '        self.end_headers()' \
        'http.server.ThreadingHTTPServer(("0.0.0.0", 8099), App).serve_forever()' |
        "$ENGINE" exec -i "$SMOKE_ID-ssoapps" sh -c 'cat > /tmp/backchannel_app.py' || return 1
    "$ENGINE" exec -d "$SMOKE_ID-ssoapps" sh -c 'python3 /tmp/backchannel_app.py >/tmp/backchannel_app.log 2>&1' \
        >/dev/null
    apps_ip=$(server_ip ssoapps)
    client_ip=$(server_ip c1)
    start_server sso PANEL_ENABLED=true PANEL_PORTAL_ENABLED=true "PANEL_LAN_NETWORKS=$client_ip/32"
    check "single sign-on: server starts with the portal" wait_ready sso || return 1
    check "single sign-on: the portal serves" within 30 logged sso \
        "serving the VPN user portal on port 8444" || return 1
    check "single sign-on: the owner signs in" panel_sign_in sso c1 "$admin_password" || return 1
    ip=$(server_ip sso)
    server_exec sso cat /config/certs/ca.pem | "$ENGINE" exec -i "$SMOKE_ID-ssoapps" sh -c 'cat > /tmp/image-ca.pem'
    client_exec ssoapps sh -c "printf '%s %s\n' '$ip' '$SMOKE_ID-sso' >> /etc/hosts"
    local -a admin=(client_exec c1 curl -sS -m 20 --cacert /tmp/sso-ca.pem
        --resolve "$SMOKE_ID-sso:8443:$ip" -b /tmp/sso.jar -c /tmp/sso.jar)
    local -a web=(client_exec c1 curl -sS -m 20 --cacert /tmp/sso-ca.pem
        --resolve "$SMOKE_ID-sso:8444:$ip" -b /tmp/sso-portal.jar -c /tmp/sso-portal.jar)
    local -a app=(client_exec c1 curl -sS -m 30 --cacert /tmp/sso-apps-ca.pem
        --resolve "grafana.test:3000:$apps_ip" --resolve "gitea.test:3001:$apps_ip"
        -b /tmp/sso-apps.jar -c /tmp/sso-apps.jar)
    client_exec c1 cp /dev/null /tmp/sso-portal.jar
    client_exec c1 cp /dev/null /tmp/sso-apps.jar

    out=$("${admin[@]}" "$panel/users" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${admin[@]}" -H "Origin: $panel" --data-urlencode "csrf=$csrf" --data-urlencode change=add \
        --data-urlencode "name=$user" --data-urlencode groups= --data-urlencode password_choice=type \
        --data-urlencode "password=$password" --data-urlencode "email=$user@example.com" \
        "$panel/users/change" 2>&1)
    check "single sign-on: the owner adds a VPN user with an email address" contains "$out" \
        "Onboarding kit for $user"
    out=$("${admin[@]}" "$panel/users/$user/settings" 2>&1)
    check "single sign-on: the user's settings page shows the email" contains "$out" \
        "value=\"$user@example.com\""
    out=$("${admin[@]}" "$panel/web-apps" 2>&1)
    check "single sign-on: the Apps page names the portal as the issuer" contains "$out" \
        "id=\"sso-issuer\">$base<"
    out=$("${admin[@]}" -H "Origin: $panel" --data-urlencode "csrf=$csrf" "${NO_CHECKS[@]}" --data-urlencode was= \
        --data-urlencode name=grafana --data-urlencode title=Grafana \
        --data-urlencode "redirect_uris=$grafana/login/generic_oauth" \
        --data-urlencode post_logout_redirect_uris= --data-urlencode backchannel_logout_uri= \
        --data-urlencode "users=$user" --data-urlencode groups= "$panel/web-apps/sso" 2>&1)
    check "single sign-on: the owner registers Grafana and sees its secret once" contains "$out" \
        "Client secret for Grafana"
    grafana_secret=${out#*id=\"sso-secret\">}
    grafana_secret=${grafana_secret%%<*}
    out=$("${admin[@]}" -H "Origin: $panel" --data-urlencode "csrf=$csrf" "${NO_CHECKS[@]}" --data-urlencode was= \
        --data-urlencode name=gitea --data-urlencode title=Gitea \
        --data-urlencode "redirect_uris=$gitea/user/oauth2/portal/callback" \
        --data-urlencode post_logout_redirect_uris= --data-urlencode backchannel_logout_uri= \
        --data-urlencode "users=$user" --data-urlencode groups= "$panel/web-apps/sso" 2>&1)
    check "single sign-on: the owner registers Gitea" contains "$out" "Client secret for Gitea"
    gitea_secret=${out#*id=\"sso-secret\">}
    gitea_secret=${gitea_secret%%<*}
    out=$("${admin[@]}" -H "Origin: $panel" --data-urlencode "csrf=$csrf" "${NO_CHECKS[@]}" --data-urlencode was= \
        --data-urlencode name=stand-in --data-urlencode "title=Stand-in app" \
        --data-urlencode "redirect_uris=http://127.0.0.1:8099/cb" --data-urlencode post_logout_redirect_uris= \
        --data-urlencode "backchannel_logout_uri=http://$apps_ip:8099/backchannel" \
        --data-urlencode "users=$user" --data-urlencode groups= "$panel/web-apps/sso" 2>&1)
    check "single sign-on: the owner registers the stand-in app with a back-channel logout URI" \
        contains "$out" "Client secret for Stand-in app"
    stand_secret=${out#*id=\"sso-secret\">}
    stand_secret=${stand_secret%%<*}
    out=$("${admin[@]}" -H "Origin: $panel" --data-urlencode "csrf=$csrf" "${NO_CHECKS[@]}" --data-urlencode was= \
        --data-urlencode name=elsewhere --data-urlencode title=Elsewhere \
        --data-urlencode "redirect_uris=http://elsewhere.example/cb" \
        --data-urlencode "users=$user" --data-urlencode groups= "$panel/web-apps/sso" 2>&1)
    check "single sign-on: a plain-HTTP redirect URI is refused" contains "$out" "http only to localhost"

    "$ENGINE" exec -d "$SMOKE_ID-ssoapps" env GF_PATHS_DATA=/tmp/grafana/data GF_PATHS_LOGS=/tmp/grafana/logs \
        GF_PATHS_PLUGINS=/tmp/grafana/plugins GF_ANALYTICS_REPORTING_ENABLED=false \
        GF_ANALYTICS_CHECK_FOR_UPDATES=false GF_ANALYTICS_CHECK_FOR_PLUGIN_UPDATES=false \
        GF_PLUGINS_PREINSTALL_DISABLED=true GF_NEWS_NEWS_FEED_ENABLED=false \
        GF_SERVER_PROTOCOL=https GF_SERVER_HTTP_PORT=3000 GF_SERVER_ROOT_URL="$grafana/" \
        GF_SERVER_CERT_FILE=/tmp/apps-cert.pem GF_SERVER_CERT_KEY=/tmp/apps-key.pem \
        GF_AUTH_GENERIC_OAUTH_ENABLED=true GF_AUTH_GENERIC_OAUTH_NAME=Portal \
        GF_AUTH_GENERIC_OAUTH_CLIENT_ID=grafana GF_AUTH_GENERIC_OAUTH_CLIENT_SECRET="$grafana_secret" \
        GF_AUTH_GENERIC_OAUTH_SCOPES="openid profile email groups" \
        GF_AUTH_GENERIC_OAUTH_AUTH_URL="$base/oidc/authorize" GF_AUTH_GENERIC_OAUTH_TOKEN_URL="$base/oidc/token" \
        GF_AUTH_GENERIC_OAUTH_API_URL="$base/oidc/userinfo" GF_AUTH_GENERIC_OAUTH_USE_PKCE=true \
        GF_AUTH_GENERIC_OAUTH_LOGIN_ATTRIBUTE_PATH=preferred_username \
        GF_AUTH_GENERIC_OAUTH_TLS_CLIENT_CA=/tmp/image-ca.pem \
        sh -c 'grafana server --homepath /usr/share/grafana >/tmp/grafana.log 2>&1' >/dev/null
    client_exec ssoapps mkdir -p /tmp/gitea
    printf '%s\n' \
        'WORK_PATH = /tmp/gitea' 'I_AM_BEING_UNSAFE_RUNNING_AS_ROOT = true' \
        '[server]' 'PROTOCOL = https' 'HTTP_PORT = 3001' 'DOMAIN = gitea.test' "ROOT_URL = $gitea/" \
        'CERT_FILE = /tmp/apps-cert.pem' 'KEY_FILE = /tmp/apps-key.pem' 'DISABLE_SSH = true' \
        '[database]' 'DB_TYPE = sqlite3' 'PATH = /tmp/gitea/gitea.db' \
        '[security]' 'INSTALL_LOCK = true' \
        '[service]' 'ALLOW_ONLY_EXTERNAL_REGISTRATION = true' \
        '[oauth2_client]' 'ENABLE_AUTO_REGISTRATION = true' 'USERNAME = preferred_username' \
        'ACCOUNT_LINKING = auto' \
        '[log]' 'MODE = console' 'LEVEL = warn' |
        "$ENGINE" exec -i "$SMOKE_ID-ssoapps" sh -c 'cat > /tmp/gitea/app.ini' || return 1
    local -a gitea_cli=(client_exec ssoapps env SSL_CERT_FILE=/tmp/image-ca.pem
        gitea --config /tmp/gitea/app.ini)
    check "single sign-on: Gitea makes its database" "${gitea_cli[@]}" migrate || return 1
    check "single sign-on: Gitea takes the portal's discovery document as its OpenID Connect source" \
        "${gitea_cli[@]}" admin auth add-oauth --name portal --provider openidConnect --key gitea \
        --secret "$gitea_secret" --auto-discover-url "$base/.well-known/openid-configuration" \
        --scopes profile --scopes email --scopes groups || return 1
    "$ENGINE" exec -d "$SMOKE_ID-ssoapps" env SSL_CERT_FILE=/tmp/image-ca.pem \
        sh -c 'gitea --config /tmp/gitea/app.ini web >/tmp/gitea.log 2>&1' >/dev/null
    check "single sign-on: Grafana serves" within 180 "${app[@]}" -f -o /dev/null "$grafana/api/health" || return 1
    check "single sign-on: Gitea serves" within 120 "${app[@]}" -f -o /dev/null "$gitea/api/healthz" || return 1

    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "name=$user" --data-urlencode "password=$password" "$base/login" 2>&1)
    check "single sign-on: the user signs in to the portal" test "$out" == "303 $base/"
    location=$("${app[@]}" -o /dev/null -w '%{redirect_url}' "$grafana/login/generic_oauth" 2>&1)
    check "single sign-on: Grafana sends the user to the portal" contains "$location" \
        "$base/oidc/authorize?"
    check "single sign-on: with a PKCE challenge" contains "$location" "code_challenge_method=S256"
    "${web[@]}" -o /dev/null "$location" >/dev/null 2>&1
    page=$("${web[@]}" "$base/oidc/resume" 2>&1)
    location=$(continued_to "$page")
    check "single sign-on: the portal sends the signed-in user back to Grafana with a code" contains \
        "$location" "$grafana/login/generic_oauth?code="
    out=$("${app[@]}" -o /dev/null -w '%{http_code}' "$location" 2>&1)
    check "single sign-on: Grafana takes the code" test "$out" == 302
    out=$("${app[@]}" "$grafana/api/user" 2>&1)
    check "single sign-on: Grafana gets the user's name from the portal" contains "$out" "\"login\":\"$user\"" ||
        client_exec ssoapps sh -c 'grep -E "level=(error|warn)" /tmp/grafana.log | tail -n 30'
    check "single sign-on: with their email address" contains "$out" "\"email\":\"$user@example.com\""

    location=$("${app[@]}" -o /dev/null -w '%{redirect_url}' "$gitea/user/oauth2/portal" 2>&1)
    check "single sign-on: Gitea sends the user to the portal" contains "$location" "$base/oidc/authorize?"
    "${web[@]}" -o /dev/null "$location" >/dev/null 2>&1
    page=$("${web[@]}" "$base/oidc/resume" 2>&1)
    location=$(continued_to "$page")
    check "single sign-on: the portal sends the user back to Gitea with a code" contains "$location" \
        "$gitea/user/oauth2/portal/callback?code="
    "${app[@]}" -o /dev/null "$location" >/dev/null 2>&1
    out=$("${app[@]}" "$gitea/user/settings" 2>&1)
    check "single sign-on: Gitea makes the user's account and signs them in" contains "$out" \
        "value=\"$user\"" || client_exec ssoapps sh -c 'tail -n 40 /tmp/gitea.log'

    challenge=$(client_exec c1 sh -c "printf %s '$verifier' | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '='")
    "${web[@]}" -o /dev/null "$base/oidc/authorize?response_type=code&client_id=stand-in&redirect_uri=http%3A%2F%2F127.0.0.1%3A8099%2Fcb&scope=openid&state=stand-1&code_challenge=$challenge&code_challenge_method=S256" \
        >/dev/null 2>&1
    page=$("${web[@]}" "$base/oidc/resume" 2>&1)
    location=$(continued_to "$page")
    check "single sign-on: the portal sends the user to the stand-in with a code and its state" contains \
        "$location" "&state=stand-1&iss="
    code=${location#*code=}
    code=${code%%&*}
    out=$(client_exec c1 curl -sS -m 20 --cacert /tmp/sso-ca.pem --resolve "$SMOKE_ID-sso:8444:$ip" \
        -u "stand-in:$stand_secret" --data-urlencode grant_type=authorization_code \
        --data-urlencode "code=$code" --data-urlencode "redirect_uri=http://127.0.0.1:8099/cb" \
        --data-urlencode "code_verifier=$verifier" "$base/oidc/token" 2>&1)
    check "single sign-on: the stand-in exchanges its code for tokens" contains "$out" '"token_type":"Bearer"'
    token=${out#*\"access_token\":\"}
    token=${token%%\"*}
    out=$("${admin[@]}" "$panel/audit" 2>&1)
    check "single sign-on: the audit log records the sign-in to Grafana" contains "$out" \
        "Signed in to the single sign-on app grafana (Grafana)"
    check "single sign-on: and to Gitea" contains "$out" "Signed in to the single sign-on app gitea (Gitea)"

    local -a fresh=(client_exec c1 curl -sS -m 20 --cacert /tmp/sso-ca.pem
        --resolve "$SMOKE_ID-sso:8444:$ip" -b /tmp/sso-fresh.jar -c /tmp/sso-fresh.jar)
    client_exec c1 cp /dev/null /tmp/sso-fresh.jar
    "${fresh[@]}" -o /dev/null "$base/oidc/authorize?response_type=code&client_id=stand-in&redirect_uri=http%3A%2F%2F127.0.0.1%3A8099%2Fcb&scope=openid&state=stand-2&code_challenge=$challenge&code_challenge_method=S256" \
        >/dev/null 2>&1
    out=$("${fresh[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' "$base/oidc/resume" 2>&1)
    check "single sign-on: a user not yet signed in goes to the portal's sign-in first" \
        test "$out" == "303 $base/login"
    out=$("${fresh[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "name=$user" --data-urlencode "password=$password" "$base/login" 2>&1)
    check "single sign-on: the sign-in goes on to the app's request" test "$out" == "303 $base/oidc/resume"
    page=$("${fresh[@]}" "$base/oidc/resume" 2>&1)
    location=$(continued_to "$page")
    check "single sign-on: after the sign-in form, a page of the portal's own sends the user on to the app" \
        contains "$location" "http://127.0.0.1:8099/cb?code="

    out=$("${web[@]}" "$base/connect" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" "$base/logout" 2>&1)
    check "single sign-on: the user signs out of the portal" test "$out" == "303 $base/login"
    check "single sign-on: the stand-in hears of it by back-channel logout" within 15 \
        client_exec ssoapps grep -q '^/backchannel application/x-www-form-urlencoded logout_token=' \
        /tmp/backchannel.log
    out=$(client_exec c1 curl -sS -m 20 --cacert /tmp/sso-ca.pem --resolve "$SMOKE_ID-sso:8444:$ip" \
        -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $token" "$base/oidc/userinfo" 2>&1)
    check "single sign-on: the stand-in's access token ended with the session" test "$out" == 401
    stop_server sso
    "$ENGINE" rm -f "$SMOKE_ID-ssoapps" >/dev/null 2>&1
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
    "$ENGINE" run -d --name "$SMOKE_ID-mail" --network "$SMOKE_NET" "$CLIENT_IMAGE" "${STAY_UP[@]}" \
        >/dev/null || return 1
    check "onboarding: the mail server's tools are installed" \
        add_packages mail python3 || return 1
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
    check "onboarding: the panel serves" within 30 logged onboard "serving https on port 8443" || return 1
    check "onboarding: the portal serves" within 30 logged onboard \
        "serving the VPN user portal on port 8444" || return 1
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
    out=$("${web[@]}" "$base/connect" 2>&1)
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
    check "onboarding: the user chooses a password" test "$out" == "303 $base/connect?done=password"
    out=$("${web[@]}" "$base/connect?done=password" 2>&1)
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
        [[ $out == *"serving https on port 8443"* ]] && break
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
        [[ $out == *"serving https on port 8443"* ]] && break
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
    "$ENGINE" run -d --name "$SMOKE_ID-lapi" --network "$SMOKE_NET" "$CLIENT_IMAGE" "${STAY_UP[@]}" \
        >/dev/null || return 1
    check "mock lapi: its tools are installed" \
        add_packages lapi python3 || return 1
    printf '%s\n' \
        'import json, os, http.server' \
        'def read(name, default):' \
        '    try:' \
        '        with open(name) as kept:' \
        '            return json.load(kept)' \
        '    except FileNotFoundError:' \
        '        return default' \
        'class Lapi(http.server.BaseHTTPRequestHandler):' \
        '    def respond(self, code, body):' \
        '        data = json.dumps(body).encode()' \
        '        self.send_response(code)' \
        '        self.send_header("Content-Type", "application/json")' \
        '        self.send_header("Content-Length", str(len(data)))' \
        '        self.end_headers()' \
        '        self.wfile.write(data)' \
        '    def do_GET(self):' \
        '        if not self.path.startswith("/v1/decisions/stream"):' \
        '            return self.respond(404, {"message": "no such page"})' \
        '        if self.headers.get("X-Api-Key") != "smoke-bouncer-key":' \
        '            return self.respond(403, {"message": "access forbidden"})' \
        '        if "startup=true" in self.path:' \
        '            return self.respond(200, {"new": read("/tmp/startup.json", []), "deleted": []})' \
        '        delta = read("/tmp/delta.json", {"new": [], "deleted": []})' \
        '        if os.path.exists("/tmp/delta.json"):' \
        '            os.remove("/tmp/delta.json")' \
        '        self.respond(200, delta)' \
        '    def do_POST(self):' \
        '        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))' \
        '        if self.path == "/v1/watchers/login":' \
        '            if body.get("machine_id") == "smoke-vpn" and body.get("password") == "smoke-machine-password":' \
        '                return self.respond(200, {"code": 200, "expire": "2099-01-01T00:00:00Z", "token": "smoke-token"})' \
        '            return self.respond(403, {"message": "incorrect Username or Password"})' \
        '        if self.headers.get("Authorization") != "Bearer smoke-token":' \
        '            return self.respond(401, {"message": "cookie token is empty"})' \
        '        if self.path == "/v1/allowlists/check":' \
        '            return self.respond(200, {"results": []})' \
        '        if self.path == "/v1/alerts":' \
        '            with open("/tmp/alerts.json", "a") as kept:' \
        '                kept.write(json.dumps(body) + "\n")' \
        '            return self.respond(201, ["1"])' \
        '        self.respond(404, {"message": "no such page"})' \
        'http.server.ThreadingHTTPServer(("0.0.0.0", 8080), Lapi).serve_forever()' |
        "$ENGINE" exec -i "$SMOKE_ID-lapi" sh -c 'cat > /tmp/lapi.py' || return 1
    printf '%s\n' "$1" | "$ENGINE" exec -i "$SMOKE_ID-lapi" sh -c 'cat > /tmp/startup.json' || return 1
    "$ENGINE" exec -d "$SMOKE_ID-lapi" sh -c 'python3 /tmp/lapi.py >/tmp/lapi.log 2>&1'
    check "mock lapi: it listens" within 20 client_exec lapi sh -c 'netstat -ltn | grep -q ":8080 "'
}

# CrowdSec: the panel pulls a mock LAPI's bans into the firewall's sets, so
# the VPN's port drops a banned client, leaves out a decision that is not a
# ban, lifts a ban the LAPI deletes, reports an automatic block as an alert
# with a ban, and keeps the bouncer key out of /config.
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
    check "crowdsec: the panel serves" within 30 logged cs "serving https on port 8443" || return 1
    check "crowdsec: user added" add_user cs
    check "crowdsec: the bouncer loads the LAPI's address ban" within 30 \
        server_exec cs sh -c "nft list set inet vpn_gateway crowdsec4 | grep -q '$banned'"
    out=$(server_exec cs nft list set inet vpn_gateway crowdsec4 2>&1)
    check "crowdsec: the bouncer loads the LAPI's range ban" contains "$out" "203.0.113.0/28"
    check "crowdsec: each ban has a timeout" matches "$out" "$banned timeout"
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
    check "crowdsec: the report has a ban of the block's length" contains "$out" '"duration": "86400s"'
    check "crowdsec: server signs the admin in" panel_sign_in cs c1 "$password"
    out=$(client_exec c1 curl -sS -m 20 --cacert /tmp/cs-ca.pem --resolve "$SMOKE_ID-cs:8443:$(server_ip cs)" \
        -b /tmp/cs.jar "$base/bans/crowdsec" 2>&1)
    check "crowdsec: the Bans page's CrowdSec tab shows the bouncer" contains "$out" \
        "Pulls bans from http://$lapi:8080 every 2 s. Reports automatic blocks as machine smoke-vpn."
    check "crowdsec: the Bans page reports the block it sent" contains "$out" "Reported the block of $failing"
    check_fails "crowdsec: no file under /config contains the bouncer key" \
        server_exec cs grep -rq smoke-bouncer-key /config
    stop_server cs
    "$ENGINE" rm -f "$SMOKE_ID-lapi" >/dev/null 2>&1
}

# ids_events_have <server> <client> <text> passes when the panel's Live events
# data, as the page's script reads it, contains the text.
ids_events_have() {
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
# alert sent alone, goes to an owner's webhook, until the owner mutes the
# signature. That rule reads single packets; sid 2034567, which matches a
# request from curl to an address, reads the whole connection, whose packets
# from another container have unfinished checksums. Without the panel the
# alert goes into the container log as one line, and a stop while Suricata
# still loads its rules ends within the 10 seconds Docker gives a container.
# smoke_iptables runs the same alert through legacy iptables.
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
    check "ids: the panel serves" within 30 logged ids "serving https on port 8443" || return 1
    check "ids: the server downloads and checks ET Open" within 300 logged ids "downloaded and checked" ||
        return 1
    check "ids: Suricata loads the rules" within 300 logged ids "rule reload complete" || return 1
    out=$(server_logs ids 2>&1)
    check "ids: what Suricata prints has the log's shape" lacks "$out" $'\ni: '
    check "ids: its warnings too" lacks "$out" $'\nW: '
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
    out=$(client_exec c2 curl -sS -m 20 -A smoke "http://$far_ip/" 2>&1)
    check "ids: c2 fetches the page through the tunnel" contains "$out" "uid=0(root)"
    check "ids: Live events shows the alert" within 30 ids_events_have ids c1 "$signature"
    out=$("${web[@]}" "$base/api/events" 2>&1)
    check "ids: the alert names the VPN user" matches "$out" "\"kind\":\"intrusion\"[^}]*\"name\":\"$SMOKE_USER\""
    check "ids: the alert names its signature ID" contains "$out" "Signature 2100498"
    check "ids: the webhook gets the alert" within 60 client_exec c1 grep -q "Priority 2: $SMOKE_USER" \
        /tmp/ids-hook.txt
    out=$(client_exec c1 cat /tmp/ids-hook.txt 2>&1)
    check "ids: the alert names its signature" contains "$out" "$signature"
    check "ids: the alert's subject names it an intrusion alert" contains "$out" ": intrusion alert"
    client_exec c2 curl -sS -m 20 -o /dev/null "http://$far_ip/" >/dev/null 2>&1
    check "ids: a rule that reads the connection alerts too" within 30 \
        ids_events_have ids c1 "ET HUNTING curl User-Agent to Dotted Quad"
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
    client_exec c2 curl -sS -m 20 -A smoke --local-port 40123 -o /dev/null "http://$far_ip/" >/dev/null 2>&1
    check "ids: a muted alert still shows on Live events" within 30 ids_alerts_at_least ids c1 3
    # A channel sends at most one message a minute. The next one has the alert
    # raised just before the mute, and would have the muted one with it.
    check "ids: the webhook gets the alert raised before the mute" within 90 client_exec c1 \
        grep -q "$signature" /tmp/ids-hook-2.txt
    out=$(client_exec c1 cat /tmp/ids-hook-2.txt 2>&1)
    check "ids: a muted alert stays off the alert channels" lacks "$out" ":40123"
    # A request of its own ends a listener that no message came to, freeing
    # c1's port 8099 for the sections after this one.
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
    check "ids: without the panel the alert goes into the container log" within 30 logged idslog \
        "alert, priority 2, signature 2100498: $signature (Potentially Bad Traffic); TCP $far_ip:80 -> "
    disconnect c2 >/dev/null 2>&1
    "$ENGINE" restart "$SMOKE_ID-idslog" >/dev/null 2>&1
    check "ids: the server without the panel starts again" wait_ready idslog || return 1
    "$ENGINE" stop -t 10 "$SMOKE_ID-idslog" >/dev/null 2>&1
    out=$("$ENGINE" inspect -f '{{.State.ExitCode}}' "$SMOKE_ID-idslog" 2>&1)
    check "ids: a stop while Suricata loads the rules ends within 10 seconds" test "$out" == 0
    "$ENGINE" start "$SMOKE_ID-idslog" >/dev/null 2>&1
    check "log: the server starts once more" wait_ready idslog || return 1
    server_exec idslog pkill -f 'ocpanel log-relay' >/dev/null 2>&1
    check "log: the server stops when its log relay ends" within 15 server_exited idslog
    out=$("$ENGINE" inspect -f '{{.State.ExitCode}}' "$SMOKE_ID-idslog" 2>&1)
    check "log: with status 1" test "$out" == 1
    check "log: and its log names the reason" logged idslog \
        "ocpanel's log relay exited with status 143; stopping ocserv, which must not run without its log"
    stop_server idslog
    "$ENGINE" rm -f "$SMOKE_ID-idsfar" >/dev/null 2>&1
    "$ENGINE" network inspect "$FAR_NET" >/dev/null 2>&1 && "$ENGINE" network rm "$FAR_NET" >/dev/null 2>&1
    return 0
}

# ids_blocked <client> <address> [<curl option>...] passes when the client gets
# nothing from the address within 5 seconds.
ids_blocked() {
    ! client_exec "$1" curl -sS -m 5 -o /dev/null "${@:3}" "http://$2"
}

# ids_ticks <client> prints how many lines the client's open connection to
# the far host has brought it so far.
ids_ticks() {
    client_exec "$1" sh -c 'wc -l </tmp/ticks.txt'
}

# ids_acts <action> <client> has the panel save the action for the family of
# sid 2100498, and the client then send that signature's text to the far host.
ids_acts() {
    local out
    out=$(sites_post /settings tab=intrusion-detection "IDS_ACTIONS=GPL ATTACK_RESPONSE=$1")
    test "$out" == "303 $base/settings/intrusion-detection?done=saved" || return 1
    ids_blocked "$2" "$far_ip:81/" --data 'uid=0(root)'
}

# ids_arrived prints how many datagrams have arrived at the far host for a port
# that nobody listens on, which its kernel counts.
ids_arrived() {
    client_exec idsactfar awk '/^Udp:/ && $2 ~ /[0-9]/ { print $3 }' /proc/net/snmp
}

# ids_more_arrived <count> <more> passes when at least that many more have
# arrived than the count.
ids_more_arrived() {
    local now
    now=$(ids_arrived)
    printf '%s more\n' "$((now - $1))"
    ((now - $1 >= $2))
}

# ids_flood <client> sends 6000 datagrams to such a port of the far host, in
# bursts that the tunnel can take. All wait in the same queue for Suricata,
# which has room for 4096. The client needs bash.
ids_flood() {
    client_exec "$1" bash -c '
        for ((burst = 0; burst < 60; burst++)); do
            for ((i = 0; i < 100; i++)); do echo x; done >"/dev/udp/$0/9"
            sleep 0.02
        done' "$far_ip" >/dev/null 2>&1
}

# ids_signal <signal> sends a signal to Suricata on the server idsact. It
# fails while Suricata is not started, when its process ID is not there.
ids_signal() {
    server_exec idsact sh -c 'read -r pid </run/ocserv/suricata/suricata.pid && kill -"$0" "$pid"' "$1"
}

# ids_replaced <process ID> tells whether another Suricata has started since
# the one with that ID.
ids_replaced() {
    local now
    now=$(server_exec idsact cat /run/ocserv/suricata/suricata.pid 2>&1)
    [[ $now =~ ^[0-9]+$ && $now != "$1" ]]
}

# Rule families that do more than alert. sid 2100498 matches uid=0(root) sent
# to a client and sent by one, and its family is GPL ATTACK_RESPONSE. An owner
# has the family block while c2 has a connection open through the tunnel: the
# connection goes on, a page with the text no longer gets to c2, and nothing
# happens to c2's user, who only received it. Sending the text ends c2's
# session with the action disconnect, and with lock it locks the user too,
# until the owner unlocks it. The packets pass while Suricata is down, which
# the owner's webhook and the dashboard tell, and while the signature is
# muted. Two changes in a row end with the last one in force. What Suricata
# cannot take while it hangs passes, until the owner has it dropped: then
# nothing passes that it has not checked, except to and from the server
# itself while Suricata is down, until the owner has that dropped as well. A
# server that starts on the same volume without the panel blocks and drops
# from its start, and ends at once while Suricata waits to start again.
smoke_ids_actions() {
    local out csrf ip admin before seconds pid
    local base=https://$SMOKE_ID-idsact:8443 password=smoke-idsact-password-1
    local far_ip=203.0.113.33 hook=/tmp/idsact-hook.txt tab=/settings/intrusion-detection
    local waits="Each packet waits for Suricata"
    admin=$(server_ip c1)
    check "ids actions: the far host starts" start_far_client idsactfar "$far_ip" || return 1
    check "ids actions: its web server is installed" add_packages idsactfar busybox-extras || return 1
    check "ids actions: the far host has two pages, and a line each second on port 82" \
        client_exec idsactfar sh -euc '
        mkdir /tmp/text /tmp/plain
        echo "uid=0(root) gid=0(root) groups=0(root)" >/tmp/text/index.html
        echo "a plain page" >/tmp/plain/index.html
        httpd -p 80 -h /tmp/text
        httpd -p 81 -h /tmp/plain
        printf "#!/bin/sh\nwhile sleep 1 && date; do :; done\n" >/tmp/ticks
        chmod +x /tmp/ticks' || return 1
    "$ENGINE" exec -d "$SMOKE_ID-idsactfar" nc -lk -p 82 -e /tmp/ticks
    check "ids actions: c1 listens for the webhook" client_exec c1 sh -euc '
        printf "#!/bin/sh\ntimeout 2 cat >>%s\nprintf \"HTTP/1.1 200 OK\\r\\nContent-Length: 0\\r\\nConnection: close\\r\\n\\r\\n\"\n" "$1" >/tmp/idsact-hook
        chmod +x /tmp/idsact-hook
        : >"$1"' sh "$hook" || return 1
    "$ENGINE" exec -d "$SMOKE_ID-c1" nc -lk -p 8098 -e /tmp/idsact-hook

    start_server idsact PANEL_ENABLED=true "PANEL_LAN_NETWORKS=$admin/32" IDS_ENABLED=true
    check "ids actions: server starts" wait_ready idsact || return 1
    check "ids actions: the server joins the far network" attach_far idsact 203.0.113.16 || return 1
    check "ids actions: user added" add_user idsact
    check "ids actions: the owner signs in" panel_sign_in idsact c1 "$password" || return 1
    ip=$(server_ip idsact)
    local -a web=(client_exec c1 curl -sS -m 20 --cacert /tmp/idsact-ca.pem
        --resolve "$SMOKE_ID-idsact:8443:$ip" -b /tmp/idsact.jar -c /tmp/idsact.jar)
    out=$("${web[@]}" "$base/alerts" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$(sites_post /alerts/channels kind=webhook "url=http://$admin:8098/hook/smoke-idsact-hook-7h3k")
    check "ids actions: the owner adds a webhook" test "$out" == "303 $base/alerts?done=added"
    check "ids actions: Suricata loads ET Open" within 300 logged idsact "rule reload complete" || return 1

    if out=$(connect c2 idsact); then
        pass "ids actions: c2 connects"
    else
        fail "ids actions: c2 connects" "$out"
        return 1
    fi
    out=$(client_exec c2 curl -sS -m 10 "http://$far_ip/" 2>&1)
    check "ids actions: a page with the text gets to c2 while the family only alerts" \
        contains "$out" "uid=0(root)"
    "$ENGINE" exec -d "$SMOKE_ID-c2" sh -c "nc $far_ip 82 >/tmp/ticks.txt"
    check "ids actions: c2 opens a connection that stays open" within 10 \
        client_exec c2 test -s /tmp/ticks.txt
    out=$(sites_post /settings tab=intrusion-detection "IDS_ACTIONS=GPL ATTACK_RESPONSE=block")
    check "ids actions: the owner has the family block" test "$out" == "303 $base$tab?done=saved"
    check "ids actions: Suricata gets the packets before they pass" within 120 page_has "$tab" "$waits" || return 1
    check "ids actions: the page with the text no longer gets to c2" ids_blocked c2 "$far_ip/"
    out=$(client_exec c2 curl -sS -m 10 "http://$far_ip:81/" 2>&1)
    check "ids actions: another page does, and c2 is still connected" contains "$out" "a plain page"
    before=$(ids_ticks c2)
    sleep 3
    check "ids actions: the connection from before goes on" test "$(ids_ticks c2)" -gt "$before"
    check "ids actions: Live events says that the packet was blocked" within 15 \
        page_has "/events?kind=intrusion" ">Blocked</span>"

    check "ids actions: c2 sends the text when the family disconnects" ids_acts disconnect c2
    check "ids actions: c2's session ends" within 20 client_exec c2 sh -c '! ip link show tun0 2>/dev/null'
    out=$(server_exec idsact cat /config/panel/audit.log 2>&1)
    check "ids actions: the audit log has why" contains "$out" "disconnected $SMOKE_USER: a packet from"
    if out=$(connect c2 idsact); then
        pass "ids actions: the disconnected user can connect again"
    else
        fail "ids actions: the disconnected user can connect again" "$out"
        return 1
    fi
    check "ids actions: c2 sends the text when the family locks" ids_acts lock c2
    check "ids actions: c2's user is locked" within 20 \
        server_exec idsact grep -q "^$SMOKE_USER:[^:]*:!" /config/ocpasswd
    check "ids actions: c2's session ended too" within 20 client_exec c2 sh -c '! ip link show tun0 2>/dev/null'
    check_fails "ids actions: the locked user is refused" connect c2 idsact
    disconnect c2 >/dev/null 2>&1
    # A channel sends once a minute at most.
    check "ids actions: the webhook tells of the lock" within 75 \
        client_exec c1 grep -q "Blocked · User locked" "$hook"
    out=$(sites_post /users/change change=unlock "name=$SMOKE_USER")
    check "ids actions: the owner unlocks the user" test "$out" == "303 $base/users?done=unlock"
    if out=$(connect c2 idsact); then
        pass "ids actions: the unlocked user connects"
    else
        fail "ids actions: the unlocked user connects" "$out"
        return 1
    fi

    server_exec idsact sh -c 'kill -KILL "$(cat /run/ocserv/suricata/suricata.pid)"'
    out=$(client_exec c2 curl -sS -m 10 "http://$far_ip/" 2>&1)
    check "ids actions: the page passes while Suricata is down" contains "$out" "uid=0(root)"
    check "ids actions: the dashboard tells that it stopped" within 20 page_has / "Suricata stopped"
    check "ids actions: and so does the webhook" within 75 \
        client_exec c1 grep -q "Exit status 137 at " "$hook"
    check "ids actions: Suricata starts again and blocks" within 120 page_has "$tab" "$waits"
    check "ids actions: the page is blocked again" ids_blocked c2 "$far_ip/"
    check "ids actions: the webhook tells that it runs again" within 75 \
        client_exec c1 grep -q "Suricata runs again" "$hook"

    out=$(sites_post /events/mute sid=2100498 kind=intrusion)
    check "ids actions: the owner mutes the signature" \
        test "$out" == "303 $base/events?kind=intrusion&done=muted"
    check "ids actions: the page passes once Suricata has the rules again" within 90 \
        client_exec c2 curl -sS -m 5 -o /dev/null "http://$far_ip/"
    out=$(sites_post "$tab/unmute" sid=2100498)
    check "ids actions: the owner unmutes it" test "$out" == "303 $base$tab?done=unmuted"
    out=$(sites_post /settings tab=intrusion-detection IDS_ACTIONS=)
    check "ids actions: the owner turns blocking off" test "$out" == "303 $base$tab?done=saved"
    check "ids actions: ocpanel has the rules only alert" within 60 logged idsact "the rules only alert again"
    out=$(sites_post /settings tab=intrusion-detection "IDS_ACTIONS=GPL ATTACK_RESPONSE=block")
    check "ids actions: and on again while Suricata starts" test "$out" == "303 $base$tab?done=saved"
    sleep 5
    check "ids actions: Suricata ends up blocking" within 180 page_has "$tab" "$waits"
    check "ids actions: the page is blocked" within 60 ids_blocked c2 "$far_ip/"
    out=$(client_exec c2 curl -sS -m 10 "http://$far_ip:81/" 2>&1)
    check "ids actions: the other page is not" contains "$out" "a plain page"

    check "ids actions: a second user is added" add_named_user idsact flooder
    if out=$(connect c3 idsact "" "" flooder); then
        pass "ids actions: c3 connects"
    else
        fail "ids actions: c3 connects" "$out"
        return 1
    fi
    before=$(ids_arrived)
    ids_signal STOP
    ids_flood c3
    check "ids actions: what Suricata cannot take while it hangs passes" within 10 \
        ids_more_arrived "$before" 1000
    check "ids actions: the tab says that it passes unchecked" page_has "$tab" "The rest passes unchecked."
    ids_signal CONT
    check "ids actions: what waited passes once Suricata goes on" within 30 ids_more_arrived "$before" 4500

    pid=$(server_exec idsact cat /run/ocserv/suricata/suricata.pid 2>&1)
    out=$(sites_post /settings tab=intrusion-detection IDS_UNCHECKED=drop)
    check "ids actions: the owner has packets dropped that Suricata cannot check" \
        test "$out" == "303 $base$tab?done=saved"
    check "ids actions: the log has the change" within 60 logged idsact \
        "packets that Suricata cannot check are now dropped"
    check "ids actions: from then on the page with the text does not get to c2" ids_blocked c2 "$far_ip/"
    check "ids actions: another Suricata starts for the change" within 60 ids_replaced "$pid"
    check "ids actions: the tab has it once Suricata runs" within 120 page_has "$tab" \
        "A packet that it cannot check is dropped."
    out=$(client_exec c2 curl -sS -m 10 "http://$far_ip:81/" 2>&1)
    check "ids actions: a page still gets to c2" contains "$out" "a plain page"
    check "ids actions: the page with the text still does not" ids_blocked c2 "$far_ip/"
    before=$(ids_arrived)
    ids_signal STOP
    ids_flood c3
    sleep 2
    check "ids actions: now nothing passes while Suricata hangs" test "$(ids_arrived)" == "$before"
    check "ids actions: the tab says that the rest is dropped" page_has "$tab" "The rest is dropped"
    ids_signal CONT
    check "ids actions: what waited passes once Suricata goes on, too" within 30 \
        ids_more_arrived "$before" 3000
    sleep 3
    check_fails "ids actions: what found no room is lost" ids_more_arrived "$before" 4200
    disconnect c3 >/dev/null 2>&1

    ids_signal KILL
    check "ids actions: no page gets to c2 while Suricata is down" ids_blocked c2 "$far_ip:81/"
    out=$(client_exec c2 curl -ksS -m 10 -o /dev/null -w '%{http_code}' \
        --resolve "$SMOKE_ID-idsact:8443:192.168.255.1" "$base/login" 2>&1)
    check "ids actions: the panel opens through the VPN all the same" same_text "$out" 200
    check "ids actions: the dashboard tells what still passes" within 20 page_has / \
        "Only VPN traffic to and from this server passes until it runs again."
    check "ids actions: and so does the webhook" within 75 \
        client_exec c1 grep -q "Only VPN traffic to and from this server passes until it runs again." "$hook"
    check "ids actions: pages get to c2 again once Suricata runs" within 120 \
        client_exec c2 curl -sS -m 5 -o /dev/null "http://$far_ip:81/"
    check "ids actions: but not the one with the text" ids_blocked c2 "$far_ip/"

    pid=$(server_exec idsact cat /run/ocserv/suricata/suricata.pid 2>&1)
    out=$(sites_post /settings tab=intrusion-detection IDS_UNCHECKED_SERVER=drop)
    check "ids actions: the owner has traffic to the server dropped too while Suricata is down" \
        test "$out" == "303 $base$tab?done=saved"
    check "ids actions: the log says that nothing passes while Suricata loads its rules for that" within 60 \
        logged idsact "No VPN traffic passes until it has loaded its rules"
    check "ids actions: another Suricata starts for that" within 60 ids_replaced "$pid"
    check "ids actions: the panel opens through the VPN once it has" within 120 client_exec c2 curl -ksS -m 5 \
        -o /dev/null --resolve "$SMOKE_ID-idsact:8443:192.168.255.1" "$base/login"
    ids_signal KILL
    check_fails "ids actions: it does not while Suricata is down" client_exec c2 curl -ksS -m 5 \
        -o /dev/null --resolve "$SMOKE_ID-idsact:8443:192.168.255.1" "$base/login"
    check "ids actions: from the local network it opens, and tells that nothing passes" within 20 page_has / \
        "No VPN traffic passes until it runs again."
    check "ids actions: the panel opens through the VPN again once Suricata runs" within 120 \
        client_exec c2 curl -ksS -m 5 -o /dev/null \
        --resolve "$SMOKE_ID-idsact:8443:192.168.255.1" "$base/login"
    disconnect c2 >/dev/null 2>&1

    stop_server idsact
    start_server idsact IDS_ENABLED=true
    check "ids actions: a server without the panel starts on the volume" wait_ready idsact || return 1
    check "ids actions: its Suricata checks packets before they pass" logged idsact \
        "checks the tunnels' packets before they pass, netfilter queue 800"
    check "ids actions: its log says that nothing passes until then" logged idsact \
        "no VPN traffic passes until Suricata has loaded its rules"
    check "ids actions: it joins the far network" attach_far idsact 203.0.113.16 || return 1
    if out=$(connect c2 idsact); then
        pass "ids actions: c2 connects to it"
    else
        fail "ids actions: c2 connects to it" "$out"
        return 1
    fi
    check "ids actions: without the panel pages get to c2 once Suricata has its rules" within 120 \
        client_exec c2 curl -sS -m 5 -o /dev/null "http://$far_ip:81/"
    check "ids actions: the page with the text does not" ids_blocked c2 "$far_ip/"
    check "ids actions: the container log has the block" within 30 logged idsact \
        "blocked, priority 2, signature 2100498: GPL ATTACK_RESPONSE id check returned root"
    disconnect c2 >/dev/null 2>&1
    for seconds in 1 2 4 8 16; do
        within 40 ids_signal KILL >/dev/null
        check "ids actions: Suricata starts again after $seconds s" within 10 logged idsact \
            "Suricata exited with status 137; starting it again in $seconds s"
    done
    before=$SECONDS
    "$ENGINE" stop -t 30 "$SMOKE_ID-idsact" >/dev/null 2>&1
    check "ids actions: the server ends at once in that time" test "$((SECONDS - before))" -lt 8
    out=$("$ENGINE" inspect -f '{{.State.ExitCode}}' "$SMOKE_ID-idsact" 2>&1)
    check "ids actions: with status 0" test "$out" == 0
    stop_server idsact
    client_exec c1 pkill -f idsact-hook
    "$ENGINE" rm -f "$SMOKE_ID-idsactfar" >/dev/null 2>&1
    "$ENGINE" network inspect "$FAR_NET" >/dev/null 2>&1 && "$ENGINE" network rm "$FAR_NET" >/dev/null 2>&1
    return 0
}

# ids_alerts_at_least <server> <client> <count> passes when the panel's Live
# events data has at least that many alerts of sid 2100498, muted ones included.
ids_alerts_at_least() {
    local out
    out=$(client_exec "$2" curl -sS -m 20 --cacert "/tmp/$1-ca.pem" \
        --resolve "$SMOKE_ID-$1:8443:$(server_ip "$1")" -b "/tmp/$1.jar" \
        "https://$SMOKE_ID-$1:8443/api/events?muted=show" 2>&1)
    (($(grep -o 'Signature 2100498' <<<"$out" | wc -l) >= $3))
}

# Legacy iptables, which the container falls back to on kernels without
# nf_tables, forced here: c2, banned by a mock CrowdSec service, is refused
# while the bouncer's ipset set contains it and connects once the ban is
# deleted, a country rule allowing only US drops the far host, in no
# country, and counts it, and Suricata, given the tunnels' packets by the
# firewall's log copies, alerts on the far host's page reading
# uid=0(root). Then a site rule written by hand puts its destination in
# the policy's ipset set, through which a client connects to the site, and a
# split-tunnel client restricted to its routes connects to them and is refused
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
    if out=$(country_drops ipt iptfar 203.0.113.15 \
        '[[:space:]][1-9][0-9]*[[:space:]]+[1-9][0-9]*[[:space:]]+DROP' \
        iptables-legacy -w -L VPN_COUNTRY_DROP -v -x -n); then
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
        ids_events_have ipt c1 "$signature"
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
# page. The panel starts after ocserv, on a slow host by seconds, so its
# sign-in page is waited for. The cookie jar is the client's
# /tmp/<server>.jar and the CA /tmp/<server>-ca.pem.
panel_sign_in() {
    local server=$1 client=$2 password=$3 once out csrf ip base
    base=https://$SMOKE_ID-$server:8443
    ip=$(server_ip "$server")
    local -a web=(client_exec "$client" curl -sS -m 20 --cacert "/tmp/$server-ca.pem"
        --resolve "$SMOKE_ID-$server:8443:$ip" -b "/tmp/$server.jar" -c "/tmp/$server.jar")
    server_exec "$server" cat /config/certs/ca.pem |
        "$ENGINE" exec -i "$SMOKE_ID-$client" sh -c "cat > /tmp/$server-ca.pem"
    client_exec "$client" cp /dev/null "/tmp/$server.jar"
    within 30 "${web[@]}" -o /dev/null "$base/login" || return 1
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode name=admin --data-urlencode "password=$password" "$base/login" 2>&1)
    [[ $out == "303 $base/" ]] && return 0
    once=$(server_logs "$server")
    if [[ $once != *"one-time password: "* ]]; then
        printf 'the password signed nobody in (%s), and the log has no one-time password\n' "$out"
        return 1
    fi
    once=${once##*one-time password: }
    once=${once%% *}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode name=admin --data-urlencode "password=$once" "$base/login" 2>&1)
    if [[ $out != "303 $base/password" ]]; then
        printf 'the one-time password sign-in returned %s\n' "$out"
        return 1
    fi
    out=$("${web[@]}" "$base/password" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode "current=$once" \
        --data-urlencode "new=$password" --data-urlencode "repeat=$password" "$base/password" 2>&1)
    if [[ $out != "303 $base/" ]]; then
        printf 'the password change returned %s\n' "$out"
        return 1
    fi
}

# country_drops <server> <far client> <address> <pattern> <command>... prints
# the country rules' drop counter as the command lists it in the server, and
# succeeds when it matches the pattern. The alert sender sets the counter to 0
# on the hour, so after a listing that does not match, the far client tries the
# address once more and the counter is listed again.
country_drops() {
    local server=$1 client=$2 to=$3 pattern=$4 out
    shift 4
    out=$(server_exec "$server" "$@" 2>&1)
    if [[ ! $out =~ $pattern ]]; then
        client_exec "$client" curl -sk -m 5 "https://$to:4443/" >/dev/null 2>&1
        out=$(server_exec "$server" "$@" 2>&1)
    fi
    printf '%s\n' "$out"
    [[ $out =~ $pattern ]]
}

# Country rules, from the environment and from the panel, in the firewall's
# own table. The far client is on FAR_NET, in no country and in no private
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
        [[ $(server_logs countries) == *"serving https on port 8443"* ]] && break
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
    # replaced container's hardware address; flushed, the client looks it up again.
    check "countries: the far client forgets the replaced server's address" \
        client_exec far ip neigh flush to "$server_far"
    out=$(server_exec countries nft list chain inet vpn_countries input 2>&1)
    check "countries: an allow rule drops what no listed set accepts" matches "$out" \
        'ip saddr @a_listed4_0 accept.*th dport @a_ports counter name "dropped" drop'
    check "countries: what comes through a VPN client's tunnel always passes" contains "$out" \
        'iifname "vpns*" accept'
    local tried
    if tried=$(connect_via "$server_far" far countries 2>&1); then
        fail "countries: an allow rule drops an address in no country" "$tried"
    else
        pass "countries: an allow rule drops an address in no country"
    fi
    disconnect far >/dev/null 2>&1
    if out=$(country_drops countries far "$server_far" 'packets [1-9][0-9]* bytes [1-9]' \
        nft list counter inet vpn_countries dropped); then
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
        [[ $(server_logs countries) == *"serving https on port 8443"* ]] && break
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
    out=$("${web[@]}" -o /tmp/countries-set.html -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode list=1 --data-urlencode rule=allow \
        --data-urlencode country=US "$base/bans/countries" 2>&1)
    if [[ $out == "303 $base/bans/countries?done=5" ]]; then
        pass "countries: an owner allows only the US from the panel"
    else
        fail "countries: an owner allows only the US from the panel" \
            "$out"$'\n'"$(client_exec c1 cat /tmp/countries-set.html 2>&1)"
    fi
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
        [[ $(server_logs countries) == *"serving https on port 8443"* ]] && break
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
    check "countries: an owner turns the rule off" test "$out" == "303 $base/bans/countries?done=5"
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

# on_panel <server> points the caller's base, web and csrf at the panel of the
# server, with the session the client c1 has there, as sites_post uses them.
on_panel() {
    local out
    base=https://$SMOKE_ID-$1:8443
    web=(client_exec c1 curl -sS -m 30 --cacert "/tmp/$1-ca.pem"
        --resolve "$SMOKE_ID-$1:8443:$(server_ip "$1")" -b "/tmp/$1.jar" -c "/tmp/$1.jar")
    out=$("${web[@]}" "$base/account" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
}

# lacks_table <server> <table> passes when the server's nftables have no such
# table.
lacks_table() {
    ! server_exec "$1" nft list table inet "$2" >/dev/null 2>&1
}

# join_far attaches the server attacks to FAR_NET at the caller's server_far,
# with the networks 45.9.<n>.0/24 behind the client far.
join_far() {
    attach_far attacks "$server_far" &&
        server_exec attacks ip route add 45.9.0.0/16 via "$far_ip" &&
        client_exec far ip neigh flush to "$server_far"
}

# call_from <address> has the client far use the address for its connections
# to the caller's server_far.
call_from() {
    client_exec far sh -c '[ "$0" = "$2" ] || ip addr replace "$0/32" dev lo
        ip route replace "$1/32" dev eth0 src "$0"' "$1" "$server_far" "$far_ip"
}

# try_portal <first> <last> [<name>] tries a wrong password on the portal of the
# server attacks once from each of the networks 45.9.<first>.0/24 to
# 45.9.<last>.0/24, with the name given or with another invented one each time.
try_portal() {
    client_exec far sh -c '
        n=$0
        while [ "$n" -le "$1" ]; do
            ip addr replace "45.9.$n.1/32" dev lo
            curl -sk -o /dev/null --interface "45.9.$n.1" --resolve "$2:8444:$3" \
                -H "Origin: https://$2:8444" --data-urlencode "name=${4:-nobody-$n}" \
                --data-urlencode password=not-the-password "https://$2:8444/login"
            n=$((n + 1))
        done' "$1" "$2" "$SMOKE_ID-attacks" "$server_far" "${3:-}"
}

# portal_from <address> <name> signs in to the portal of the server attacks
# with the test password from one of the client far's addresses, and prints
# the page that comes back, the status and where it leads.
portal_from() {
    client_exec far curl -sk -w '%{http_code} %{redirect_url}' --interface "$1" \
        --resolve "$SMOKE_ID-attacks:8444:$server_far" -H "Origin: https://$SMOKE_ID-attacks:8444" \
        --data-urlencode "name=$2" --data-urlencode "password=$SMOKE_PASS" \
        "https://$SMOKE_ID-attacks:8444/login" 2>&1
}

# vpn_port_from <address> passes when the VPN's port of the server attacks
# replies to the client far's address.
vpn_port_from() {
    client_exec far curl -sk -m 5 -o /dev/null --interface "$1" "https://$server_far:4443/"
}

# An attack: someone tries names from many networks, through the VPN and on
# the portal. The server has recorded its users' networks for long, so it locks
# itself down, and with it the second server that exchanges signals with it:
# the firewall closes the VPN's port for unknown networks, while a user connects
# from the network they used before. The lockdown ends by itself once nobody
# tries any more. One an admin orders is in force again after the container is
# replaced, and the portal shows the same to a user with the right password
# from a new network and to a name nobody has. Wrong passwords from new
# networks lock one account for those, and its right password from one of them
# locks it until an admin lifts that.
smoke_attacks() {
    local out csrf base admin token name n far_ip=203.0.113.20 server_far=203.0.113.10
    local password=smoke-attacks-password-1 paused="Password sign-ins from new networks are paused"
    local -a web=()
    admin=$(server_ip c1)
    local -a envs=(PANEL_ENABLED=true "PANEL_LAN_NETWORKS=$admin/32"
        "PANEL_ALLOWED_NETWORKS=${admin%.*}.0/24" PANEL_PORTAL_ENABLED=true
        ATTACK_FAILED_SIGN_INS=12 ATTACK_LOCKDOWN_MINUTES=1 ATTACK_ACCOUNT_FAILED_SIGN_INS=5
        ATTACK_KNOWN_DAYS=60 ATTACK_LONGEST_LOCK_HOURS=2)
    for name in attacks attacks2; do
        "$ENGINE" volume create "$SMOKE_ID-$name-config" >/dev/null
        "$ENGINE" run --rm -v "$SMOKE_ID-$name-config:/config" "$CLIENT_IMAGE" sh -c 'umask 077 &&
            mkdir -p /config/panel && cd /config/panel && printf "{\"version\":1,\"state\":{\
\"id\":\"%s\",\"since\":1000000000},\"accounts\":[]}" "$0" >guard.json' "$name" >/dev/null
    done
    start_server attacks "${envs[@]}"
    check "attacks: the server someone attacks starts" wait_ready attacks || return 1
    local -a flags=("${SERVER_FLAGS[@]}" --add-host "$SMOKE_ID-attacks:$(server_ip attacks)")
    local -a SERVER_FLAGS=("${flags[@]}")
    start_server attacks2 "${envs[@]}"
    check "attacks: the second server starts" wait_ready attacks2 || return 1
    for name in attacks attacks2; do
        check "attacks: user added on $name" add_user "$name"
        check "attacks: the panel of $name starts" within 30 \
            logged "$name" "serving https on port 8443" || return 1
        check "attacks: the first owner of $name sets a password" \
            panel_sign_in "$name" c1 "$password" || return 1
    done
    on_panel attacks
    out=$("${web[@]}" -H "Origin: $base" --data-urlencode "csrf=$csrf" --data-urlencode name=second \
        --data-urlencode role=operator "$base/api/tokens" 2>&1)
    token=${out#*id=\"made-token\">}
    token=${token%%<*}
    on_panel attacks2
    out=$(sites_post /servers/add name=first "address=https://$SMOKE_ID-attacks:8443" "token=$token" \
        "ca@/tmp/attacks-ca.pem" open_to=chosen signals=on)
    check "attacks: the second server manages the first one" \
        test "$out" == "303 $base/servers?done=added" || return 1

    check "attacks: the client outside starts" start_far_client far "$far_ip" || return 1
    check "attacks: the first server joins its network" join_far || return 1
    if out=$(connect_via "$server_far" far attacks); then
        pass "attacks: the user connects from home"
    else
        fail "attacks: the user connects from home" "$out"
        return 1
    fi
    for name in attacks attacks2; do
        check "attacks: $name then knows a network of the user" within 40 \
            panel_json_has "$name" c1 /bans/attacks "1 network"
    done
    check "attacks: the page says how long a network stays known" \
        panel_json_has attacks c1 /bans/attacks "For 60 days: the networks it signed in from"
    check "attacks: and how long an account is locked" \
        panel_json_has attacks c1 /bans/attacks "at first for 15 min and at most for 2 h"
    disconnect far >/dev/null 2>&1

    for n in 1 2 3 4; do
        call_from "45.9.$n.1"
        connect_via "$server_far" far attacks "" "" "nobody-$n" $'wrong-1\nwrong-2\nwrong-3' >/dev/null 2>&1
    done
    check "attacks: failed sign-ins to the VPN count" within 20 panel_json_has attacks c1 /bans/attacks \
        "4 of 12 in the last 10 min with 4 names from 4 networks."
    check "attacks: and on the second server too" within 20 panel_json_has attacks2 c1 /bans/attacks \
        "4 of 12 in the last 10 min (4 on first)."
    try_portal 5 12
    check "attacks: with those on the portal they lock the server down" within 20 \
        panel_json_has attacks c1 /bans/attacks "12 failed sign-ins with 12 names from 12 networks within 10 minutes"
    check "attacks: the firewall has the lockdown's rules" within 20 \
        server_exec attacks nft list table inet vpn_lockdown
    check_fails "attacks: the VPN's port is closed for a new network" vpn_port_from 45.9.12.1
    check "attacks: the second server locks itself down with it" within 30 \
        panel_json_has attacks2 c1 /bans/attacks "First is locked down: 12 failed sign-ins"
    check "attacks: and its firewall too" within 20 \
        server_exec attacks2 nft list table inet vpn_lockdown
    call_from "$far_ip"
    if out=$(connect_via "$server_far" far attacks); then
        pass "attacks: the user still connects from home"
    else
        fail "attacks: the user still connects from home" "$out"
    fi
    disconnect far >/dev/null 2>&1
    for name in attacks attacks2; do
        check "attacks: the lockdown of $name ends by itself" within 120 lacks_table "$name" vpn_lockdown
    done
    check "attacks: the VPN's port is open again for a new network" vpn_port_from 45.9.12.1
    stop_server attacks2

    on_panel attacks
    out=$(sites_post /bans/attacks/lockdown minutes=0)
    check "attacks: an admin locks the server down" test "$out" == "303 $base/bans/attacks?done=locked"
    check "attacks: the portal pauses the right password from a new network" contains \
        "$(portal_from 45.9.12.1 "$SMOKE_USER")" "$paused"
    check "attacks: and a name nobody has in the same words" contains \
        "$(portal_from 45.9.11.1 nobody-11)" "$paused"
    check "attacks: from home the user signs in" matches "$(portal_from "$far_ip" "$SMOKE_USER")" '303 https://'
    stop_server attacks
    start_server attacks "${envs[@]}"
    check "attacks: the server starts again on its volume" wait_ready attacks || return 1
    check "attacks: it joins the network again" join_far || return 1
    check "attacks: the lockdown is in force again" within 30 \
        server_exec attacks nft list table inet vpn_lockdown
    check_fails "attacks: and closes the VPN's port for a new network" vpn_port_from 45.9.12.1
    check "attacks: the owner signs in again" panel_sign_in attacks c1 "$password" || return 1
    on_panel attacks
    out=$(sites_post /bans/attacks/lockdown/end)
    check "attacks: an admin ends the lockdown" test "$out" == "303 $base/bans/attacks?done=ended"
    check "attacks: the firewall's rules go with it" within 20 lacks_table attacks vpn_lockdown

    check "attacks: another user added" add_named_user attacks guessed
    try_portal 21 25 guessed
    check "attacks: five wrong passwords from new networks lock the account for such networks" within 10 \
        panel_json_has attacks c1 /bans/attacks "Known networks only, until"
    check "attacks: the right password from one of them is refused" contains \
        "$(portal_from 45.9.21.1 guessed)" "$paused"
    call_from 45.9.22.1
    check_fails "attacks: the VPN refuses it from a new network" \
        connect_via "$server_far" far attacks "" "" guessed
    check "attacks: and the password is taken for guessed" within 10 \
        panel_json_has attacks c1 /bans/attacks "its password changes"
    out=$(sites_post /bans/attacks/lift kind=vpn name=guessed)
    check "attacks: an admin lifts the lock" test "$out" == "303 $base/bans/attacks?done=lifted"
    if out=$(connect_via "$server_far" far attacks "" "" guessed); then
        pass "attacks: then the user connects from there"
    else
        fail "attacks: then the user connects from there" "$out"
    fi
    disconnect far >/dev/null 2>&1
    out=$(server_exec attacks cat /config/panel/audit.log 2>&1)
    for name in attack.lockdown attack.lockdown.end attack.account.lock attack.account.guessed \
        attack.account.unlock; do
        check "attacks: the audit log has $name" contains "$out" "\"action\":\"$name\""
    done
    stop_server attacks
    "$ENGINE" rm -f "$SMOKE_ID-far" >/dev/null 2>&1
    "$ENGINE" network inspect "$FAR_NET" >/dev/null 2>&1 && "$ENGINE" network rm "$FAR_NET" >/dev/null 2>&1
    return 0
}

# Metrics: the panel's port serves none until an owner makes a token, shown
# once and kept as its digest; a scrape without it is refused with a bearer
# challenge, and with it reads the server's figures, a connected session
# counted and, with METRICS_PER_USER, counted under its user's name. The
# Metrics tab offers the Grafana dashboard files to a signed-in admin alone.
# A revoked token leaves no token, so the metrics are off again.
smoke_metrics() {
    local out csrf ip admin i token base=https://$SMOKE_ID-metrics:8443
    local password=smoke-metrics-password-1
    admin=$(server_ip c1)
    start_server metrics PANEL_ENABLED=true "PANEL_LAN_NETWORKS=$admin/32" METRICS_PER_USER=true \
        METRICS_PORT=8447 "METRICS_NETWORKS=$admin/32"
    check "metrics: server starts" wait_ready metrics || return 1
    for i in $(seq 1 20); do
        [[ $(server_logs metrics) == *"serving https on port 8443"* ]] && break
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
    check "metrics: the Metrics tab offers the Grafana dashboard" contains "$out" \
        'href="/settings/metrics/grafana/ocpanel-grafana-v2.json"'
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -H "Origin: $base" --data-urlencode "csrf=$csrf" \
        --data-urlencode name=Prometheus "$base/settings/metrics/tokens" 2>&1)
    token=${out#*id=\"made-token\">}
    token=${token%%<*}
    check "metrics: an owner makes a token, shown once" matches "$token" '^[A-Za-z0-9_-]{43}$'
    out=$("${web[@]}" -D - "$base/settings/metrics/grafana/ocpanel-grafana-classic.json" 2>&1)
    check "metrics: the Classic Grafana dashboard downloads as its file" contains "$out" \
        'content-disposition: attachment; filename="ocpanel-grafana-classic.json"'
    check "metrics: the Classic Grafana dashboard keeps its UID" contains "$out" '"uid": "ocpanel"'
    out=$("${scrape[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' \
        "$base/settings/metrics/grafana/ocpanel-grafana-v2.json" 2>&1)
    check "metrics: the Grafana dashboard needs a signed-in admin" test "$out" == "303 $base/login"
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

# The panel's `/api/v1`: a token an admin makes on the Account page lists,
# adds, locks and removes VPN users there, and the audit log names it but
# never contains it. Without a token, or with a removed one, it refuses with a
# bearer challenge, and it serves its OpenAPI description to anyone.
smoke_api() {
    local out csrf admin ip i token base=https://$SMOKE_ID-api:8443
    local password=smoke-api-password-1
    admin=$(server_ip c1)
    start_server api PANEL_ENABLED=true "PANEL_LAN_NETWORKS=$admin/32"
    check "api: server starts" wait_ready api || return 1
    for i in $(seq 1 20); do
        [[ $(server_logs api) == *"serving https on port 8443"* ]] && break
        sleep 1
    done
    check "api: the first owner sets a password" panel_sign_in api c1 "$password" || return 1
    ip=$(server_ip api)
    local -a web=(client_exec c1 curl -sS -m 30 --cacert /tmp/api-ca.pem
        --resolve "$SMOKE_ID-api:8443:$ip" -b /tmp/api.jar -c /tmp/api.jar)
    local -a call=(client_exec c1 curl -sS -m 30 --cacert /tmp/api-ca.pem
        --resolve "$SMOKE_ID-api:8443:$ip")
    out=$("${call[@]}" -D - -o /dev/null "$base/api/v1/users" 2>&1)
    check "api: a request without a token is refused" contains "$out" "HTTP/1.1 401"
    check "api: the refusal has a bearer challenge" contains "$out" "www-authenticate: Bearer"
    out=$("${call[@]}" "$base/api/v1/openapi.json" 2>&1)
    check "api: the OpenAPI description is served" contains "$out" '"openapi": "3.1.0"'
    out=$("${web[@]}" "$base/account" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -H "Origin: $base" --data-urlencode "csrf=$csrf" \
        --data-urlencode name=deploy "$base/account/api-tokens" 2>&1)
    token=${out#*id=\"made-token\">}
    token=${token%%<*}
    check "api: an admin makes a token, shown once" matches "$token" '^ocp_[A-Za-z0-9_-]{43}$'
    out=$("${call[@]}" -H "Authorization: Bearer $token" "$base/api/v1/users" 2>&1)
    check "api: the token lists the VPN users" contains "$out" '"users":['
    out=$("${call[@]}" -D - -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
        -d '{"name":"apiuser","groups":["staff"]}' "$base/api/v1/users" 2>&1)
    check "api: the token adds a VPN user" contains "$out" "HTTP/1.1 201"
    check "api: the response gives the user's path" contains "$out" "location: /api/v1/users/apiuser"
    check "api: the response is the onboarding kit with the password" contains "$out" '"password":"'
    out=$(server_exec api cat /config/ocpasswd 2>&1)
    check "api: the user is in the password file" contains "$out" "apiuser:staff:"
    out=$("${call[@]}" -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $token" \
        -X POST "$base/api/v1/users/apiuser/lock" 2>&1)
    check "api: the token locks the user" test "$out" == 204
    out=$("${call[@]}" -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $token" \
        -X DELETE "$base/api/v1/users/apiuser" 2>&1)
    check "api: the token removes the user" test "$out" == 204
    out=$("${call[@]}" -H "Authorization: Bearer $token" "$base/api/v1/audit?action=vpn.user.add" 2>&1)
    check "api: the audit log names the token" contains "$out" "admin via token deploy"
    out=$(server_exec api cat /config/panel/audit.log 2>&1)
    check "api: the audit log never contains the token" lacks "$out" "$token"
    out=$(server_exec api cat /config/panel/api-tokens.json 2>&1)
    check "api: the panel keeps the token's digest, not the token" lacks "$out" "$token"
    out=$("${web[@]}" "$base/account" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode id=1 "$base/account/api-tokens/remove" 2>&1)
    check "api: the admin removes the token" test "$out" == "303 $base/account?done=api_token_removed"
    out=$("${call[@]}" -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $token" \
        "$base/api/v1/users" 2>&1)
    check "api: the removed token is refused" test "$out" == 401
    stop_server api
}

# Several servers in one panel: the owner of central adds the server remote
# with a service token made there, which central refuses until it has the CA of
# remote's certificate too. From central's Servers pages a user is added to
# both servers with one password, connects to remote, and is on the list of
# sessions, from where the session ends; a block goes to both firewalls, and a
# rule to remote's alone. Each log names central's admin, neither contains the
# token or the password, and a server that stopped is on central's dashboard
# after two checks.
smoke_other_servers() {
    local out csrf admin ip name token id vpn base=https://$SMOKE_ID-central:8443
    local remote=https://$SMOKE_ID-remote:8443
    local password=smoke-servers-password-1 shared=smoke-shared-password-1
    admin=$(server_ip c1)
    # The firewall of remote admits the network central connects from.
    start_server remote PANEL_ENABLED=true "PANEL_LAN_NETWORKS=$admin/32" \
        "PANEL_ALLOWED_NETWORKS=${admin%.*}.0/24"
    check "other servers: the server to add starts" wait_ready remote || return 1
    ip=$(server_ip remote)
    local -a flags=("${SERVER_FLAGS[@]}" --add-host "$SMOKE_ID-remote:$ip")
    local -a SERVER_FLAGS=("${flags[@]}")
    start_server central PANEL_ENABLED=true "PANEL_LAN_NETWORKS=$admin/32"
    check "other servers: the server that manages it starts" wait_ready central || return 1
    for name in remote central; do
        check "other servers: the panel of $name starts" within 20 \
            logged "$name" "serving https on port 8443" || return 1
        check "other servers: the first owner of $name sets a password" \
            panel_sign_in "$name" c1 "$password" || return 1
    done
    local -a there=(client_exec c1 curl -sS -m 30 --cacert /tmp/remote-ca.pem
        --resolve "$SMOKE_ID-remote:8443:$ip" -b /tmp/remote.jar -c /tmp/remote.jar)
    out=$("${there[@]}" "$remote/api" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${there[@]}" -H "Origin: $remote" --data-urlencode "csrf=$csrf" \
        --data-urlencode name=central --data-urlencode role=operator "$remote/api/tokens" 2>&1)
    token=${out#*id=\"made-token\">}
    token=${token%%<*}
    check "other servers: an owner there makes a service token" \
        matches "$token" '^ocp_[A-Za-z0-9_-]{43}$' || return 1

    ip=$(server_ip central)
    local -a web=(client_exec c1 curl -sS -m 70 --cacert /tmp/central-ca.pem
        --resolve "$SMOKE_ID-central:8443:$ip" -b /tmp/central.jar -c /tmp/central.jar)
    out=$("${web[@]}" "$base/servers" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -H "Origin: $base" --data-urlencode "csrf=$csrf" --data-urlencode name=remote \
        --data-urlencode "address=$remote" --data-urlencode "token=$token" --data-urlencode ca= \
        --data-urlencode open_to=chosen "$base/servers/add" 2>&1)
    check "other servers: a certificate of an unknown CA is refused" \
        contains "$out" "its certificate is not trusted"
    check "other servers: the page with the refusal does not repeat the token" lacks "$out" "$token"
    out=$(sites_post /servers/add name=remote "address=$remote" "token=$token" "ca@/tmp/remote-ca.pem" \
        open_to=chosen)
    check "other servers: with the CA the server is added" \
        test "$out" == "303 $base/servers?done=added" || return 1
    out=$("${web[@]}" "$base/servers" 2>&1)
    check "other servers: the list says who may use it" contains "$out" "Open to: Owners only"
    check "other servers: both servers are online" \
        test "$(grep -o 'pill-ok">Online' <<<"$out" | wc -l)" == 2

    out=$("${web[@]}" -H "Origin: $base" --data-urlencode "csrf=$csrf" --data-urlencode name=everywhere \
        --data-urlencode groups=staff --data-urlencode password_choice=type \
        --data-urlencode "password=$shared" --data-urlencode server=0 --data-urlencode server=1 \
        "$base/servers/add-user" 2>&1)
    check "other servers: a user is added to both servers at once" \
        contains "$out" "For everywhere, on This server, remote"
    for name in remote central; do
        check "other servers: the password file of $name has the user" contains \
            "$(server_exec "$name" cat /config/ocpasswd 2>&1)" "everywhere:staff:"
    done
    if vpn=$(connect c2 remote "" "" everywhere "$shared"); then
        pass "other servers: the user connects to remote with the one password"
    else
        fail "other servers: the user connects to remote with the one password" "$vpn"
        return 1
    fi
    out=$("${web[@]}" "$base/servers/sessions" 2>&1)
    check "other servers: the session is on the page with every server's" contains "$out" \
        "<div class=\"mono\">$vpn</div>"
    id=${out##*aria-label=\"End session }
    id=${id%% *}
    out=$(sites_post /servers/end-session server=1 "id=$id" user=everywhere)
    check "other servers: an admin ends it from there" \
        test "$out" == "303 $base/servers/sessions?done=ended"
    check "other servers: its tunnel closes" tun_gone c2
    disconnect c2 >/dev/null 2>&1

    out=$(sites_post /servers/block network=198.51.100.0/24 duration=1 server=0 server=1)
    check "other servers: a network is blocked on both servers at once" \
        test "$out" == "303 $base/servers/blocks?done=blocked"
    out=$(sites_post /servers/add-rule shown=1 action=deny from=clients to=network \
        to_value=192.0.2.0/24 service=any when=always place=top server=1)
    check "other servers: a rule is added to remote and applied" \
        test "$out" == "303 $base/servers/firewall?server=1&done=added"
    for name in remote central; do
        check "other servers: the firewall of $name has the block" contains \
            "$(server_exec "$name" nft list ruleset 2>&1)" "198.51.100.0/24"
    done
    check "other servers: the firewall of remote has the rule" contains \
        "$(server_exec remote nft list table inet vpn_gateway 2>&1)" "192.0.2.0/24"
    check "other servers: the firewall of central does not" lacks \
        "$(server_exec central nft list table inet vpn_gateway 2>&1)" "192.0.2.0/24"

    out=$(server_exec remote cat /config/panel/audit.log 2>&1)
    check "other servers: the log of remote names the token and central's admin" \
        contains "$out" "token central for admin"
    check "other servers: it does not contain the password" lacks "$out" "$shared"
    out=$(server_exec central cat /config/panel/audit.log 2>&1)
    check "other servers: the log of central has the change" \
        contains "$out" "remote: blocked 198.51.100.0/24 for 1 hour"
    check "other servers: it does not contain the password" lacks "$out" "$shared"
    check "other servers: it does not contain the token" lacks "$out" "$token"
    check "other servers: root alone can read the file with the token" test \
        "$(server_exec central stat -c '%a %u' /config/panel/servers.json 2>&1)" == "600 0"

    stop_server remote
    for id in 1 2; do
        out=$(sites_post /servers/check id=1)
        check "other servers: check $id finds that remote does not respond" test "$out" == "200 "
    done
    check "other servers: the dashboard lists it after two checks" contains \
        "$("${web[@]}" "$base/" 2>&1)" "The server remote does not respond"
    # The helper looks for new problems every ten seconds.
    for id in $(seq 1 20); do
        out=$("${web[@]}" "$base/notifications/all" 2>&1)
        [[ $out == *"remote does not respond"* ]] && break
        sleep 1
    done
    check "other servers: and the notifications" contains "$out" "remote does not respond"
    out=$(sites_post /servers/remove id=1)
    check "other servers: the owner removes it" test "$out" == "303 $base/servers?done=removed"
    check "other servers: its token is gone from central" lacks \
        "$(server_exec central cat /config/panel/servers.json 2>&1)" "$token"
    stop_server central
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
        [[ $(server_logs backups) == *"serving https on port 8443"* ]] && break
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
    out=$(server_logs backups)
    check "backups: a backup writes no Flynnel note to the log" lacks "$out" "Flynnel:"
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
    check "backups: the restore brings back the user the backup had" contains "$out" "$SMOKE_USER:"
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
        [[ $(server_logs quotas) == *"serving https on port 8443"* ]] && break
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
    note "quotas: sending 150 MB through the tunnel to cross the allowance, 60 s at most"
    client_exec c1 sh -c "head -c 150000000 /dev/zero | timeout 60 nc -w 3 $far_ip 9000 >/dev/null 2>&1" >/dev/null 2>&1 &
    local sender=$! waited=0
    while running "$sender"; do
        sleep 1
        waited=$((waited + 1))
        if ((waited % 10 == 0)); then note "quotas: still sending, $waited s of 60"; fi
    done
    if wait "$sender"; then note "quotas: the transfer ended"; else note "quotas: the transfer ended with status $?"; fi
    for i in $(seq 1 45); do
        out=$(server_exec quotas cat /config/panel/audit.log 2>&1)
        [[ $out == *"ended VPN session"* ]] && break
        if ((i % 5 == 0)); then note "quotas: waiting for the helper to end the session, $((i * 2)) s of 90"; fi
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
# in alerts.json, readable by root only. nc replies a few seconds late, so it
# has read the whole request before its input ends.
smoke_alerts() {
    local out csrf ip admin id i base=https://$SMOKE_ID-alerts:8443 password=smoke-alerts-password-1
    local token=smoke-hook-token-7f3k
    admin=$(server_ip c1)
    start_server alerts PANEL_ENABLED=true "PANEL_LAN_NETWORKS=$admin/32"
    check "alerts: server starts" wait_ready alerts || return 1
    for i in $(seq 1 20); do
        [[ $(server_logs alerts) == *"serving https on port 8443"* ]] && break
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
# an address from it, connects to the server and, through the translation, the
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
    check "group pool: the member connects to the server" client_exec c1 ping -c 2 -W 3 10.77.0.1
    if [[ ${SMOKE_INTERNET:-1} == 1 ]]; then
        check "group pool: the member connects to the internet through the translation" \
            client_exec c1 nslookup example.com 9.9.9.9
    fi
    disconnect c1 >/dev/null 2>&1
    stop_server gpool
}

# sign_in_form <client> <server> [<path>] prints the sign-in form ocserv
# returns for the first request of a session, made as openconnect makes it,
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
    check "sign-in groups: the configuration offers a group at its own address" contains "$out" \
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

# sites_post <path> <field=value>... posts a form of the panel as the signed-in
# admin of the section that calls it, with that section's web client, base
# address and csrf token, and prints the response's status and the address it
# leads to.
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
# 10.88.0.0/24, the network of the client it connects from. The policy starts with
# client isolation, so no other client can connect to the network until an admin
# adds a rule on the Firewall page and applies it. A rule for one port opens
# only that port and logs the connection on Live events, named for its user;
# a rule from every client lets clients in one way only and
# counts its hits; a rule back to the group staff lets the site connect to staff's
# sessions and follows them as they connect and disconnect; a deny rule above
# it keeps staff out until it goes; a session the policy cannot take in is
# refused; the cloud metadata address drops; the network leaves the VPN only
# once its egress is on; and a user an admin puts in staff on the VPN users
# page keeps their password, and the site connects to them from their next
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
        [[ $out == *"serving https on port 8443"* ]] && break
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
    check_fails "sites: without a rule a client cannot connect to the site" \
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
    check "sites: the Devices tab lists c1, which the server's neighbor table contains" \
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
        panel_json_has sites c1 "/firewall?tab=devices" "name=\"address\" value=\"$admin\""
    check "sites: a search for c1's address leads to its row on the Devices tab" \
        panel_json_has sites c1 "/api/search?q=$admin" "\"href\":\"/firewall?tab=devices#neighbor:$admin\""
    check "sites: a search finds the pages by name" \
        panel_json_has sites c1 "/api/search?q=firewall" "\"title\":\"Firewall\",\"detail\":\"Access\",\"href\":\"/firewall\""

    # The starting policy has rules 1 and 2, so the rules added here are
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
    check "sites: a client connects to the port the rule opens" \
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
    client_exec c2 sh -c 'nc -w 5 127.0.0.1 8182 </dev/null >/dev/null' >/dev/null 2>&1
    out=$(sites_post /firewall/rules/add action=allow from=clients to=network \
        to_value=10.88.0.0/24 service=any when=always place=top)
    check "sites: an admin adds a rule letting every client connect to the site" \
        test "$out" == "303 $base/firewall?done=edited"
    out=$(sites_post /firewall/apply)
    check "sites: an admin applies the rule" test "$out" == "303 $base/firewall?done=applied"
    check "sites: a client connects to the site" client_exec c1 ping -c 2 -W 3 10.88.0.1
    out=$(server_exec sites nft list counter inet vpn_gateway pol_r4 2>&1)
    check "sites: the rule counts its hits" matches "$out" 'packets [1-9]'
    check_fails "sites: the site cannot connect to the client without a rule back" \
        client_exec c2 ping -c 2 -W 3 -I 10.88.0.1 "$alice_vpn"
    out=$(sites_post /firewall/rules/add action=allow from=network from_value=10.88.0.0/24 \
        to=group to_value=staff service=any when=always place=top)
    check "sites: an admin adds a rule letting the site connect to the group staff" \
        test "$out" == "303 $base/firewall?done=edited"
    out=$(sites_post /firewall/apply)
    check "sites: an admin applies the rule back" test "$out" == "303 $base/firewall?done=applied"
    check "sites: the site connects to a member of staff" \
        client_exec c2 ping -c 2 -W 3 -I 10.88.0.1 "$alice_vpn"
    out=$(server_exec sites nft list table inet vpn_gateway 2>&1)
    check "sites: the firewall has the member's address for the group" has_address "$out" "$alice_vpn"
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
    check "sites: the member of staff connects to the site again" client_exec c1 ping -c 2 -W 3 10.88.0.1
    disconnect c1 >/dev/null 2>&1
    for i in $(seq 1 10); do
        out=$(server_exec sites nft list table inet vpn_gateway 2>&1)
        has_address "$out" "$alice_vpn" >/dev/null || break
        sleep 1
    done
    check_fails "sites: the address leaves the group when the member disconnects" \
        has_address "$out" "$alice_vpn"
    if bob_vpn=$(connect c1 sites "" "" bob); then
        pass "sites: a user outside staff connects"
        check "sites: a user outside staff connects to the site by the rule for every client" \
            client_exec c1 ping -c 2 -W 3 10.88.0.1
        check_fails "sites: the site cannot connect to a user outside staff" \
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
        check_fails "sites: the site cannot connect to the internet while its egress is off" \
            client_exec c2 curl -sS -m 10 -o /dev/null --interface 10.88.0.1 https://1.1.1.1/
    fi
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode user=site1 --data-urlencode on=on \
        "$base/sites/egress" 2>&1)
    check "sites: an admin lets the site's networks out" test "$out" == "303 $base/sites?done=3"
    out=$(server_exec sites nft list set ip vpn_gateway site_egress 2>&1)
    check "sites: the firewall translates the site's network on the way out" contains "$out" "10.88.0.0/24"
    if [[ ${SMOKE_INTERNET:-1} == 1 ]]; then
        check "sites: the site connects to the internet once its egress is on" \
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
        check "sites: the site connects to bob as a member of staff" \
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
        "let the networks site1 publishes connect beyond the VPN"
    check "sites: the audit log records bob's new group" contains "$out" \
        "set the groups of bob to staff"
    stop_server sites
}

# Site-to-site rules with the panel off: a rule written by hand into
# /config/panel/site-rules.json becomes the firewall policy's first rule at
# start, a client connects to the site's network, and the site cannot connect to the
# client.
smoke_sites_by_hand() {
    sites_by_hand siteshand nftables
}

# sites_by_hand <server> <firewall> starts <server> with the panel off on
# the firewall named, nftables or iptables, after writing a site rule by
# hand, and checks the policy's set of the rule's destination, then that a
# client connects to the site through it and the site cannot connect to the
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
        check "$label: the client connects to the site" client_exec c1 ping -c 2 -W 3 10.88.0.1
        check_fails "$label: the site cannot connect to the client" \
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
# hand lets the group staff connect to 10.88.0.0/24, which site1 publishes. staff
# sets no routes of its own, so once a start sees the users, a member's own
# file has the server's route and the site's, the member sends both into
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

# start_gateway <name> starts a container with strongSwan that stands in for
# another maker's gateway. Behind it is 10.61.0.0/24, of which it has 10.61.0.1
# itself, and its tunnel's interface is gateway0. It signs in as
# gateway.example.com with a certificate of a CA of its own, or with a key.
start_gateway() {
    start_client "$1" || return 1
    add_packages "$1" strongswan || return 1
    client_exec "$1" sh -c '
        set -e
        printf "charon {\n    install_routes = no\n}\n" >/etc/strongswan.d/smoke.conf
        ip addr add 10.61.0.1/24 dev lo
        ip link add gateway0 type xfrm if_id 7
        ip link set gateway0 mtu 1390 up
        cd /etc/swanctl
        key="-newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes"
        openssl req -x509 $key -days 30 -subj "/CN=Smoke gateway CA" \
            -keyout /tmp/gateway-ca.key -out /tmp/gateway-ca.pem
        openssl req $key -subj "/CN=gateway.example.com" \
            -keyout private/gateway.pem -out /tmp/gateway.csr
        printf "subjectAltName=DNS:gateway.example.com\n" >/tmp/gateway.ext
        openssl x509 -req -in /tmp/gateway.csr -CA /tmp/gateway-ca.pem -CAkey /tmp/gateway-ca.key \
            -CAcreateserial -days 30 -extfile /tmp/gateway.ext -out x509/gateway.pem' 2>&1
}

# gateway_config <gateway> <server address> key <key>
# gateway_config <gateway> <server address> certificate
# gives the gateway's strongSwan one tunnel, to vpn.example.com at the address,
# which signs in with the key or with a certificate of the CA in
# panel-ca.pem, and starts strongSwan when it does not run.
gateway_config() {
    local auth=psk own="" trusted="" secrets=""
    if [[ $3 == key ]]; then
        secrets="secrets {
    ike-smoke {
        id = vpn.example.com
        secret = \"$4\"
    }
}"
    else
        auth=pubkey
        own="certs = gateway.pem"
        trusted="cacerts = panel-ca.pem"
    fi
    "$ENGINE" exec -i "$SMOKE_ID-$1" sh -c 'cat >/etc/swanctl/conf.d/smoke.conf' <<CONF
connections {
    smoke {
        version = 2
        remote_addrs = $2
        proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem768
        if_id_in = 7
        if_id_out = 7
        local {
            auth = $auth
            id = gateway.example.com
            $own
        }
        remote {
            auth = $auth
            id = vpn.example.com
            $trusted
        }
        children {
            net {
                local_ts = 0.0.0.0/0
                remote_ts = 0.0.0.0/0
                esp_proposals = aes256gcm16-ecp384-ke1_mlkem768
            }
        }
    }
}
$secrets
CONF
    if ! client_exec "$1" pidof charon >/dev/null 2>&1; then
        client_exec "$1" rm -f /var/run/charon.vici /var/run/charon.pid
        "$ENGINE" exec -d "$SMOKE_ID-$1" sh -c 'exec /usr/lib/strongswan/charon >>/tmp/charon.log 2>&1'
    fi
    client_exec "$1" sh -c '
        for _ in $(seq 1 20); do test -S /var/run/charon.vici && break; sleep 0.5; done
        swanctl --load-all --clear' 2>&1
}

# tunnel_form <field=value>... prints the fields of the panel's form for the
# smoke gateway's tunnel, one per line: the ones given and, unless they name
# them too, the usual ones.
tunnel_form() {
    local field given=" "
    for field in "$@"; do
        given+="${field%%=*} "
        printf '%s\n' "$field"
    done
    for field in "name=Head office" maker=other starts=server sign_in=key networks=10.61.0.0/24 \
        gateway_id=gateway.example.com local_id=vpn.example.com; do
        [[ $given == *" ${field%%=*} "* ]] || printf '%s\n' "$field"
    done
}

# ipsec_page <text> passes when the page of the section's tunnel contains it.
ipsec_page() { page_has /sites/tunnels/1 "$1"; }

# ike_send <client> <address> <port> <bytes> sends one packet of the bytes,
# which are given in hex digits, and prints the reply in hex digits.
ike_send() {
    # shellcheck disable=SC2016
    client_exec "$1" sh -c '
        printf "$(printf "%s" "$1" | sed "s/../\\\\x&/g")" | nc -u -w 3 "$2" "$3" |
            od -An -v -tx1 | tr -d " \n"' sh "$4" "$2" "$3" 2>/dev/null
}

# ike_reply <client> <address> <port> passes when strongSwan at the address
# replies to the first packet of a connection: AES-256-GCM, SHA-384 and X25519
# with fixed numbers. On port 4500 four zero bytes come before it.
ike_reply() {
    local reply bytes=111213141516171800000000000000002120220800000000000000902200002800000024010100030300000c
    bytes+=01000014800e01000300000802000006000000080400001f28000028001f0000
    bytes+=090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728
    bytes+=00000024404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
    [[ $3 == 4500 ]] && bytes=00000000$bytes
    reply=$(ike_send "$1" "$2" "$3" "$bytes")
    [[ ${#reply} -gt 56 ]]
}

# refuses_ikev1 <client> <address> passes when strongSwan at the address
# replies to the first packet of an IKEv1 connection that it does not know the
# version: AES-256, SHA-384 and P-384 with a pre-shared key.
refuses_ikev1() {
    local bytes=21222324252627280000000000000000011002000000000000000054
    bytes+=0000003800000001000000010000002c010100010000002401010000
    bytes+=80010007800e0100800200058003000180040014800b0001800c7080
    [[ $(ike_send "$1" "$2" 500 "$bytes") == *0000000800000005 ]]
}

# IPsec tunnels, with a second strongSwan as another maker's gateway. An admin
# adds the tunnel on the Sites page, which makes the key and shows it once, and
# the server starts it: post-quantum keys, strongSwan under an account of its
# own, and ports that reply to the gateway's address alone. The firewall policy
# applies in both directions, 20 MiB arrive whole, and what the gateway sends
# from addresses that are not behind it does not arrive. The tunnel comes back
# by itself after the gateway ends without a word and after the server starts
# again, and its page has the reason while the key differs. Then the gateway,
# whose address the panel does not know, starts the tunnel with certificates.
# Turned off and removed, it leaves no interface, no process and no key. On a
# kernel without XFRM interfaces the page gives that as the reason.
smoke_ipsec() {
    local out csrf ip admin gateway vpn key ca field port from was base=https://$SMOKE_ID-ipsec:8443
    local password=smoke-ipsec-password-1 down="The gateway does not respond on UDP ports 500 and 4500."
    local -a web form
    admin=$(server_ip c1)
    start_server ipsec PANEL_ENABLED=true "PANEL_LAN_NETWORKS=$admin/32"
    check "ipsec: server starts with the panel on" wait_ready ipsec || return 1
    check "ipsec: the panel's admin signs in" within 20 panel_sign_in ipsec c1 "$password" || return 1
    ip=$(server_ip ipsec)
    web=(client_exec c1 curl -sS -m 20 --cacert /tmp/ipsec-ca.pem
        --resolve "$SMOKE_ID-ipsec:8443:$ip" -b /tmp/ipsec.jar -c /tmp/ipsec.jar)
    out=$("${web[@]}" "$base/sites" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}

    if ! client_exec c1 ip link add ipsecprobe type xfrm if_id 9 >/dev/null 2>&1; then
        mapfile -t form < <(tunnel_form address=203.0.113.9)
        out=$(sites_post /sites/tunnels/add "${form[@]}")
        check "ipsec: an admin adds a tunnel" matches "$out" '^200 '
        check "ipsec: its page says that the kernel has no XFRM interfaces" \
            within 30 ipsec_page "kernel has no XFRM interfaces"
        note "ipsec: this host's kernel has no XFRM interfaces, so no tunnel can be up here"
        stop_server ipsec
        return 0
    fi
    client_exec c1 ip link del ipsecprobe
    check "ipsec: the gateway starts" start_gateway ipsecgw || return 1
    gateway=$(server_ip ipsecgw)

    local -a data=()
    while IFS= read -r field; do data+=(--data-urlencode "$field"); done < <(tunnel_form "address=$gateway")
    out=$("${web[@]}" -H "Origin: $base" --data-urlencode "csrf=$csrf" "${data[@]}" \
        "$base/sites/tunnels/add" 2>&1)
    key=${out#*id=\"made-key-1\">}
    key=${key%%<*}
    check "ipsec: the panel makes a key of 40 letters and digits" matches "$key" '^[A-Za-z0-9]{40}$' ||
        return 1
    check "ipsec: the key is shown once" lacks "$("${web[@]}" "$base/sites/tunnels/1" 2>&1)" "$key"
    check "ipsec: the gateway gets the key" gateway_config ipsecgw %any key "$key"
    check "ipsec: the server starts the tunnel" within 90 ipsec_page ">Connected<" || return 1
    check "ipsec: with post-quantum keys" ipsec_page "AES-256-GCM, P-384 with ML-KEM-768"
    check "ipsec: strongSwan runs under its own account" matches \
        "$(server_exec ipsec ps -o user,args 2>&1)" 'ipsec +/usr/lib/strongswan/charon'
    check "ipsec: with NET_ADMIN as its only capability" matches \
        "$(server_exec ipsec sh -c 'cat "/proc/$(pidof charon)/status"' 2>&1)" \
        'CapPrm:[[:space:]]+0000000000001000'
    for port in 500 4500; do
        check "ipsec: control, port $port replies to the gateway's address" ike_reply ipsecgw "$ip" "$port"
        check_fails "ipsec: port $port does not reply to another address" ike_reply c1 "$ip" "$port"
    done
    check "ipsec: strongSwan refuses a connection over IKEv1" refuses_ikev1 ipsecgw "$ip"

    check "ipsec: a user added" add_user ipsec
    if vpn=$(connect c1 ipsec); then
        pass "ipsec: a client connects to the VPN"
    else
        fail "ipsec: a client connects to the VPN" "$vpn"
        return 1
    fi
    check_fails "ipsec: strongSwan does not reply to a client inside the VPN" ike_reply c1 "${vpn%.*}.1" 500
    client_exec ipsecgw ip route replace "$vpn/32" dev gateway0
    check_fails "ipsec: without a rule the client cannot connect through the tunnel" \
        client_exec c1 ping -c 2 -W 3 10.61.0.1
    sites_post /firewall/rules/add action=allow from=clients to=network to_value=10.61.0.0/24 \
        service=any when=always place=top >/dev/null
    out=$(sites_post /firewall/apply)
    check "ipsec: an admin lets every client connect to the network behind the gateway" \
        test "$out" == "303 $base/firewall?done=applied"
    check "ipsec: the client then connects through the tunnel" client_exec c1 ping -c 3 -W 3 10.61.0.1
    check_fails "ipsec: the gateway's network cannot start a connection to the client" \
        client_exec ipsecgw ping -c 2 -W 3 -I 10.61.0.1 "$vpn"
    sites_post /firewall/rules/add action=allow from=network from_value=10.61.0.0/24 to=user \
        "to_value=$SMOKE_USER" service=any when=always place=top >/dev/null
    out=$(sites_post /firewall/apply)
    check "ipsec: an admin lets that network connect to the user" \
        test "$out" == "303 $base/firewall?done=applied"
    check "ipsec: the gateway's network then does" \
        client_exec ipsecgw ping -c 3 -W 3 -I 10.61.0.1 "$vpn"
    "$ENGINE" exec -d "$SMOKE_ID-ipsecgw" sh -c '
        { printf "HTTP/1.1 200 OK\r\nContent-Length: 20971520\r\nConnection: close\r\n\r\n"
          dd if=/dev/zero bs=1M count=20 2>/dev/null; } | nc -l -p 8181 >/dev/null'
    sleep 1
    out=$(client_exec c1 curl -sS -o /dev/null -w '%{size_download}' http://10.61.0.1:8181/ 2>&1)
    check "ipsec: 20 MiB arrive whole" test "$out" == 20971520

    # The client keeps the first packet that arrives. The first two have a
    # source that is not behind the gateway: a network of nobody's, and an
    # address of the VPN's own pool.
    sites_post /firewall/rules/add action=allow from=anywhere to=clients service=any when=always \
        place=top >/dev/null
    out=$(sites_post /firewall/apply)
    check "ipsec: an admin lets everyone connect to the clients" \
        test "$out" == "303 $base/firewall?done=applied"
    "$ENGINE" exec -d "$SMOKE_ID-c1" sh -c 'nc -u -l -p 9999 -w 20 >/tmp/arrived'
    sleep 1
    for from in 10.62.0.1 "${vpn%.*}.77" 10.61.0.1; do
        client_exec ipsecgw sh -c '
            ip addr add "$1/32" dev lo 2>/dev/null
            echo "$1" | nc -u -w 1 -s "$1" "$2" 9999' sh "$from" "$vpn" >/dev/null 2>&1
    done
    check "ipsec: only packets from the networks behind the gateway arrive" \
        test "$(client_exec c1 cat /tmp/arrived 2>&1)" == 10.61.0.1
    was=$(server_exec ipsec pidof charon)
    client_exec ipsecgw sh -c 'for port in 500 4500; do
        for size in 20 28 60 400 1200; do
            for _ in $(seq 1 20); do head -c "$size" /dev/urandom; usleep 3000; done
        done | nc -u -w 1 "$1" "$port"
    done' sh "$ip" >/dev/null 2>&1
    check "ipsec: 200 packets of random bytes do not end strongSwan" \
        test "$(server_exec ipsec pidof charon)" == "${was:-none}"
    check "ipsec: nor the tunnel" client_exec c1 ping -c 1 -W 3 10.61.0.1

    client_exec ipsecgw pkill -9 charon
    check "ipsec: the page shows that the gateway stopped responding" within 60 ipsec_page "$down"
    check "ipsec: its networks have no other way out meanwhile" \
        contains "$(server_exec ipsec ip route get 10.61.0.1 2>&1)" "dev vpnsite1"
    check "ipsec: the gateway starts again" gateway_config ipsecgw %any key "$key"
    check "ipsec: the tunnel comes up again by itself" within 90 ipsec_page ">Connected<"
    check "ipsec: the client connects through it again" within 10 client_exec c1 ping -c 1 -W 3 10.61.0.1

    mapfile -t form < <(tunnel_form id=1 "address=$gateway" key=not-the-key-of-the-gateway)
    out=$(sites_post /sites/tunnels/change "${form[@]}")
    check "ipsec: an admin saves another key" test "$out" == "303 $base/sites/tunnels/1?done=saved"
    check "ipsec: the page shows that the keys differ" \
        within 60 ipsec_page "the pre-shared key or an ID differs at the two ends"
    mapfile -t form < <(tunnel_form id=1 "address=$gateway" "key=$key")
    out=$(sites_post /sites/tunnels/change "${form[@]}")
    check "ipsec: an admin saves the right key" test "$out" == "303 $base/sites/tunnels/1?done=saved"
    check "ipsec: the tunnel is up again" within 90 ipsec_page ">Connected<"

    disconnect c1 >/dev/null 2>&1
    "$ENGINE" restart -t 30 "$SMOKE_ID-ipsec" >/dev/null 2>&1
    check "ipsec: the server starts again" wait_ready ipsec || return 1
    check "ipsec: the admin signs in again" within 20 panel_sign_in ipsec c1 "$password" || return 1
    ip=$(server_ip ipsec)
    web=(client_exec c1 curl -sS -m 20 --cacert /tmp/ipsec-ca.pem
        --resolve "$SMOKE_ID-ipsec:8443:$ip" -b /tmp/ipsec.jar -c /tmp/ipsec.jar)
    out=$("${web[@]}" "$base/sites" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    check "ipsec: the tunnel is up by itself after the start" within 90 ipsec_page ">Connected<"

    mapfile -t form < <(tunnel_form id=1 address= starts=gateway sign_in=made)
    out=$(sites_post /sites/tunnels/change "${form[@]}" \
        "gateway_ca=$(client_exec ipsecgw cat /tmp/gateway-ca.pem)")
    check "ipsec: an admin changes to certificates and has the gateway start the tunnel" \
        test "$out" == "303 $base/sites/tunnels/1?done=saved"
    check "ipsec: the page shows that the server waits" within 20 ipsec_page "Waiting for the gateway"
    out=$("${web[@]}" "$base/sites/tunnels/1" 2>&1)
    ca=${out#*id=\"tunnel-ca\">}
    printf '%s\n' "${ca%%</pre>*}" |
        "$ENGINE" exec -i "$SMOKE_ID-ipsecgw" sh -c 'cat >/etc/swanctl/x509ca/panel-ca.pem'
    check "ipsec: the gateway gets the CA ocpanel made" gateway_config ipsecgw "$ip" certificate
    check "ipsec: the gateway starts the tunnel" client_exec ipsecgw swanctl --initiate --child net --timeout 20
    check "ipsec: the page shows it as connected" within 20 ipsec_page ">Connected<"
    if vpn=$(connect c1 ipsec); then
        pass "ipsec: the client connects to the VPN again"
        client_exec ipsecgw ip route replace "$vpn/32" dev gateway0
        check "ipsec: and through the tunnel with certificates" \
            within 10 client_exec c1 ping -c 1 -W 3 10.61.0.1
    else
        fail "ipsec: the client connects to the VPN again" "$vpn"
    fi
    disconnect c1 >/dev/null 2>&1

    out=$(sites_post /sites/tunnels/switch id=1 on=off)
    check "ipsec: an admin turns the tunnel off" test "$out" == "303 $base/sites/tunnels/1?done=off"
    check "ipsec: no interface stays" within 15 server_exec ipsec test ! -e /sys/class/net/vpnsite1
    check "ipsec: strongSwan ends" within 15 server_exec ipsec sh -c '! pidof charon'
    out=$(server_exec ipsec nft list ruleset 2>&1)
    check "ipsec: its ports are closed" lacks "$out" "dport { 500, 4500 }"
    out=$(sites_post /sites/tunnels/remove id=1)
    check "ipsec: an admin removes the tunnel" test "$out" == "303 $base/sites?done=5"
    check "ipsec: its keys are gone from the file" server_exec ipsec sh -c \
        '! grep -q -e "PRIVATE KEY" -e "Head office" /config/panel/ipsec.json'
    out=$(server_logs ipsec)
    check "ipsec: the log has no key" lacks "$out" "$key"
    check "ipsec: nothing in the panel failed" lacks "$out" "panicked"
    "$ENGINE" rm -f "$SMOKE_ID-ipsecgw" >/dev/null 2>&1
    stop_server ipsec
}

# A server behind a load balancer: haproxy passes the VPN's port on with the
# PROXY protocol and health checks it, ocserv sees the client's own address,
# a block made on the Bans page refuses the client although its connections
# come to the server from the balancer, dynamic DNS switched on from the
# Settings page tells the client at its next connection to look the server's
# name up again on every reconnect, and a drain time saved there goes to
# ocserv with a reload: a stop closes the port while sessions last for that
# time, with the panel's helper not started again meanwhile. The server saves
# no sessions, so the stop then ends them.
smoke_balancer() {
    local out i csrf once ip lb admin client started took stopper base=https://$SMOKE_ID-lb:8443
    local new_password=smoke-lb-password-1
    admin=$(server_ip c1)
    client=$(server_ip c2)
    start_server lb PANEL_ENABLED=true PROXY_PROTOCOL=true SAVE_SESSIONS=false \
        "PANEL_LAN_NETWORKS=$admin/32"
    check "balancer: server starts with the PROXY protocol on" wait_ready lb || return 1
    for i in $(seq 1 20); do
        out=$(server_logs lb)
        [[ $out == *"serving https on port 8443"* ]] && break
        sleep 1
    done
    check "balancer: user added" add_user lb
    ip=$(server_ip lb)
    "$ENGINE" run -d --name "$SMOKE_ID-haproxy" --network "$SMOKE_NET" "$CLIENT_IMAGE" "${STAY_UP[@]}" >/dev/null
    check "balancer: haproxy installed" add_packages haproxy haproxy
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
# These two run with camouflage, since openconnect posts the password on a new
# connection when it has a certificate. A connect hook logs the AUTH_METHOD
# each session's script is given.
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

    start_server certs AUTH_MODE=either CAMOUFLAGE_SECRET=smokesecret
    check "certificates: server starts with either method" wait_ready certs || return 1
    if out=$(connect c1 certs "?smokesecret"); then
        pass "certificates: with either, the password alone signs in"
    else
        fail "certificates: with either, the password alone signs in" "$out"
    fi
    check "certificates: with either, the session script is told a password signed it in" \
        within 10 logged certs "hook: $SMOKE_USER signed in by plain."
    disconnect c1 >/dev/null 2>&1
    check "certificates: a second certificate is issued" issue_client_cert certs c1 "$SMOKE_USER" /tmp/smoke2
    if out=$(connect_with_cert /tmp/smoke2 c1 certs "?smokesecret" "" "$SMOKE_USER" wrong-password-1); then
        pass "certificates: with either, the certificate alone signs in"
    else
        fail "certificates: with either, the certificate alone signs in" "$out"
    fi
    check "certificates: with either, the session script is told a certificate signed it in" \
        within 10 logged certs "hook: $SMOKE_USER signed in by certificate."
    disconnect c1 >/dev/null 2>&1
    stop_server certs

    start_server certs AUTH_MODE=both CAMOUFLAGE_SECRET=smokesecret
    check "certificates: server starts with both methods" wait_ready certs || return 1
    if out=$(connect_with_cert /tmp/smoke2 c1 certs "?smokesecret"); then
        pass "certificates: with both, the certificate and the password sign in"
    else
        fail "certificates: with both, the certificate and the password sign in" "$out"
    fi
    check "certificates: with both, the session script is told both signed it in" \
        within 10 logged certs "hook: $SMOKE_USER signed in by certificate+plain."
    disconnect c1 >/dev/null 2>&1
    check_fails "certificates: with both, the certificate and a wrong password are refused" \
        connect_with_cert /tmp/smoke2 c1 certs "?smokesecret" "" "$SMOKE_USER" wrong-password-1
    disconnect c1 >/dev/null 2>&1
    check_fails "certificates: with both, the password without a certificate is refused" \
        connect c1 certs "?smokesecret"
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
        [[ $out == *"serving https on port 8443"* ]] && break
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

    out=$("${web[@]}" -o /tmp/pcerts-response.html -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode change=lock --data-urlencode "name=$SMOKE_USER" \
        "$base/users/change" 2>&1)
    check "panel certificates: the user is locked" responded c1 /tmp/pcerts-response.html "$out" \
        "303 $base/users?done=lock"
    check_fails "panel certificates: a locked user's certificate is refused" \
        connect_with_options "--certificate=/tmp/des.p12 --key-password=$des_phrase" c1 pcerts
    disconnect c1 >/dev/null 2>&1
    out=$(server_logs pcerts)
    check "panel certificates: the session script names the lock" contains "$out" \
        "refused user $SMOKE_USER from $admin: $SMOKE_USER is locked"
    out=$("${web[@]}" -o /tmp/pcerts-response.html -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode change=unlock --data-urlencode "name=$SMOKE_USER" \
        "$base/users/change" 2>&1)
    check "panel certificates: the user is unlocked" responded c1 /tmp/pcerts-response.html "$out" \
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
        [[ $(server_logs ownca) == *"serving https on port 8443"* ]] && break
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

# rotation_sign_in signs the owner of the carot server in from c1, once its
# panel responds, and sets web to the curl that opens the panel and csrf to
# the form token of the Keys and certificates page, or why to what failed.
# It sets the caller's variables, so it runs in the caller's shell, never
# under check.
rotation_sign_in() {
    local ip
    ip=$(server_ip carot)
    web=(client_exec c1 curl -sS -m 60 --cacert /tmp/carot-ca.pem
        --resolve "$SMOKE_ID-carot:8443:$ip" -b /tmp/carot.jar -c /tmp/carot.jar)
    server_exec carot cat /config/certs/ca.pem |
        "$ENGINE" exec -i "$SMOKE_ID-c1" sh -c 'cat > /tmp/carot-ca.pem'
    why=$(within 60 "${web[@]}" -o /dev/null -f "https://$SMOKE_ID-carot:8443/login") || return 1
    why=$(panel_sign_in carot c1 smoke-carot-password-1 2>&1) || return 1
    csrf=$("${web[@]}" "https://$SMOKE_ID-carot:8443/certificates" 2>&1)
    csrf=${csrf#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
}

# rotation_key_file <file> has the carot panel issue the test user a key file
# and keeps it in <file> on c1, setting phrase to its passphrase and serial to
# its certificate's serial number, or why to the panel's response. It sets the
# caller's variables, so it runs in the caller's shell, never under check.
rotation_key_file() {
    local out p12
    out=$("${web[@]}" -H "Origin: https://$SMOKE_ID-carot:8443" --data-urlencode "csrf=$csrf" \
        --data-urlencode "user=$SMOKE_USER" --data-urlencode how=key_file --data-urlencode cipher=aes256 \
        "https://$SMOKE_ID-carot:8443/certificates/issue" 2>&1)
    if [[ $out != *"Download $SMOKE_USER.p12"* ]]; then
        why=$out
        return 1
    fi
    phrase=${out#*id=\"key-passphrase\">}
    phrase=${phrase%%<*}
    serial=${out#*Serial number <span class=\"mono\">}
    serial=${serial%%<*}
    p12=${out#*data:application/x-pkcs12;base64,}
    p12=${p12%%\"*}
    printf '%s' "$p12" | "$ENGINE" exec -i "$SMOKE_ID-c1" sh -c "base64 -d > $1"
}

# The panel replaces the image's client CA while ocserv trusts both, then
# retires the old one, each at once. A certificate from either CA signs in
# through the overlap, and both CAs stay trusted across a restart. A revoked
# one from the new CA is refused, through the new CA's own revocation list.
# After the retirement the old CA's certificate is refused and the new CA's
# still signs in. Then the panel makes a new key for the VPN server: the old
# key's pin connects while it waits, the new key's after the switch, and the
# old key's alone no longer does. Last, the panel replaces the image's own
# CA, which CA_CN names VPN CA, and retires the old one: the server's and the
# panel's certificates then come from the new CA with their keys, the names
# on the VPN port are the server's alone, a browser trusting the new CA alone
# opens the panel, one trusting the old CA alone is refused, and the pin
# still connects. Then the panel moves to a new key, with a certificate
# from the CA that it serves.
smoke_ca_rotation() {
    local out csrf phrase serial why old_phrase new_phrase admin ip base=https://$SMOKE_ID-carot:8443
    local -a web=()
    admin=$(server_ip c1)
    start_server carot PANEL_ENABLED=true AUTH_MODE=certificate "PANEL_LAN_NETWORKS=$admin/32" \
        "CA_CN=VPN CA" SRV_ORG=OCSERV
    check "CA rotation: server starts" wait_ready carot || return 1
    ip=$(server_ip carot)
    out=$(client_exec c1 sh -c "openssl s_client -connect $ip:4443 -nameopt RFC2253 </dev/null 2>&1")
    check "CA rotation: the server's certificate has the names of CA_CN and SRV_ORG" contains "$out" \
        $'\nsubject=CN='"$SMOKE_ID"$'-carot,O=OCSERV\nissuer=CN=VPN CA\n'
    check "CA rotation: the client CA is named for the server" contains "$out" \
        $'\nAcceptable client certificate CA names\nCN='"$SMOKE_ID"$'-carot client CA\n'
    out=$(server_exec carot cat /run/ocserv/ocserv.conf 2>&1)
    check "CA rotation: ocserv trusts the bundle of client CAs" contains "$out" \
        "ca-cert = /config/certs/client-ca-bundle.pem"
    out=$(server_exec carot grep -c "BEGIN CERTIFICATE" /config/certs/client-ca-bundle.pem 2>&1)
    check "CA rotation: the bundle has the one CA" test "$out" == 1
    check "CA rotation: user added" add_user carot
    check_here "CA rotation: the owner signs in" rotation_sign_in || return 1
    check_here "CA rotation: a key file from the first CA" rotation_key_file /tmp/rot-old.p12 || return 1
    old_phrase=$phrase
    check "CA rotation: the first CA's certificate signs in" \
        connect_with_options "--certificate=/tmp/rot-old.p12 --key-password=$old_phrase" c1 carot
    disconnect c1 >/dev/null 2>&1

    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" "$base/certificates/ca/replace" 2>&1)
    check "CA rotation: the panel replaces the CA" test "$out" == "303 $base/certificates?done=ca_replaced"
    out=$(server_exec carot grep -c "BEGIN CERTIFICATE" /config/certs/client-ca-bundle.pem 2>&1)
    check "CA rotation: the bundle has both CAs" test "$out" == 2
    out=$(server_exec carot grep -c "BEGIN X509 CRL" /config/certs/client-crl.pem 2>&1)
    check "CA rotation: the revocation list file has a list from each CA" test "$out" == 2
    check_here "CA rotation: a key file from the new CA" rotation_key_file /tmp/rot-new.p12 || return 1
    new_phrase=$phrase
    check "CA rotation: the new CA's certificate signs in at once" \
        connect_with_options "--certificate=/tmp/rot-new.p12 --key-password=$new_phrase" c1 carot
    disconnect c1 >/dev/null 2>&1
    check "CA rotation: the first CA's certificate still signs in" \
        connect_with_options "--certificate=/tmp/rot-old.p12 --key-password=$old_phrase" c1 carot
    disconnect c1 >/dev/null 2>&1

    "$ENGINE" restart "$SMOKE_ID-carot" >/dev/null
    check "CA rotation: server comes back with both CAs" wait_ready carot || return 1
    out=$(server_exec carot grep -c "BEGIN CERTIFICATE" /config/certs/client-ca-bundle.pem 2>&1)
    check "CA rotation: the bundle still has both CAs" test "$out" == 2
    check_here "CA rotation: the owner signs in again" rotation_sign_in || return 1
    check "CA rotation: the new CA's certificate signs in after the restart" \
        connect_with_options "--certificate=/tmp/rot-new.p12 --key-password=$new_phrase" c1 carot
    disconnect c1 >/dev/null 2>&1
    check_here "CA rotation: another key file from the new CA" \
        rotation_key_file /tmp/rot-revoked.p12 || return 1
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode "serial=$serial" "$base/certificates/revoke" 2>&1)
    check "CA rotation: the panel revokes it" test "$out" == "303 $base/certificates?done=revoked"
    check_fails "CA rotation: the revoked certificate from the new CA is refused" \
        connect_with_options "--certificate=/tmp/rot-revoked.p12 --key-password=$phrase" c1 carot
    disconnect c1 >/dev/null 2>&1

    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" "$base/certificates/ca/retire" 2>&1)
    check "CA rotation: the panel retires the old CA" test "$out" == "303 $base/certificates?done=ca_retired"
    out=$(server_exec carot grep -c "BEGIN CERTIFICATE" /config/certs/client-ca-bundle.pem 2>&1)
    check "CA rotation: the bundle has the one CA again" test "$out" == 1
    check "CA rotation: the replacing CA's files are the CA's" \
        server_exec carot test ! -e /config/certs/client-ca-next.pem
    check_fails "CA rotation: the old CA's certificate is refused at once after the retirement" \
        connect_with_options "--certificate=/tmp/rot-old.p12 --key-password=$old_phrase" c1 carot
    disconnect c1 >/dev/null 2>&1
    check "CA rotation: the new CA's certificate still signs in" \
        connect_with_options "--certificate=/tmp/rot-new.p12 --key-password=$new_phrase" c1 carot
    disconnect c1 >/dev/null 2>&1
    out=$(server_exec carot cat /config/panel/audit.log 2>&1)
    check "CA rotation: the audit log records the replacement" contains "$out" \
        "made a new CA for VPN users' certificates, trusted beside the old one"
    check "CA rotation: the audit log records the retirement" contains "$out" \
        "retired the old CA of VPN users' certificates"

    local old_pin new_pin
    old_pin=$(pin_of carot c1)
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" "$base/certificates/server/prepare" 2>&1)
    check "server key: the panel makes a new key" \
        test "$out" == "303 $base/certificates?done=server_key_prepared"
    check "server key: the new key waits beside the server's" \
        server_exec carot test -f /config/certs/server-cert-next.pem
    out=$("${web[@]}" "$base/certificates" 2>&1)
    check "server key: the page offers the switch" contains "$out" 'id="server-key-switch-dialog"'
    check "server key: the old key's pin connects while the new key waits" \
        connect_with_options "--certificate=/tmp/rot-new.p12 --key-password=$new_phrase" c1 carot
    disconnect c1 >/dev/null 2>&1
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" "$base/certificates/server/switch" 2>&1)
    check "server key: the panel switches the server to it" \
        test "$out" == "303 $base/certificates?done=server_key_switched"
    new_pin=$(pin_of carot c1)
    check "server key: the server presents another key" test "$new_pin" != "$old_pin"
    check "server key: the new key's pin connects" \
        connect_with_options "--certificate=/tmp/rot-new.p12 --key-password=$new_phrase" c1 carot
    disconnect c1 >/dev/null 2>&1
    ip=$(server_ip carot)
    check_fails "server key: the old key's pin alone is refused" client_exec c1 sh -c \
        "timeout 20 openconnect --authenticate --non-inter --servercert='pin-sha256:$old_pin' \
            --certificate=/tmp/rot-new.p12 --key-password='$new_phrase' 'https://$ip:4443/' </dev/null"

    local ca_next
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" "$base/certificates/image-ca/replace" 2>&1)
    check "image CA: the panel makes a new CA" \
        test "$out" == "303 $base/certificates?done=image_ca_replaced"
    ca_next=$(server_exec carot cat /config/certs/ca-next.pem 2>&1)
    check "image CA: the new CA waits beside the CA" contains "$ca_next" "BEGIN CERTIFICATE"
    out=$("${web[@]}" "$base/certificates" 2>&1)
    check "image CA: the page offers the new CA" contains "$out" 'download="ca-new.crt"'
    check "image CA: the page offers the retirement" contains "$out" 'id="image-ca-retire-dialog"'
    client_exec c1 cp /tmp/carot-ca.pem /tmp/carot-old-ca.pem
    printf '%s\n' "$ca_next" | "$ENGINE" exec -i "$SMOKE_ID-c1" sh -c \
        'cat > /tmp/carot-new-ca.pem && cat /tmp/carot-new-ca.pem >> /tmp/carot-ca.pem'
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" "$base/certificates/image-ca/retire" 2>&1)
    check "image CA: the panel retires the old CA" \
        test "$out" == "303 $base/certificates?done=image_ca_retired"
    out=$(server_exec carot cat /config/certs/ca.pem 2>&1)
    check "image CA: the new CA takes the CA's place" test "$out" == "$ca_next"
    check "image CA: no CA waits" server_exec carot test ! -e /config/certs/ca-next.pem
    check "image CA: the server's certificate comes from the new CA" server_exec carot \
        certtool --verify --load-ca-certificate /config/certs/ca.pem \
        --infile /config/certs/server-cert.pem
    check "image CA: the panel's certificate comes from the new CA" server_exec carot \
        certtool --verify --load-ca-certificate /config/certs/ca.pem \
        --infile /config/panel/tls/cert.pem
    check "image CA: a browser trusting the new CA alone opens the panel" within 60 \
        client_exec c1 curl -sS -m 20 -o /dev/null -f --cacert /tmp/carot-new-ca.pem \
        --resolve "$SMOKE_ID-carot:8443:$ip" "$base/login"
    check_fails "image CA: a browser trusting the old CA alone is refused" \
        client_exec c1 curl -sS -m 20 -o /dev/null --cacert /tmp/carot-old-ca.pem \
        --resolve "$SMOKE_ID-carot:8443:$ip" "$base/login"
    out=$(client_exec c1 sh -c "openssl s_client -connect $ip:4443 -nameopt RFC2253 </dev/null 2>&1")
    check "image CA: the server's certificate names the server alone" contains "$out" \
        $'\nsubject=CN='"$SMOKE_ID"$'-carot\nissuer=CN='"$SMOKE_ID"$'-carot CA\n'
    check "image CA: the server keeps its key" test "$(pin_of carot c1)" == "$new_pin"
    check "image CA: the server's pin still connects" \
        connect_with_options "--certificate=/tmp/rot-new.p12 --key-password=$new_phrase" c1 carot
    disconnect c1 >/dev/null 2>&1

    local panel_key
    panel_key=$(server_exec carot sha256sum /config/panel/tls/key.pem 2>&1)
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" "$base/certificates/panel/new-key" 2>&1)
    check "panel key: the panel moves to a new key" \
        test "$out" == "303 $base/certificates?done=panel_key_switched"
    out=$(server_exec carot sha256sum /config/panel/tls/key.pem 2>&1)
    check "panel key: the key is another" test "$out" != "$panel_key"
    check "panel key: its certificate comes from the CA" server_exec carot \
        certtool --verify --load-ca-certificate /config/certs/ca.pem \
        --infile /config/panel/tls/cert.pem
    check "panel key: the panel serves its new certificate" within 60 server_exec carot sh -c \
        'gnutls-cli --insecure --print-cert -p 8443 127.0.0.1 </dev/null 2>/dev/null |
            sed -n "/BEGIN CERTIFICATE/,/END CERTIFICATE/p" |
            head -n "$(wc -l < /config/panel/tls/cert.pem)" | cmp -s - /config/panel/tls/cert.pem'
    check "panel key: a browser trusting the CA opens the panel" \
        client_exec c1 curl -sS -m 20 -o /dev/null -f --cacert /tmp/carot-new-ca.pem \
        --resolve "$SMOKE_ID-carot:8443:$ip" "$base/login"
    stop_server carot
}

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

# logged <server> <text> passes when the server's log contains the text, and
# else prints the log's last lines.
logged() {
    local out
    out=$(server_logs "$1")
    [[ $out == *"$2"* ]] && return 0
    printf 'no "%s" in the log of %s, which ends:\n%s\n' "$2" "$1" "$(tail -n 10 <<<"$out")"
    return 1
}

# responded <client> <file> <response> <expected> passes when curl's response,
# "<status> <redirect>", is the one expected, and else prints it with the text
# of the page the client kept in <file>.
responded() {
    [[ $3 == "$4" ]] && return 0
    printf 'responded %s, not %s; the page said:\n' "$3" "$4"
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
# session signed in, as the session script's AUTH_METHOD names it, and whether
# the client sent a certificate of the CA for devices.
log_sign_ins() {
    printf '%s\n' 'printf "hook: %s signed in by %s%s.\n" "$USERNAME" "$AUTH_METHOD" \
        "${DEVICE_CERT:+ on a known device}"' |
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

# role_is <server> <role> passes when ocpanel role in the server prints the
# role: primary, replica, witness or none. It exits 0 only on the primary, so
# the output is what counts.
role_is() {
    local out
    out=$(server_exec "$1" ocpanel role 2>&1) || [[ -n $out ]] || out="no output"
    [[ $out == "$2" ]] && return 0
    printf '%s reports %s\n' "$1" "$out"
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
# 127.0.0.1:8446 returns primary, so the primary has the floating address
# while it is up, and the other server takes it within seconds of the
# primary's keepalived falling silent.
start_keepalived() {
    local name=$SMOKE_ID-ka-$1
    "$ENGINE" run -d --name "$name" --network "container:$SMOKE_ID-$1" \
        --cap-add NET_ADMIN --cap-add NET_RAW "$CLIENT_IMAGE" "${STAY_UP[@]}" >/dev/null || return 1
    add_packages "ka-$1" keepalived || return 1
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

# has_vip <server> <address> passes when the network the server shares with
# its keepalived has the floating address, and else prints keepalived's last
# lines.
has_vip() {
    local out
    if out=$("$ENGINE" exec "$SMOKE_ID-ka-$1" ip -4 -o addr show dev eth0 2>&1) &&
        has_address "$out" "$2" >/dev/null; then
        return 0
    fi
    printf 'no %s beside %s: %s\n' "$2" "$1" "$out"
    "$ENGINE" exec "$SMOKE_ID-ka-$1" tail -n 15 /tmp/keepalived.log 2>&1
    return 1
}

# lacks_vip <server> <address> passes when the server's network does not have
# the floating address.
lacks_vip() {
    if has_vip "$1" "$2" >/dev/null 2>&1; then
        printf '%s has %s\n' "$1" "$2"
        return 1
    fi
}

# start_pings <client> has the client ping the server through the tunnel five
# times a second from now on, and keeps each reply with its time.
start_pings() {
    "$ENGINE" exec -d "$SMOKE_ID-$1" sh -c 'pkill -x ping; exec ping -D -i 0.2 192.168.255.1 >/tmp/pings 2>&1'
}

# longest_silence <client> prints the longest time between two replies to the
# client's pings, in seconds.
longest_silence() {
    client_exec "$1" awk -F '[][]' '/ bytes from / {
        if (last != "" && $2 - last > longest) longest = $2 - last
        last = $2
    } END { printf "%.1f\n", longest }' /tmp/pings
}

# silent_less_than <client> <seconds> passes when the client's pings were
# never without a reply for that long, and else prints the longest time.
silent_less_than() {
    local out
    out=$(longest_silence "$1")
    [[ $out =~ ^[0-9]+\.[0-9]$ && $out != 0.0 ]] && ((${out%.*} < $2)) && return 0
    printf 'the longest time without a reply: %s s; openconnect says:\n' "$out"
    client_exec "$1" tail -n 12 /tmp/openconnect.log
    return 1
}

# Failover as the failover how-to sets it up: two servers and a witness on a
# network of their own, and beside each server a keepalived with a
# floating address. An owner makes join tokens on the first server's panel,
# and the second server and the witness join with them. A change on the
# primary is copied to the replica, whose panel names its primary and takes no
# change. With a data allowance set on the primary, what a client's session
# on the replica moves is counted on the primary, and the count comes back to
# the replica. A client connects through the floating address, and the replica
# copies its session, which the client's own container, with no member's
# certificate, does not get. When the primary goes as in a power cut, the
# replica's keepalived takes the address within seconds, and the client and one
# with a udp channel go on there with the same sessions, within 10 seconds and
# with the default time between two checks of a connection, which is longer;
# the witness then grants the replica the primary's role, and its
# panel accepts changes. The first server comes back as a replica of it,
# receives the new primary's changes, and with the failback delay at 0 takes
# its role back at once, the floating address and the client's session
# following it.
smoke_failover() {
    local ON_NET=$FAILOVER_NET out csrf csrf2 token primary pin role name address process
    local udp_address udp_process
    local one=192.0.2.11 two=192.0.2.12 witness=192.0.2.13 vip=192.0.2.100
    local password=smoke-failover-password-1
    local base1=https://$SMOKE_ID-fo1:8443 base2=https://$SMOKE_ID-fo2:8443
    # The servers share one certificate, so they share its names, as the how-to
    # says, and each panel opens at its own name. Promotion after 10 seconds
    # and failback at once, on every member, keep the run short, as does ocserv
    # reporting each session's counters every 10 seconds.
    local -a quick=(FAILOVER_PROMOTE_SECONDS=10 FAILOVER_FAILBACK_MINUTES=0)
    local -a member=(PANEL_ENABLED=true FAILOVER_ENABLED=true "PANEL_LAN_NETWORKS=$FAILOVER_SUBNET"
        "SRV_CN=$SMOKE_ID-vpn" OCSERV_CONF_STATS_REPORT_TIME=10 "${quick[@]}")
    local -a web1=(client_exec fc curl -sS -m 30 --cacert /tmp/fo1-ca.pem
        --resolve "$SMOKE_ID-fo1:8443:$one" -b /tmp/fo1.jar -c /tmp/fo1.jar)
    local -a web2=(client_exec fc curl -sS -m 30 --cacert /tmp/fo2-ca.pem
        --resolve "$SMOKE_ID-fo2:8443:$two" -b /tmp/fo2.jar -c /tmp/fo2.jar)
    # The panel that page_has looks at.
    local base=$base2
    local -a web=("${web2[@]}")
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
        within 30 logged fo1 "failover port 8445 open" || return 1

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
        within 60 logged witness "witness joined the cluster of $primary" || return 1
    check "failover: the witness listens on its port" \
        within 30 logged witness "witness listens on port 8445" || return 1
    check "failover: the witness says what it is" role_is witness witness

    check "failover: a VPN user is added on the primary" add_user fo1
    check "failover: the user is copied to the replica" \
        within 30 server_exec fo2 grep -q "^$SMOKE_USER:" /config/ocpasswd
    pin=$(pin_of fo1 fc)
    check "failover: the replica presents the primary's server certificate" \
        test "$(pin_of fo2 fc)" == "$pin"
    out=$("${web1[@]}" -o /dev/null -w '%{http_code}' -H "Origin: $base1" --data-urlencode "csrf=$csrf" \
        --data-urlencode name=replicated "$base1/groups" 2>&1)
    check "failover: the primary's panel makes a group" test "$out" == 303
    check "failover: the group is copied to the replica" \
        within 30 server_exec fo2 test -e /config/config-per-group/replicated
    server_exec fo1 sh -c 'printf "%s\n" 00112233445566778899aabbccddeeff >/config/camouflage-secret &&
        chmod 600 /config/camouflage-secret'
    check "failover: the primary's camouflage secret is copied to the replica" \
        within 30 server_exec fo2 grep -qx 00112233445566778899aabbccddeeff /config/camouflage-secret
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
    check "failover: the allowance is copied to the replica" \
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
    check "failover: the primary takes the floating address" within 30 has_vip fo1 "$vip" || return 1
    check "failover: the replica leaves it to the primary" within 10 lacks_vip fo2 "$vip"
    if address=$(VIA=$vip connect fc fo1); then
        pass "failover: the client connects through the floating address"
    else
        fail "failover: the client connects through the floating address" "$address"
    fi
    process=$(client_process fc)
    out=$(server_exec fo1 occtl show users 2>&1)
    check "failover: the primary serves the session" contains "$out" "$SMOKE_USER"
    check "failover: the replica copies the session" within 10 server_exec fo2 sh -c \
        'ls /config/panel/peer-sessions/vpn1 | grep -q -E "^[0-9a-f]{64}$"'
    check "failover: its Failover page counts it" within 10 page_has /failover "1 VPN session copied here."
    out=$(client_exec fc sh -c 'printf "%s\n" "{\"sessions\":{\"start\":\"\",\"number\":0}}" |
        timeout 20 openssl s_client -quiet -connect "$0:8445" 2>/dev/null' "$one")
    check "failover: who has no member's certificate gets no session from the failover port" test "$out" == \
        "{\"refused\":{\"reason\":\"only a join comes without a member's certificate\"}}"

    check "failover: another VPN user is added" add_named_user fo1 udp-user
    check "failover: and is copied to the replica" \
        within 30 server_exec fo2 grep -q "^udp-user:" /config/ocpasswd
    AT_IP=192.0.2.22 start_client fu debian
    check "failover: ping installed for the first client" add_packages fc iputils-ping
    if udp_address=$(VIA=$vip connect fu fo1 "" "" udp-user); then
        check "failover: a client gets a UDP channel through the floating address" has_dtls fo1 "$udp_address"
    else
        fail "failover: a client gets a UDP channel through the floating address" "$udp_address"
    fi
    udp_process=$(client_process fu)
    check "failover: the replica copies its session too" within 10 page_has /failover "2 VPN sessions copied here."
    start_pings fc
    start_pings fu
    sleep 3

    # As in a power cut, nothing that the first server sends arrives any more.
    check "failover: the first server loses its network" "$ENGINE" exec "$SMOKE_ID-ka-fo1" ip link set eth0 down
    "$ENGINE" rm -f "$SMOKE_ID-ka-fo1" >/dev/null 2>&1
    stop_server fo1
    check "failover: the replica's keepalived takes the floating address within seconds" \
        within 20 has_vip fo2 "$vip" || return 1
    check "failover: the client goes on there without a new sign-in" \
        within 60 went_on fc "$process" "$address"
    check "failover: so does the client with the UDP channel" \
        within 60 went_on fu "$udp_process" "$udp_address"
    sleep 1
    note "failover: seconds without the VPN: $(longest_silence fc) over TCP, $(longest_silence fu) over UDP"
    check "failover: over TCP it was interrupted for less than 10 seconds" silent_less_than fc 10
    check "failover: over UDP too" silent_less_than fu 10
    check "failover: the UDP channel is back" has_dtls fo2 "$udp_address"
    check "failover: the log says where its session is from" logged fo2 "from another server"
    role=$(server_exec fo2 ocpanel role 2>&1) || role=${role:-no output}
    note "failover: the second server took the client as the $role"
    check "failover: the witness grants the replica the primary's role" \
        within 90 role_is fo2 primary || return 1
    check "failover: the witness logs that it granted term 2 to vpn2" logged witness "granted term 2 to vpn2"
    out=$("${web2[@]}" "$base2/groups" 2>&1)
    check "failover: the new primary's pages name no other primary" lacks "$out" \
        "This server is a replica"
    out=$("${web2[@]}" -o /dev/null -w '%{http_code}' -H "Origin: $base2" --data-urlencode "csrf=$csrf2" \
        --data-urlencode name=promoted "$base2/groups" 2>&1)
    check "failover: the new primary's panel makes a group" test "$out" == 303

    # The first server still has the session that this user ends here, with the
    # address that the new session gets.
    disconnect fu >/dev/null 2>&1
    out=$(VIA=$vip connect fu fo2 "" "" udp-user)
    check "failover: a user who signs out and in again gets the same address" test "$out" == "$udp_address"
    udp_process=$(client_process fu)

    AT_IP=$one start_server fo1 "${member[@]}" "PANEL_HOSTNAME=$SMOKE_ID-fo1" FAILOVER_NAME=vpn1 \
        "FAILOVER_ADDRESS=$one"
    check "failover: the first server starts again" wait_ready fo1 || return 1
    check "failover: it comes back as a replica of the new primary" \
        within 60 logged fo1 "this server is a replica of vpn2" || return 1
    check "failover: the new primary's group is copied to it" \
        within 30 server_exec fo1 test -e /config/config-per-group/promoted
    check "failover: once in step it takes its role back" within 60 role_is fo1 primary || return 1
    check "failover: its audit log says how" \
        logged fo1 "it took its role back after an automatic promotion"
    check "failover: the second server is a replica again" within 30 role_is fo2 replica
    start_pings fc
    start_pings fu
    check "failover: keepalived starts again beside the first server" \
        start_keepalived fo1 "$one" "$two" "$vip" || return 1
    check "failover: the floating address follows the role back" within 30 has_vip fo1 "$vip"
    check "failover: the second server leaves it" within 10 lacks_vip fo2 "$vip"
    check "failover: the client goes on at the first server again" \
        within 60 went_on fc "$process" "$address"
    check "failover: so does the one with the UDP channel" \
        within 60 went_on fu "$udp_process" "$udp_address"
    sleep 1
    note "failover: seconds without the VPN: $(longest_silence fc) over TCP, $(longest_silence fu) over UDP"
    check "failover: over TCP the way back takes less than 10 seconds" silent_less_than fc 10
    check "failover: over UDP too" silent_less_than fu 10
    disconnect fc >/dev/null 2>&1
    disconnect fu >/dev/null 2>&1
    for name in ka-fo1 ka-fo2 fc fu witness fo1 fo2; do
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
    "$ENGINE" run -d --name "$SMOKE_ID-radius" --network "$SMOKE_NET" "$CLIENT_IMAGE" "${STAY_UP[@]}" \
        >/dev/null || return 1
    check "radius: FreeRADIUS installed" add_packages radius freeradius || return 1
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
# the acSamlv2Token cookie, and returns it as the sso-token, requesting the
# group. It prints the session cookie ocserv replies with, as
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
        printf 'ocserv requested an external browser from a client that announced none\n'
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
        printf 'the callback set no token cookie; it returned %s\n' "${out%%$'\r'*}"
        return 1
    fi
    out=$("${vpn[@]}" -D - --data "${head/KIND/auth-reply}<group-select>$asked</group-select><auth><sso-token>$token</sso-token></auth></config-auth>" \
        "https://$sip:4443/" 2>&1)
    cookie=${out#*Set-Cookie: webvpn=}
    cookie=${cookie%%;*}
    if [[ $out != *"Set-Cookie: webvpn="* || -z $cookie ]]; then
        printf 'ocserv replied to the token with no session cookie: %s\n' "${out%%$'\r'*}"
        return 1
    fi
    printf 'webvpn=%s\n' "$cookie"
}

# oidc_browser <server address> <pin> writes c1's /tmp/browser.sh, which stands
# in for openconnect's external browser: it follows the provider's redirect to
# the server's callback, and the callback's to openconnect's local listener.
oidc_browser() {
    printf '%s\n' '#!/bin/sh' \
        "callback=\$(curl -sS --cacert /tmp/oidc-ca.pem -o /dev/null -w '%{redirect_url}' \"\$1\")" \
        "listener=\$(curl -sS -k --pinnedpubkey 'sha256//$2' --connect-to '::$1:' -o /dev/null \\" \
        "    -w '%{redirect_url}' \"\$callback\")" \
        "curl -sS -o /dev/null \"\$listener\"" |
        "$ENGINE" exec -i "$SMOKE_ID-c1" sh -c 'cat > /tmp/browser.sh && chmod +x /tmp/browser.sh'
}

# Single sign-on. The default image refuses OIDC_ISSUER at start, naming the
# -oidc tags. The image with single sign-on starts with the browser login
# against a provider in a container, whose certificate a test CA signs that
# OIDC_CA_FILE names; it sends a client that announces single sign-on to the
# browser login and asks another for its password. The provider supports the
# authorization code flow and signs its ID tokens with openssl. openconnect,
# with a script standing in for its external browser, signs in at the
# address plus staff and takes the token encrypted to its key through its
# local listener; curl, as an embedded browser does, takes the token from
# the callback's cookie and returns it, and openconnect brings a tunnel up
# with the session cookie that returns. Both sessions are in staff, which
# the token's groups claim names, the first with staff's settings, and the
# session script is told the user signed in through oidc, and in the first
# gets the certificate that names the client's device; a group the token
# does not name is refused. With camouflage, openconnect signs in at staff's
# address too, where its certificate makes it return the token on a new
# connection. With the provider returning 503 the server starts with
# passwords only, waits, or leaves ocserv to exit, as OIDC_UNREACHABLE says.
smoke_oidc() {
    local out ip sip pin base ca_line init cookie device
    if [[ ${IMAGE_OIDC:-false} != true ]]; then
        start_server oidc OIDC_ISSUER=https://id.example.com OIDC_CLIENT_ID=smoke
        check "oidc: the default image stops a start that requires single sign-on" \
            within 30 server_exited oidc
        check "oidc: and names the -oidc tags" logged oidc "published with the -oidc tags"
        stop_server oidc
        return 0
    fi
    "$ENGINE" run -d --name "$SMOKE_ID-idp" --network "$SMOKE_NET" "$CLIENT_IMAGE" "${STAY_UP[@]}" \
        >/dev/null || return 1
    check "oidc: the provider's tools are installed" \
        add_packages idp openssl python3 || return 1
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
    check "oidc: a CA issues a certificate for the client's device" \
        issue_device_certs c1 laptop=0b2f4f0e-8a5e-4a37-9d1c-2f6f6f0f7a11 || return 1
    client_exec c1 cat /tmp/devices-cert.pem | "$ENGINE" run --rm -i -v "$SMOKE_ID-oidc-config:/config" \
        "$CLIENT_IMAGE" sh -c 'cat > /config/certs/devices.pem' || return 1
    device="--certificate=/tmp/laptop-cert.pem --sslkey=/tmp/laptop-key.pem"
    local -a oidc=("OIDC_ISSUER=$base" OIDC_CLIENT_ID=smoke OIDC_CA_FILE=/config/certs/oidc-ca.pem
        OIDC_GROUPS_CLAIM=groups 'SIGN_IN_GROUPS=staff,guests' GROUP_BY_URL=true
        OCSERV_CONF_DEVICE_CA_CERT=/config/certs/devices.pem)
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
    oidc_browser "$sip" "$pin"
    if out=$(connect_with_options "-v --external-browser=/tmp/browser.sh $device" c1 oidc staff); then
        pass "oidc: openconnect signs in through an external browser and brings a tunnel up"
    else
        fail "oidc: openconnect signs in through an external browser and brings a tunnel up" \
            "$out$(printf '\nprovider:\n')$(client_exec idp tail -n 20 /tmp/idp.log 2>&1)"
    fi
    check "oidc: the session script is told the user signed in through oidc, and which device it was" \
        within 10 logged oidc "hook: sso-user signed in by oidc on a known device."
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
    start_server oidc "${oidc[@]}" CAMOUFLAGE_SECRET=smokesecret
    check "oidc: the server starts with camouflage" wait_ready oidc || return 1
    oidc_browser "$(server_ip oidc)" "$pin"
    if out=$(connect_with_options "-v --external-browser=/tmp/browser.sh $device" c1 oidc "staff?smokesecret"); then
        pass "oidc: with camouflage, openconnect signs in through an external browser too"
    else
        fail "oidc: with camouflage, openconnect signs in through an external browser too" \
            "$out$(printf '\nprovider:\n')$(client_exec idp tail -n 20 /tmp/idp.log 2>&1)"
    fi
    out=$(server_exec oidc occtl show user sso-user 2>&1)
    check "oidc: with camouflage, the session is in staff" contains "$out" "Groupname: staff"
    disconnect c1 >/dev/null 2>&1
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
# added on blue is copied to green.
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
        within 30 logged "$blue" "failover port 8445 open" || return 1
    AT_IP=$two start_server "$green" "${member[@]}" "PANEL_HOSTNAME=$SMOKE_ID-$green" \
        FAILOVER_NAME=green "FAILOVER_PRIMARY=$primary" "FAILOVER_JOIN_TOKEN=$token"
    check "blue/green: the green server starts" wait_ready "$green" || return 1
    check "blue/green: green joins as a replica" within 60 role_is "$green" replica || return 1
    check "blue/green: a VPN user is added on blue" add_user "$blue"
    check "blue/green: the user is copied to green" \
        within 30 server_exec "$green" grep -q "^$SMOKE_USER:" /config/ocpasswd
}

# blue_green_promote <blue> <green> <green address> <password> [<blue's name>
# <green's name>] has the owner sign in to green's panel with the password the
# cluster shares and promote green on its Failover page; green takes the
# primary's role and blue becomes its replica. The checks call the servers by
# the names.
blue_green_promote() {
    local blue=$1 green=$2 two=$3 password=$4 from=${5:-blue} to=${6:-green}
    local out csrf base=https://$SMOKE_ID-$2:8443
    local -a web=(client_exec bgc curl -sS -m 30 --cacert "/tmp/$green-ca.pem"
        --resolve "$SMOKE_ID-$green:8443:$two" -b "/tmp/$green.jar" -c "/tmp/$green.jar")
    check "blue/green: the owner signs in to $to's panel with the cluster's password" \
        panel_sign_in "$green" bgc "$password" || return 1
    out=$("${web[@]}" "$base/failover" 2>&1)
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" "$base/failover/promote" 2>&1)
    check "blue/green: $to's Failover page takes the promotion" \
        test "$out" == "303 $base/failover?done=promoting"
    check "blue/green: $to becomes the primary" within 60 role_is "$green" primary || return 1
    check "blue/green: $from becomes its replica" within 30 role_is "$blue" replica
}

# connections_are <server> <number> passes when ocserv in the server has that
# many connections of the test's user.
connections_are() {
    local out
    out=$(server_exec "$1" occtl show users 2>&1)
    [[ $(printf '%s\n' "$out" | grep -c " $SMOKE_USER ") == "$2" ]] && return 0
    printf '%s\n' "$out"
    return 1
}

# Blue/green upgrades on one host, as the how-to sets them up: the new
# container, green, joins the old one's cluster with a join token, the owner
# promotes it on its Failover page, and the old one, blue, goes. With
# keepalived beside each, the floating address follows the promotion, and a
# client on blue goes on with its session on green. The user signs in again
# there, blue is promoted back, and the client goes on at blue with its
# address, although blue still had its side of the first connection. Each
# server ends such a side by itself. With HAProxy in front,
# PROXY_PROTOCOL=true and blue the only server it uses while blue is up,
# blue stops with its drain time: its session lasts into the drain while a
# new client goes to green, and then goes on there too.
smoke_blue_green() {
    local ON_NET=$FAILOVER_NET out started took stopper address process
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
        within 30 has_vip bgk1 "$vip" || return 1
    if address=$(VIA=$vip connect bgd bgk1); then
        pass "blue/green: a client connects to blue through the floating address"
    else
        fail "blue/green: a client connects to blue through the floating address" "$address"
    fi
    process=$(client_process bgd)
    blue_green_promote bgk1 bgk2 "$two" "$password" || return 1
    check "blue/green: the floating address follows the promotion to green" \
        within 30 has_vip bgk2 "$vip" || return 1
    check "blue/green: blue leaves it" within 10 lacks_vip bgk1 "$vip"
    check "blue/green: the client goes on with its session" within 60 went_on bgd "$process" "$address"
    out=$(server_exec bgk2 occtl show users 2>&1)
    check "blue/green: green serves the session" contains "$out" "$SMOKE_USER"
    disconnect bgd >/dev/null 2>&1
    out=$(VIA=$vip connect bgd bgk2)
    check "blue/green: the user signs in again on green and gets the same address" test "$out" == "$address"
    process=$(client_process bgd)
    blue_green_promote bgk2 bgk1 "$one" "$password" green blue || return 1
    check "blue/green: the floating address goes back to blue" within 30 has_vip bgk1 "$vip" || return 1
    check "blue/green: the client goes on there with the same address" \
        within 60 went_on bgd "$process" "$address"
    check "blue/green: blue has only this connection of the user" within 10 connections_are bgk1 1
    check "blue/green: green ends its side of the connection that went back" within 75 connections_are bgk2 0
    disconnect bgd >/dev/null 2>&1
    for name in ka-bgk1 ka-bgk2 bgk1 bgk2; do
        "$ENGINE" rm -f "$SMOKE_ID-$name" >/dev/null 2>&1
    done

    blue_green_found bgh1 bgh2 "$one" "$two" "$password" PROXY_PROTOCOL=true DTLS=false \
        SERVER_DRAIN_MS=8000 || return 1
    "$ENGINE" run -d --name "$SMOKE_ID-bglb" --network "$FAILOVER_NET" --ip "$lb" "$CLIENT_IMAGE" \
        "${STAY_UP[@]}" >/dev/null
    check "blue/green: haproxy installed" add_packages bglb haproxy || return 1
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
    if address=$(connect_via "$lb" bgd bgh1); then
        pass "blue/green: a client connects through haproxy"
    else
        fail "blue/green: a client connects through haproxy" "$address"
    fi
    process=$(client_process bgd)
    out=$(server_exec bgh1 occtl show users 2>&1)
    check "blue/green: blue serves it" contains "$out" "$SMOKE_USER"
    blue_green_promote bgh1 bgh2 "$two" "$password" || return 1
    started=$(date +%s)
    "$ENGINE" stop -t 30 "$SMOKE_ID-bgh1" >/dev/null 2>&1 &
    stopper=$!
    sleep 4
    # podman runs no command in a container it is stopping, so the client and
    # green tell who serves the session.
    out=$(server_exec bgh2 occtl show users 2>&1)
    check "blue/green: blue's session lasts into its drain time" went_on bgd "$process" "$address"
    check "blue/green: and is not on green yet" lacks "$out" "$SMOKE_USER"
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
    check "blue/green: then blue's client goes on through haproxy, on green" \
        within 60 went_on bgd "$process" "$address"
    for name in bgc bgd bglb bgh1 bgh2; do
        "$ENGINE" rm -f "$SMOKE_ID-$name" >/dev/null 2>&1
    done
    "$ENGINE" network rm "$FAILOVER_NET" >/dev/null 2>&1
    return 0
}

# failover_says <server> <address> <text> passes when the server's Failover
# page, fetched from the client bgc signed in to it, contains the text.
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
# made on green is copied to it.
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
    check "versions: a change made on green is copied to blue once both run this image" \
        within 30 server_exec bvo1 test -e /config/config-per-user/versions
    for name in bgc bvo1 bvo2; do
        "$ENGINE" rm -f "$SMOKE_ID-$name" >/dev/null 2>&1
    done
    "$ENGINE" network rm "$FAILOVER_NET" >/dev/null 2>&1
    return 0
}

# section <function> [<argument>...] runs one group of checks where -e does
# not apply, so a failed check reports and the run goes on. A group that
# returns non-zero after a failed check of its own has that failure
# counted already; one that returns non-zero without one counts as a
# failure of its own.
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
    section smoke_defaults
    section smoke_pq
    section smoke_fips
    section smoke_upgrades
    section smoke_otp
    section smoke_panel
    section smoke_panel_codes
    section smoke_panel_restart
    section smoke_sessions
    section smoke_packet_bursts
    section smoke_portal
    section smoke_public_addresses
    section smoke_web_apps
    section smoke_app_checks
    section smoke_device_check
    section smoke_domain_names
    section smoke_sso
    section smoke_onboarding
    section smoke_blocklist
    section smoke_crowdsec
    section smoke_ids
    section smoke_ids_actions
    section smoke_iptables
    section smoke_countries
    section smoke_attacks
    section smoke_alerts
    section smoke_metrics
    section smoke_api
    section smoke_other_servers
    section smoke_backups
    section smoke_quotas
    section smoke_group_pool
    section smoke_sign_in_groups
    section smoke_sites
    section smoke_sites_by_hand
    section smoke_site_routes
    section smoke_ipsec
    section smoke_balancer
    section smoke_certificates
    section smoke_panel_certificates
    section smoke_own_ca
    section smoke_ca_rotation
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
        [[ $out == *"serving https on port 8443"* ]] && break
        sleep 1
    done
    check "panel: first admin created with a one-time password" contains "$out" \
        "first admin 'admin' created as owner; one-time password: "
    check "panel: web process connected to the helper" contains "$out" "web process running as uid"
    check "panel: web process serves HTTPS" contains "$out" "serving https on port 8443"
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
    # and goes to the running server with a reload.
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

    # c2 may open the panel but is not on a trusted network: a password alone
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
    check "panel: the dashboard shows the VPN server running" contains "$out" '<div class="stat-v stat-v-ok">Running</div>'
    check "panel: the top bar has the notifications bell" contains "$out" 'data-notify-button'
    out=$("${web[@]}" "$base/api/notifications" 2>&1)
    check "panel: the bell's list is served as JSON" contains "$out" '"unread":'
    out=$("${web[@]}" "$base/notifications/all" 2>&1)
    check "panel: the Notifications page opens" contains "$out" '<h1 class="h1">Notifications</h1>'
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
    check "panel: the panel writes the user's hash as SHA-512-crypt with 200,000 rounds" contains \
        "$(server_exec panel cat /config/ocpasswd 2>&1)" 'panel-made:*:$6$rounds=200000$'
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
    check "panel: the locked user keeps a marked password" contains "$out" 'panel-made:*:!$6$rounds=200000$'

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
    check "panel: the Bans page states the running ban score" contains "$out" "when its points get to 40"
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    # ocserv lets a banned address in one of the server's own networks connect.
    check "panel: the Bans page says that ocserv does not refuse c3's address" contains "$out" \
        '>Not refused</span>'
    check "panel: c3 connects all the same" connect c3 panel
    disconnect c3 >/dev/null 2>&1
    out=$("${web[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: $base" \
        --data-urlencode "csrf=$csrf" --data-urlencode "address=$banned" "$base/bans/unban" 2>&1)
    check "panel: lifting the ban is confirmed" test "$out" == "303 $base/bans?done=1"
    out=$(server_exec panel occtl --json show ip bans 2>&1)
    check "panel: ocserv no longer bans the address" lacks "$out" "\"$banned\""
    out=$(server_exec panel cat /config/panel/audit.log 2>&1)
    check "panel: audit log records the lifted ban" contains "$out" "lifted the ban on $banned"
    out=$("${web[@]}" "$base/audit" 2>&1)
    check "panel: the Audit log page shows the lifted ban" contains "$out" "Lifted the ban on $banned"

    # An address outside the server's networks is refused until its ban ends.
    local far_ip=198.51.100.50
    check "panel: c3 gets an address outside the server's networks" call_outside c3 panel "$far_ip"
    check "panel: wrong passwords get that address banned" guess_until_banned c3 panel "$far_ip"
    out=$("${web[@]}" "$base/bans" 2>&1)
    check "panel: the Bans page lists it" contains "$out" "<td class=\"mono\">$far_ip</td>"
    check "panel: the Bans page does not say that ocserv lets it connect" lacks "$out" '>Not refused</span>'
    check_fails "panel: ocserv refuses the banned address" connect c3 panel
    check "panel: its ban is lifted" server_exec panel occtl unban ip "$far_ip"
    check "panel: c3 connects from it again" connect c3 panel
    disconnect c3 >/dev/null 2>&1
    check "panel: c3 has its own address again" call_inside c3 panel "$far_ip"

    # The live events contain the connects and disconnects the session script
    # recorded, and the refused sign-ins and the ban the log relay found in
    # ocserv's log, whose lines still go into the container log.
    local banned_row="\"name\":\"$banned\",\"name_mono\":true,\"user_link\":null,\"state\":{\"label\":\"Banned\""
    local user_row="\"name\":\"$SMOKE_USER\",\"name_mono\":false,\"user_link\":\"/users/$SMOKE_USER/settings\",\"state\":{\"label\":"
    local refused_row="\"name\":\"$SMOKE_USER\",\"name_mono\":false,\"user_link\":null,\"state\":{\"label\":"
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
    check "panel: the live events show a refused sign-in" contains "$out" "${refused_row}\"Sign-in failed\""
    check "panel: the live events say why the sign-in was refused" contains "$out" \
        '"reasons":["Wrong password"]'
    check "panel: the live events show the ban" contains "$out" "$banned_row"
    check "panel: the live events say that ocserv does not refuse c3's address" contains "$out" \
        '"reasons":["Not refused: the address is in this server'
    out=$(server_logs panel)
    check "panel: with the location checks on, VPN users connect" contains "$out" \
        "user $SMOKE_USER connected from"
    check "panel: the helper replied to every connect's location check" lacks "$out" \
        "without a location check"
    out=$(server_exec panel env USERNAME="$SMOKE_USER" IP_REAL=203.0.113.5 \
        ocpanel check-location 2>&1; echo "exit $?")
    check "panel: ocpanel check-location gets the helper's reply" test "$out" == "exit 0"
    out=$("${web[@]}" "$base/bans/locations" 2>&1)
    # The panel downloads the data five minutes after its start.
    check "panel: the Bans page shows the location checks on, or waiting for their data" matches "$out" \
        'pill-warn[^>]*>Waiting for data<|pill-ok[^>]*>On<'
    check "panel: the Bans page locks the setting LOCATION_CHECKS makes" contains "$out" \
        "LOCATION_CHECKS</span> in the container's environment."
    out=$("${web[@]}" "$base/" 2>&1)
    check "panel: the dashboard lists recent events" contains "$out" 'data-kind="ban">'
    out=$(server_logs panel)
    check "panel: ocserv's log still goes into the container log" contains "$out" \
        "failed authentication for '$SMOKE_USER'"
    out=$(server_exec panel stat -c "%U %a" /run/ocserv/panel-events 2>&1)
    check "panel: the event spool is root's, mode 700" test "$out" == "root 700"
    check "panel: and the helper empties it" within 20 server_exec panel sh -c \
        'ls -A /run/ocserv/panel-events; [ -z "$(ls -A /run/ocserv/panel-events)" ]'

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
        "suricata -V" "iptables-legacy --version" "bash --version" "tini --version"; do
        # shellcheck disable=SC2086
        check "emulated: $tool" "$ENGINE" run --rm "${platform[@]}" --entrypoint ${tool%% *} "$IMAGE" ${tool#* }
    done
    # charon prints its version only with a configuration file it can read.
    check "emulated: charon --version" "$ENGINE" run --rm "${platform[@]}" -e STRONGSWAN_CONF=/tmp/empty \
        --entrypoint sh "$IMAGE" -c ': >/tmp/empty && /usr/lib/strongswan/charon --version'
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
# port on, opened by the host name they respond to, as from the internet.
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
        check "security: ZAP's baseline accepts every response on port $port" \
            zap_port "$host" "$ip" "https://$host:$port/" "$port"
        check "security: testssl.sh finds no weakness on port $port" testssl_port "$host" "$ip" "$port"
    done
    check "security: ZAP's baseline accepts every response on the metrics port" \
        zap_port "$host" "$ip" "http://$host:8447/" 8447
    stop_server security
}

# Removes what the security mode made, and gives its reports back to the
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

# The Debian packages that ocserv's own tests and their build need.
readonly OCSERV_TEST_PACKAGES=(build-essential meson ninja-build pkg-config ca-certificates
    libgnutls28-dev nettle-dev libev-dev libreadline-dev protobuf-c-compiler gperf libtasn1-bin libpam0g-dev
    liblz4-dev libseccomp-dev libnl-route-3-dev libkrb5-dev libradcli-dev libcurl4-gnutls-dev libcjose-dev
    libjansson-dev liboath-dev libprotobuf-c-dev libtalloc-dev libllhttp-dev
    iperf3 libuid-wrapper libpam-wrapper libnss-wrapper libsocket-wrapper gss-ntlmssp haproxy iputils-ping
    freeradius freeradius-utils gawk gnutls-bin iproute2 procps jq tcpdump ipcalc-ng faketime
    openconnect vpnc-scripts nftables iptables python3 curl openssl netcat-openbsd ncat psmisc file ronn
    oathtool)

# own_tests <off|on> compiles ocserv in the container and runs its tests, with
# packet-bursts off or on in each test whose configuration does not set it.
# The tests mostly wait, so more run at once than there are processors. One
# that fails beside the others runs again alone, and counts only when it fails
# there too.
own_tests() {
    "$ENGINE" exec "$SMOKE_ID-ocserv" bash -euc '
        cp -a /tmp/ocserv "/tmp/bursts-$1"
        cd "/tmp/bursts-$1"
        if [[ $1 == on ]]; then
            sed -i "s/^\tc->has_rekey_time = 1;/\tc->packet_bursts = c->has_packet_bursts = 1;\n&/" src/config.c
            grep -q "c->packet_bursts = " src/config.c
        fi
        meson setup build --buildtype=debugoptimized -Dpam=enabled -Dradius=enabled -Dliboath=enabled \
            -Dlibnl=enabled -Dseccomp=enabled -Dtests=true >setup.log 2>&1 || { tail -n 40 setup.log; exit 1; }
        meson compile -C build >compile.log 2>&1 || { tail -n 60 compile.log; exit 1; }
        meson test -C build --no-rebuild --num-processes 8 >test.log 2>&1 && exit
        mapfile -t failed < <(jq -r "select(.result | IN(\"OK\", \"SKIP\", \"EXPECTEDFAIL\") | not)
            | .name | sub(\".* / \"; \"\")" build/meson-logs/testlog.json)
        ((${#failed[@]} > 0)) || { tail -n 40 test.log; exit 1; }
        printf "failed beside others: %s\n" "${failed[*]}"
        meson test -C build --no-rebuild --num-processes 1 --logbase alone --print-errorlogs "${failed[@]}"
        ' bash "$1"
}

# own_results <off|on> prints how many of those tests passed, and which ones
# the host lacks something for. Returns non-zero unless more than a hundred
# passed.
own_results() {
    "$ENGINE" exec "$SMOKE_ID-ocserv" jq -ers '
        def named($result): map(select(.result == $result) | .name | sub(".* / "; ""));
        "\(named("OK") | length) passed, skipped: \(named("SKIP") | join(" "))",
        (named("OK") | length > 100)' "/tmp/bursts-$1/build/meson-logs/testlog.json"
}

# lists_multipath succeeds when ss lists a multipath listener that is open in
# the container. ss reads them through the kernel's module mptcp_diag, which
# Ubuntu has in a package of its own. Without it, ss prints nothing and exits
# with 0.
lists_multipath() {
    "$ENGINE" exec "$SMOKE_ID-ocserv" python3 -Ic 'import socket, subprocess, sys
try:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_MPTCP)
except OSError as error:
    sys.exit(f"this kernel opens no multipath listener: {error}")
listener.bind(("127.0.0.1", 0))
listener.listen()
here = f":{listener.getsockname()[1]}"
found = subprocess.run(["ss", "-H", "-n", "-M", "-l", f"sport = {here}"], capture_output=True, text=True, check=True)
sys.exit(0 if here in found.stdout else "ss lists no multipath listener")'
}

ocserv_cleanup() {
    smoke_cleanup
    "$ENGINE" image rm "$SMOKE_ID-source" >/dev/null 2>&1
    return 0
}

# ocserv's own tests, on the source the image's ocserv is compiled from, with
# Debian's GnuTLS. They make network devices and network namespaces, so their
# container is a privileged one. They run once with ocserv's defaults and once
# with packet-bursts on, as the image has it.
run_ocserv() {
    local bursts name=$SMOKE_ID-ocserv
    select_engine
    SMOKE_CLEANUP=ocserv_cleanup
    check "ocserv: its release is fetched, verified and patched" "$ENGINE" build --target ocserv-source \
        --build-arg "OCSERV_VERSION=${OCSERV_VERSION:-latest}" -t "$SMOKE_ID-source" "$REPO" || return 1
    "$ENGINE" create --name "$SMOKE_ID-source" "$SMOKE_ID-source" true >/dev/null
    "$ENGINE" cp "$SMOKE_ID-source:/usr/src/ocserv" "$T/ocserv"
    "$ENGINE" run -d --name "$name" --privileged --pids-limit -1 "$DEBIAN_CLIENT_IMAGE" "${STAY_UP[@]}" >/dev/null
    "$ENGINE" cp "$T/ocserv" "$name:/tmp/ocserv"
    check "ocserv: what its tests need is installed" "$ENGINE" exec -e DEBIAN_FRONTEND=noninteractive "$name" sh -ec '
        echo "Acquire::Retries \"3\";" >/etc/apt/apt.conf.d/retries
        apt-get update -qq
        apt-get install -y -qq --no-install-recommends "$@"' sh "${OCSERV_TEST_PACKAGES[@]}" || return 1
    # test-listen-mptcp skips itself where ss reports an error for -M.
    if ! lists_multipath >/dev/null 2>&1; then
        note "ocserv: ss cannot list multipath listeners on this kernel, so ocserv's test of them is skipped"
        "$ENGINE" exec -i "$name" sh -ec 'cat >/usr/local/bin/ss; chmod 0755 /usr/local/bin/ss' <<'EOF'
#!/bin/sh
case " $* " in
    *" -M "*) exit 1 ;;
esac
exec /usr/bin/ss "$@"
EOF
    fi
    for bursts in off on; do
        check "ocserv: its own tests pass with packet-bursts $bursts" own_tests "$bursts" || continue
        check "ocserv: more than a hundred of them ran" own_results "$bursts" || continue
        note "ocserv, packet-bursts $bursts: $(own_results "$bursts" | head -n 1)"
    done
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
    ocserv)
        section run_ocserv
        summary
        ;;
    *)
        printf 'usage: %s unit | smoke <image> | emulated <image> | security <image> | ocserv\n' "$0" >&2
        exit 2
        ;;
esac
