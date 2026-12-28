#!/bin/bash
# The security assessment before a release, of IMAGE as the internet sees
# it. A server of IMAGE runs with the admin panel, the user portal, the web
# apps' port and the metrics port on, on a network of its own, and every
# client connects to it by its host name. Its owner publishes a stand-in host to
# a VPN user as two web apps, one of them at a host name of its own, a
# terminal, two desktops and four file shares, registers a single sign-on app,
# and makes an api token and a directory's scim token, so the scans and the
# checks meet what the portal opens. Two more web apps are on its volume from
# its second start on, one that opens on a compliant device alone and one that
# takes a passkey or one-time code, beside what Entra ID said about two devices.
# Its first start finds the volume empty, as a new server's does. VPN
# clients with those devices' certificates connect to it, and the checks go
# through one of them to the page inside the VPN that finds a device out. The
# VPN port has to reply to a stranger, one with a
# made-up cookie included, as an empty web server does, since camouflage
# hides it as on every new server. ZAP spiders and actively scans the portal,
# the web apps' port and the app at its own host name signed in as that VPN
# user and the panel signed in as the owner, kept away from the pages that
# sign in or out, change a password or change admins, so a scan cannot end
# its own session or lock its account, and then the panel's Log streaming
# page on a server started again on a new volume. A third server, so that
# nothing the active scans changed remains, takes the rest with camouflage
# off: nuclei and nikto on every port signed out, and the checks a scanner
# cannot judge: cookie attributes, session fixation, forms sent from
# elsewhere or without the session's token, every form on the owner's pages
# and one built from each route's handler sent again as a viewer, and those
# of the pages only owners see as an operator, each route getting as far as
# its role check, every route of the portal and the web apps' port signed
# out, the sockets of terminals, desktops and file shares, what a file share's
# page never sends, the web apps' proxy, the way into an app at its own host
# name, the check of a user's device and its page inside the VPN, which the
# three scanners scan too, the single sign-on provider's refusals and code
# flow, the scim and api tokens, the pages that show and change other servers,
# to which panel_attack.py replies as servers whose owner lost control of
# them, path traversal, body limits, methods, the
# metrics port, the sign-in lockout and, last, user names in the shape of a log
# line and the cookies of saved VPN sessions, over restarts of that server. On a
# fourth server the VPN user
# has one-time codes, for the app that takes one. A fifth gives its clients the
# DNS servers of dns_attack.py, whose replies open what the firewall's rules
# name by a domain name: forged and broken ones have to open nothing, and one
# client's floods of names must not keep the others' replies waiting. A sixth
# runs Suricata against what packet_attack.py sends, and the last is in a
# cluster with a second server, whose failover port failover_attack.py tries as
# a stranger, as a witness and as a server its owner removed. semgrep
# reads the ocpanel source the image was built from. judge.py checks each
# scanner's findings against accepted.tsv.
#
# tools/security/assess.sh IMAGE OCPANEL_SOURCE
#
# OCPANEL_SOURCE is the directory of that ocpanel source. CONTAINER_ENGINE
# chooses podman or docker, podman when it is installed. Every report goes to
# SECURITY_REPORTS, security-assessment in the working directory by default.
# Prints a line per step and per check; the status is 1 when a check fails or
# a finding is not accepted.
set -uo pipefail

TOOLS=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
TESTS=$(cd "$TOOLS/../../tests" && pwd)
readonly TOOLS TESTS
readonly ZAP=ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c
readonly NUCLEI=docker.io/projectdiscovery/nuclei:v3.11.1@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb
readonly NIKTO=ghcr.io/sullo/nikto:2.6.1@sha256:2ea1d2107af52638445807059f8ae2877b9fb8aed7792771dd1dc1d31c5016dd
readonly SEMGREP=docker.io/semgrep/semgrep:1.187.0@sha256:0c8dfa7aa1ca8c50233ec9110e8cd88d139dedd603d56507493f74c6f4b3e062
readonly CURL=docker.io/curlimages/curl:8.23.0@sha256:3fb7e13e5d179a845c97d78204f3f1064d1907037f26a3ebf91710571151fd93
readonly ALPINE=docker.io/library/alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
# The threads of ZAP's active scan. Its rule for scripts that write a request
# into their page opens a browser of about 300 MB for each, and ZAP's default
# of two threads a processor fills the memory of a host with many processors.
readonly ZAP_THREADS=8
# That rule. It loads a page again for each field, button and block on it, so
# it scans each port before the other rules, whose forms add entries to the
# lists the pages show.
readonly ZAP_BROWSER_RULE=40026
# A private range none of tests/run.sh's networks takes. The server and each
# signed-in client have fixed addresses, so locking or banning one leaves the
# others alone; the scanners take addresses from the start of the range.
readonly SUBNET=10.89.78.0/24
readonly TARGET=10.89.78.10
readonly OWNER_IP=10.89.78.50
readonly VIEWER_IP=10.89.78.51
readonly OPERATOR_IP=10.89.78.52
readonly USER_IP=10.89.78.53
# Where the VPN clients on two users' devices connect from, and the server's
# own address in their tunnels, the first of the VPN's pool.
readonly LAPTOP_IP=10.89.78.54
readonly TABLET_IP=10.89.78.55
readonly INSIDE=192.168.255.1
# What Entra ID knows those devices by: the laptop, which it lists as
# compliant, and the tablet, which it does not. A device's user can choose its
# name, so each name ends with markup that no page may take for its own.
readonly LAPTOP=0b2f4f0e-8a5e-4a37-9d1c-2f6f6f0f7a11
readonly TABLET=e5a80c37-91bd-4f2e-8c65-0a7b3d14f9c8
readonly MARKUP='"><script>alert(1)</script>'
readonly LOCK_IP=10.89.78.60
# Someone who has no account here, and is no member of the server's cluster.
readonly GUEST_IP=10.89.78.61
# The stand-in for the internal hosts the portal opens.
readonly INTERNAL=10.89.78.20
# The second server of a cluster.
readonly SECOND_IP=10.89.78.11
readonly HOST=ocsec.test
readonly VPN=4443
readonly PANEL=8443
readonly PORTAL=8444
readonly FAILOVER=8445
readonly METRICS=8447
readonly APPS=8448
# Host names of their own for two of the web apps, one listed for each VPN
# user, and one where no app opens.
readonly NAMED=named.$HOST
readonly OTHERS=others.$HOST
readonly NOBODY=nobody.$HOST
# What gives a client the server's address for each of these names.
readonly -a NAMES=(--add-host "$HOST:$TARGET" --add-host "$NAMED:$TARGET" --add-host "$OTHERS:$TARGET"
    --add-host "$NOBODY:$TARGET")
readonly PORTAL_URL=https://$HOST:$PORTAL
readonly APPS_URL=https://$HOST:$APPS
readonly NAMED_URL=https://$NAMED:$APPS
readonly OTHERS_URL=https://$OTHERS:$APPS
readonly NOBODY_URL=https://$NOBODY:$APPS
# Where the single sign-on app would be, on names no resolver has.
readonly APP_CALLBACK=https://app.example/callback
readonly APP_SIGNED_OUT=https://app.example/signed-out

IMAGE=${1:-}
OCPANEL_SOURCE=${2:-}
if [[ -z $IMAGE || ! -f $OCPANEL_SOURCE/src/app.rs ]]; then
    printf 'usage: %s IMAGE OCPANEL_SOURCE (the ocpanel source directory IMAGE was built from)\n' "$0" >&2
    exit 2
fi
OCPANEL_SOURCE=$(cd "$OCPANEL_SOURCE" && pwd)
readonly IMAGE OCPANEL_SOURCE
if [[ -n ${CONTAINER_ENGINE:-} ]]; then
    ENGINE=$CONTAINER_ENGINE
elif command -v podman >/dev/null 2>&1; then
    ENGINE=podman
else
    ENGINE=docker
fi
readonly ENGINE
REPORTS=${SECURITY_REPORTS:-$PWD/security-assessment}
readonly REPORTS
readonly NAME=ocassess-$$
readonly NET=ocassess-$$
WORK=$(mktemp -d)
readonly WORK
PASSED=0
FAILED=0

step() { printf '%s step %s\n' "$(date -u +%H:%M:%S)" "$*"; }

# result <PASS|FAIL> <check> <detail>
result() {
    if [[ $1 == PASS ]]; then
        PASSED=$((PASSED + 1))
    else
        FAILED=$((FAILED + 1))
    fi
    printf '%s %s: %s\n' "$1" "$2" "$3"
}

# drop <container>...: removes each of these that exists. podman removes none
# of the containers one call names when one of them does not exist.
drop() {
    local name
    for name in "$@"; do "$ENGINE" rm -f "$name" >/dev/null 2>&1; done
}

# Runs every step whatever the steps before it returned.
cleanup() {
    step "cleanup"
    for client in "$WORK"/web-*; do drop "$NAME-${client##*/}"; done
    drop "$NAME-laptop" "$NAME-tablet" "$NAME-guest" "$NAME-second" "$NAME" "$NAME-internal"
    "$ENGINE" network rm "$NET" >/dev/null 2>&1
    for volume in "$NAME-config" "$NAME-second-config"; do "$ENGINE" volume rm -f "$volume" >/dev/null 2>&1; done
    [[ -n $WORK && -d $WORK ]] && rm -rf -- "$WORK"
    # Scanners running as their own users leave files owned by mapped ids.
    [[ $ENGINE == podman ]] && podman unshare chown -R 0:0 "$REPORTS" >/dev/null 2>&1
    step "cleanup done; reports in $REPORTS"
}
trap cleanup EXIT

mkdir -p "$WORK/secrets" "$REPORTS" || exit 1
chmod 0755 "$WORK" "$WORK/secrets"
chmod 0777 "$REPORTS" || exit 1
step "assessing $IMAGE with $ENGINE, reports in $REPORTS"
for image in "$ZAP" "$NUCLEI" "$NIKTO" "$SEMGREP" "$CURL" "$ALPINE"; do
    "$ENGINE" pull --quiet "$image" >/dev/null || { step "pull FAIL $image"; exit 1; }
done

OWNER_PASSWORD=$(openssl rand -hex 16)
USER_PASSWORD=$(openssl rand -hex 16)
NEW_PASSWORD=$(openssl rand -hex 16)
FILES_PASSWORD=$(openssl rand -hex 16)
readonly OWNER_PASSWORD USER_PASSWORD NEW_PASSWORD FILES_PASSWORD
printf '%s\n' "$OWNER_PASSWORD" >"$WORK/secrets/admin-password"
chmod 0644 "$WORK/secrets/admin-password"

# start_internal: the stand-in internal host. Its web app replies to any
# request with the names of the cookies sent to it and whether an
# Authorization header or one of Cloudflare Access's was, and repeats nothing
# else, so a scan through the proxy finds what the proxy does with a request.
# file_host.sh makes its file shares, whose password is FILES_PASSWORD.
start_internal() {
    printf '%s\n' \
        'import http.server' \
        '' \
        '' \
        'class Report(http.server.BaseHTTPRequestHandler):' \
        '    protocol_version = "HTTP/1.1"' \
        '' \
        '    def log_message(self, *args):' \
        '        pass' \
        '' \
        '    def report(self):' \
        '        self.rfile.read(int(self.headers.get("Content-Length") or 0))' \
        '        sent = self.headers.get("Cookie", "").split(";")' \
        '        names = sorted(one.split("=", 1)[0].strip() for one in sent if "=" in one)' \
        '        authorization = "sent" if self.headers.get("Authorization") else "none"' \
        '        access = "sent" if any(one.lower().startswith("cf-access-") for one in self.headers) else "none"' \
        '        lines = ["cookies: " + (" ".join(names) or "none"), "authorization: " + authorization]' \
        '        lines.append("access: " + access)' \
        '        body = ("\n".join(lines) + "\n").encode()' \
        '        self.send_response(200)' \
        '        self.send_header("Content-Type", "text/plain; charset=utf-8")' \
        '        self.send_header("Content-Length", str(len(body)))' \
        '        self.end_headers()' \
        '        self.wfile.write(body)' \
        '' \
        '    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = report' \
        '' \
        '' \
        'http.server.ThreadingHTTPServer(("0.0.0.0", 8080), Report).serve_forever()' \
        >"$WORK/internal_app.py"
    chmod 0644 "$WORK/internal_app.py"
    # It sends packets it makes itself, too, as a host outside the VPN could.
    "$ENGINE" run -d --name "$NAME-internal" --network "$NET" --ip "$INTERNAL" --cap-add NET_ADMIN --cap-add NET_RAW \
        -v "$WORK/internal_app.py:/internal_app.py:ro" -v "$TESTS:/tests:ro" -v "$TOOLS:/tools:ro" "$ALPINE" \
        sh -c 'trap "exit 0" TERM; while :; do sleep 1 & wait $!; done' >/dev/null || return 1
    "$ENGINE" exec "$NAME-internal" apk add --no-cache --quiet python3 openssh-server openssh-keygen \
        samba-server samba-common-tools >/dev/null || return 1
    "$ENGINE" exec "$NAME-internal" sh /tests/file_host.sh "$FILES_PASSWORD" || return 1
    "$ENGINE" exec -d "$NAME-internal" python3 /internal_app.py
}

# make_seed: a CA and the certificate it issues for each of the two devices, in
# the folder devices, and what every server finds on its volume at its second
# start, in the folder seed: what Entra ID said about the devices when they
# were last looked up, and two web apps, needs, which opens on a compliant
# device alone, and coded, which takes a passkey or one-time code. The panel
# lets an app begin to need a device only while lookups work, and the servers
# here cannot contact Microsoft.
make_seed() {
    local folder=$WORK/devices panel=$WORK/seed/panel name=${MARKUP//\"/\\\"} device id now
    local -a key=(-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes)
    mkdir -p "$folder" "$panel" || return 1
    openssl req -x509 "${key[@]}" -days 2 -subj "/CN=Scan devices" -keyout "$folder/ca-key.pem" \
        -out "$folder/ca-cert.pem" 2>/dev/null || return 1
    printf 'extendedKeyUsage=clientAuth\n' >"$folder/device.ext"
    for device in "laptop $LAPTOP" "tablet $TABLET"; do
        read -r device id <<<"$device"
        openssl req "${key[@]}" -subj "/CN=$id" -keyout "$folder/$device-key.pem" -out "$folder/$device.csr" \
            2>/dev/null || return 1
        openssl x509 -req -in "$folder/$device.csr" -CA "$folder/ca-cert.pem" -CAkey "$folder/ca-key.pem" \
            -CAcreateserial -days 2 -extfile "$folder/device.ext" -out "$folder/$device-cert.pem" 2>/dev/null || return 1
    done
    now=$(date +%s)
    printf '{"%s":{"found":{"at":%s,"standing":{"state":"compliant"},"name":"laptop%s","system":""}},' \
        "$LAPTOP" "$now" "$name" >"$panel/device-results.json"
    printf '"%s":{"found":{"at":%s,"standing":{"state":"not_compliant"},"name":"tablet%s","system":""}}}\n' \
        "$TABLET" "$now" "$name" >>"$panel/device-results.json"
    printf '{"needs":{"title":"Scan needs","target":"http://%s:8080/needs/","users":["scanuser","otheruser"],' \
        "$INTERNAL" >"$panel/web-apps.json"
    printf '"checks":{"device":true}},"coded":{"title":"Scan coded","target":"http://%s:8080/coded/",' \
        "$INTERNAL" >>"$panel/web-apps.json"
    printf '"users":["scanuser"],"checks":{"confirm":1}}}\n' >>"$panel/web-apps.json"
}

# What a container that runs as a server needs.
readonly -a AS_SERVER=(--cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add KILL
    --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE --cap-add NET_RAW --cap-add SETGID --cap-add SETUID
    --security-opt no-new-privileges:true --read-only --tmpfs /run --tmpfs /tmp
    --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1
    --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0)

# serving <starts>: waits until the server's log shows the portal served after
# that many starts.
serving() {
    for _ in $(seq 1 90); do
        (($("$ENGINE" logs "$NAME" 2>&1 | grep -c "serving the VPN user portal on port $PORTAL") >= $1)) && return 0
        sleep 2
    done
    return 1
}

# start_server [run arguments]: a server of IMAGE at TARGET on a new config
# volume, with the panel, the portal, which brings the web apps' port, and the
# metrics port on, and the VPN users scanuser and otheruser. Its first start
# finds the volume empty, as a new server's does, and its second one the files
# of the folder seed. The names of Microsoft's services lead back into it,
# where nothing listens.
start_server() {
    drop "$NAME-laptop" "$NAME-tablet" "$NAME"
    "$ENGINE" volume rm -f "$NAME-config" >/dev/null 2>&1
    # The hardware address stays the same when the container restarts, too.
    "$ENGINE" run -d --name "$NAME" --hostname "$NAME" --network "$NET" --ip "$TARGET" --mac-address 02:6f:63:00:00:0a \
        --add-host login.microsoftonline.com:127.0.0.1 --add-host graph.microsoft.com:127.0.0.1 \
        -e DEVICE_CHECK_TENANT=example.com -e DEVICE_CHECK_CLIENT_ID=3d6f0b1c-52a7-4e98-b0c4-8f1e7a925d60 \
        -e DEVICE_CHECK_CLIENT_SECRET=scan-device-secret "${AS_SERVER[@]}" \
        -v "$NAME-config:/config" -v "$WORK/secrets:/secrets:ro" -e "SRV_CN=$HOST" -e PANEL_ENABLED=true \
        -e "PANEL_ALLOWED_NETWORKS=$SUBNET" -e "PANEL_LAN_NETWORKS=$SUBNET" \
        -e PANEL_ADMIN_PASSWORD_FILE=/secrets/admin-password -e PANEL_PORTAL_ENABLED=true \
        -e "METRICS_PORT=$METRICS" -e "METRICS_NETWORKS=$SUBNET" "$@" "$IMAGE" >/dev/null || return 1
    serving 1 || return 1
    "$ENGINE" stop -t 30 "$NAME" >/dev/null || return 1
    "$ENGINE" run --rm -v "$NAME-config:/config" -v "$WORK/seed:/seed:ro" "$ALPINE" \
        sh -euc 'umask 077; cp -R /seed/. /config/' || return 1
    "$ENGINE" start "$NAME" >/dev/null || return 1
    serving 2 || return 1
    sleep 5
    printf '%s\n' "$USER_PASSWORD" | "$ENGINE" exec -i "$NAME" ocpasswd -c /config/ocpasswd scanuser
    printf '%s\n' "$NEW_PASSWORD" | "$ENGINE" exec -i "$NAME" ocpasswd -c /config/ocpasswd otheruser
}

step "start"
"$ENGINE" network create --subnet "$SUBNET" "$NET" >/dev/null || exit 1
make_seed || { step "start FAIL: the devices' certificates"; exit 1; }
start_internal || { step "start FAIL: the stand-in internal host"; exit 1; }
start_server || { step "start FAIL"; "$ENGINE" logs "$NAME" 2>&1 | tail -n 40; exit 1; }
step "started at $TARGET as $HOST"

# web <from> <curl arguments>: curl from the container at address <from>, which
# has the folder WORK at /work. The first request from an address starts its
# container, and later ones use it.
web() {
    local client=web-${1##*.} from=$1
    shift
    if [[ ! -e $WORK/$client ]]; then
        "$ENGINE" run -d --name "$NAME-$client" --network "$NET" --ip "$from" "${NAMES[@]}" -v "$WORK:/work:ro" \
            --entrypoint sh "$CURL" -c 'trap "exit 0" TERM; while :; do sleep 1 & wait $!; done' >/dev/null || return 1
        : >"$WORK/$client"
    fi
    "$ENGINE" exec "$NAME-$client" curl -sk -m 60 "$@" 2>&1 </dev/null
}
# leave <address>: removes web's container there, so that another one can have
# the address.
leave() {
    local client=web-${1##*.}
    [[ -e $WORK/$client ]] || return 0
    drop "$NAME-$client"
    rm -f "$WORK/$client"
}
# vpn_device <device> <address>: a container of that name at the address, with
# openconnect and the server's CA.
vpn_device() {
    local client=$NAME-$1
    drop "$client"
    # A client that attacks sends packets it makes itself.
    "$ENGINE" run -d --name "$client" --network "$NET" --ip "$2" "${NAMES[@]}" --cap-add NET_ADMIN \
        --cap-add NET_RAW --device /dev/net/tun --sysctl net.ipv6.conf.all.disable_ipv6=0 \
        --sysctl net.ipv6.conf.default.disable_ipv6=0 -v "$WORK/devices:/devices:ro" -v "$TOOLS:/tools:ro" "$ALPINE" \
        sh -c 'trap "exit 0" TERM; while :; do sleep 1 & wait $!; done' >/dev/null || return 1
    "$ENGINE" exec "$client" apk add --no-cache --quiet openconnect curl iproute2 python3 >/dev/null || return 1
    "$ENGINE" exec "$NAME" cat /config/certs/ca.pem | "$ENGINE" exec -i "$client" sh -c 'cat >/tmp/ca.pem'
}
# vpn_client <device> <address> <user> <password>: connects that VPN user from
# such a container, whose client has the certificate of that device, and
# prints the client's address inside the VPN; nothing when it gets none.
vpn_client() {
    local device=$1 user=$3 password=$4 client=$NAME-$1 secret line address
    vpn_device "$device" "$2" || return 1
    # A server without camouflage has none.
    secret=$("$ENGINE" exec "$NAME" sh -c 'if [ -f /config/camouflage-secret ]; then cat /config/camouflage-secret; fi')
    "$ENGINE" exec -d "$client" sh -c "printf '%s\n' '$password' | openconnect --passwd-on-stdin --user='$user' \
        --cafile=/tmp/ca.pem --no-dtls --interface=tun0 --certificate='/devices/$device-cert.pem' \
        --sslkey='/devices/$device-key.pem' 'https://$HOST:$VPN/${secret:+?$secret}' >/tmp/openconnect.log 2>&1" >/dev/null
    for _ in $(seq 1 30); do
        line=$("$ENGINE" exec "$client" ip -4 -o addr show dev tun0 2>/dev/null)
        if [[ -n $line ]]; then
            read -r _ _ _ address _ <<<"$line"
            printf '%s' "${address%/*}"
            return 0
        fi
        sleep 1
    done
    "$ENGINE" exec "$client" cat /tmp/openconnect.log >&2
    return 1
}
# inside <device> <curl arguments>: curl in the container of that VPN client.
inside() {
    local device=$1
    shift
    "$ENGINE" exec "$NAME-$device" curl -s -m 20 "$@" 2>&1 </dev/null
}
# guest <command>: that command in the container of whoever is a stranger here,
# which vpn_device starts at GUEST_IP.
guest() { "$ENGINE" exec -i "$NAME-guest" "$@"; }
# issue <path> <CA> <name> <subjectAltName>: makes a CA of that name and the
# certificate it issues for that name, in files that begin with the path.
issue() {
    local made=$1 ca=$2 name=$3 also=$4
    local -a key=(-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes)
    openssl req -x509 "${key[@]}" -days 2 -subj "/CN=$ca" -keyout "$made-ca-key.pem" -out "$made-ca.pem" 2>/dev/null
    openssl req "${key[@]}" -subj "/CN=$name" -keyout "$made-key.pem" -out "$made.csr" 2>/dev/null
    printf 'subjectAltName=%s\n' "$also" >"$made.ext"
    openssl x509 -req -in "$made.csr" -CA "$made-ca.pem" -CAkey "$made-ca-key.pem" -CAcreateserial -days 2 \
        -extfile "$made.ext" -out "$made-cert.pem" 2>/dev/null
}
# scan <label> <url> <network arguments>...: nuclei's and nikto's scans of that
# site, signed out, from that network.
scan() {
    local label=$1 url=$2
    shift 2
    step "nuclei $label"
    if "$ENGINE" run --rm "$@" -v "$REPORTS:/out" "$NUCLEI" -u "$url" -silent -jsonl -o "/out/nuclei-$label.jsonl" \
        >"$REPORTS/nuclei-$label.log" 2>&1; then
        # nuclei writes no file when it finds nothing.
        [[ -f $REPORTS/nuclei-$label.jsonl ]] || : >"$REPORTS/nuclei-$label.jsonl"
        result PASS "nuclei scans $label" "$(grep -c . "$REPORTS/nuclei-$label.jsonl") findings"
    else
        result FAIL "nuclei scans $label" "$(tail -n 3 "$REPORTS/nuclei-$label.log" | tr '\n' ' ')"
    fi
    step "nikto $label"
    "$ENGINE" run --rm "$@" -v "$REPORTS:/out" "$NIKTO" -h "$url/" -nointeractive -Format json \
        -output "/out/nikto-$label.json" >"$REPORTS/nikto-$label.log" 2>&1
    result "$([[ -s $REPORTS/nikto-$label.json ]] && echo PASS || echo FAIL)" "nikto scans $label" \
        "$(grep -oE '[0-9]+ requests: [0-9]+ error[^ ]* and [0-9]+ item[^ ]*' "$REPORTS/nikto-$label.log")"
}
# cookies <headers>: the cookies a response sets, as a Cookie header's value.
cookies() {
    printf '%s\n' "$1" | tr -d '\r' | grep -i '^set-cookie:' | sed 's/^set-cookie: *//I; s/;.*//' \
        | grep -v '=$' | paste -sd ';' | sed 's/;/; /g'
}
# admin_session <from> <name> <password>: signs that admin in to the panel
# from <from> and prints the session cookie.
admin_session() {
    cookies "$(web "$1" -D - -o /dev/null -H "Origin: https://$HOST:$PANEL" \
        --data-urlencode "name=$2" --data-urlencode "password=$3" "https://$HOST:$PANEL/login")"
}
# one_time_code: a code of the authenticator app whose key CODE_KEY is, in hex.
# The server takes each code once, so one printed before is not printed again:
# the next follows within 30 seconds.
one_time_code() {
    local count last=""
    [[ -f $WORK/code-count ]] && last=$(<"$WORK/code-count")
    while count=$(($(date +%s) / 30)) && [[ $count == "$last" ]]; do sleep 1; done
    printf '%s' "$count" >"$WORK/code-count"
    python3 -u -I -c '
import hashlib, hmac, struct, sys
digest = hmac.new(bytes.fromhex(sys.argv[1]), struct.pack(">Q", int(sys.argv[2])), hashlib.sha1).digest()
start = digest[-1] & 15
print("%06d" % ((struct.unpack(">I", digest[start:start + 4])[0] & 0x7FFFFFFF) % 1000000))' "$CODE_KEY" "$count"
}
# portal_session <name> <password>: signs that VPN user in to the portal, with a
# one-time code where the portal asks for one, and prints the session cookie.
portal_session() {
    local reply
    reply=$(web "$USER_IP" -D - -o /dev/null -H "Origin: $PORTAL_URL" \
        --data-urlencode "name=$1" --data-urlencode "password=$2" "$PORTAL_URL/login")
    if [[ $(location "$reply") == /code ]]; then
        reply=$(web "$USER_IP" -D - -o /dev/null -H "Origin: $PORTAL_URL" -H "Cookie: $(cookies "$reply")" \
            --data-urlencode "code=$(one_time_code)" "$PORTAL_URL/code")
    fi
    cookies "$reply"
}
# sign_in: signs the owner in to the panel and the VPN user in to the portal,
# and sets OWNER_COOKIE and USER_COOKIE. A session ends after 30 idle
# minutes, so the steps that need one sign in again after the long scans.
sign_in() {
    OWNER_COOKIE=$(admin_session "$OWNER_IP" admin "$OWNER_PASSWORD")
    USER_COOKIE=$(portal_session scanuser "$USER_PASSWORD")
    result "$([[ -n $OWNER_COOKIE && -n $USER_COOKIE ]] && echo PASS || echo FAIL)" \
        "the owner signs in to the panel and the VPN user to the portal" \
        "owner ${OWNER_COOKIE:+signed in}, user ${USER_COOKIE:+signed in}"
}
# start_again <log> [run arguments]: keeps the log of the server that runs as
# <log> in the reports, starts one on a new volume in its place and signs in.
start_again() {
    local log=$1
    shift
    "$ENGINE" logs "$NAME" >"$REPORTS/$log" 2>&1
    start_server "$@" || { step "start FAIL"; "$ENGINE" logs "$NAME" 2>&1 | tail -n 40; exit 1; }
    sign_in
}
# location <headers>: where a response sends the browser.
location() { printf '%s\n' "$1" | tr -d '\r' | grep -i '^location:' | sed 's/^location: *//I'; }
# status <headers>: the response's status code.
status() { printf '%s\n' "$1" | tr -d '\r' | grep -E '^HTTP/' | tail -n 1 | awk '{print $2}'; }
# csrf <from> <port> <cookie> <path>: the CSRF token of the forms on that page.
csrf() {
    local page
    page=$(web "$1" -H "Cookie: $3" "https://$HOST:$2$4")
    page=${page#*name=\"csrf\" value=\"}
    printf '%s' "${page%%\"*}"
}
# post <from> <port> <cookie> <path> <curl arguments>: the headers of the
# response to a form posted with the site's own origin.
post() {
    local from=$1 port=$2 cookie=$3 path=$4
    shift 4
    web "$from" -D - -o /dev/null -H "Origin: https://$HOST:$port" -H "Cookie: $cookie" "$@" "https://$HOST:$port$path"
}
# reply <path> <curl arguments>: the page the panel returns for a form the
# owner sends.
reply() {
    local path=$1
    shift
    web "$OWNER_IP" -H "Origin: https://$HOST:$PANEL" -H "Cookie: $OWNER_COOKIE" \
        --data-urlencode "csrf=$OWNER_TOKEN" "$@" "https://$HOST:$PANEL$path"
}
# shown <page> <id>: the text of the page's element with that id.
shown() {
    local page=$1
    [[ $page == *"id=\"$2\">"* ]] || return 0
    page=${page#*id=\""$2"\">}
    printf '%s' "${page%%<*}"
}
# continued <page>: where a page that sends the browser on sends it.
continued() {
    local page=$1 amp='&'
    [[ $page == *'http-equiv="refresh" content="0;url='* ]] || return 0
    page=${page#*http-equiv=\"refresh\" content=\"0;url=}
    page=${page%%\"*}
    page=${page//&#38;/"$amp"}
    printf '%s' "${page//&amp;/"$amp"}"
}
# way_to <portal cookie> <name> [curl arguments]: the portal's page that takes
# that session's browser to the web app <name>: the address its form posts to,
# then the code it posts, a line each; nothing when the portal gives no code.
way_to() {
    local page action code amp='&' cookie=$1 name=$2
    shift 2
    page=$(web "$USER_IP" -H "Cookie: $cookie" "$@" "$PORTAL_URL/open/$name")
    [[ $page == *data-submit-on-load* ]] || return 0
    action=${page#*method=\"post\" action=\"}
    action=${action%%\"*}
    code=${page#*name=\"code\" value=\"}
    printf '%s\n%s\n' "${action//&#38;/"$amp"}" "${code%%\"*}"
}
# enter <address> <code> <origin> [curl arguments]: the headers and the page
# that the web apps' port returns for a code a page of <origin> posts to that
# address, or for a form that names no origin when it is empty.
enter() {
    local address=$1 code=$2
    local -a origin=()
    [[ -n $3 ]] && origin=(-H "Origin: $3")
    shift 3
    web "$USER_IP" -D - "${origin[@]}" --data-urlencode "code=$code" "$@" "$address"
}
# app_cookie <portal cookie> <name>: takes that session to the web app <name>
# as the portal's page does and prints the cookie the app's address sets.
app_cookie() {
    local -a way
    mapfile -t way < <(way_to "$1" "$2")
    [[ ${#way[@]} == 2 ]] || return 0
    cookies "$(enter "${way[0]}" "${way[1]}" "$PORTAL_URL")"
}
# What a dialog of the panel's Apps page sends for an app with no extra checks.
readonly NO_CHECKS=(--data-urlencode confirm=none --data-urlencode device=none --data-urlencode when=always)
# list <route> <name> <user> <curl arguments>: lists the stand-in host under
# name on the panel's Apps page for that VPN user; the status is 1 when the
# panel does not save it.
list() {
    local route=$1 name=$2 user=$3 out
    shift 3
    out=$(post "$OWNER_IP" "$PANEL" "$OWNER_COOKIE" "$route" --data-urlencode "csrf=$OWNER_TOKEN" "${NO_CHECKS[@]}" \
        --data-urlencode was= --data-urlencode "name=$name" --data-urlencode "title=Scan $name" \
        --data-urlencode "users=$user" --data-urlencode groups= "$@")
    [[ $(location "$out") == *'/web-apps?done=saved' ]]
}
# let_in: as the owner of the server that runs now, lets scanuser connect to the
# stand-in host. Sets OWNER_TOKEN, which the owner's forms take.
let_in() {
    local out
    OWNER_TOKEN=$(csrf "$OWNER_IP" "$PANEL" "$OWNER_COOKIE" /web-apps)
    out=$(post "$OWNER_IP" "$PANEL" "$OWNER_COOKIE" /firewall/rules/add --data-urlencode "csrf=$OWNER_TOKEN" \
        --data-urlencode id= --data-urlencode action=allow --data-urlencode from=user \
        --data-urlencode from_value=scanuser --data-urlencode to=network --data-urlencode "to_value=$INTERNAL/32" \
        --data-urlencode service=entries --data-urlencode tcp=22,445,3389,5901,8080 --data-urlencode udp= \
        --data-urlencode service_name= --data-urlencode when=always --data-urlencode place=top \
        --data-urlencode remark=)
    [[ $(location "$out") == *'/firewall?done=edited' ]] && out=$(post "$OWNER_IP" "$PANEL" "$OWNER_COOKIE" \
        /firewall/apply --data-urlencode "csrf=$OWNER_TOKEN" --data-urlencode tab=rules)
    result "$([[ $(location "$out") == *'/firewall?done=applied' ]] && echo PASS || echo FAIL)" \
        "the owner lets scanuser connect to the stand-in host" "$(status "$out") $(location "$out")"
}
# open_portal: as the owner of the server that runs now, lets scanuser connect to
# the stand-in host, lists it for them as two web apps, one at its path and one
# at a host name of its own, a terminal, two desktops and four file shares, two
# of them read-only, and for otheruser as two web apps in the same way,
# registers the single sign-on app scanapp, and makes an api token and a
# directory's scim token. Sets the CA of the users' devices too. Sets
# SSO_SECRET, API_TOKEN and SCIM_TOKEN.
open_portal() {
    local out over listed=0
    local -a folder
    let_in
    out=$(post "$OWNER_IP" "$PANEL" "$OWNER_COOKIE" /settings/device-check/ca --form-string "csrf=$OWNER_TOKEN" \
        --form-string "certificate=$(<"$WORK/devices/ca-cert.pem")")
    result "$([[ $(location "$out") == *'/settings/device-check?done=device-ca' ]] && echo PASS || echo FAIL)" \
        "the owner sets the CA of the users' devices" "$(status "$out") $(location "$out")"
    list /web-apps echo scanuser --data-urlencode "target=http://$INTERNAL:8080/app/" --data-urlencode pin= \
        && listed=$((listed + 1))
    list /web-apps other otheruser --data-urlencode "target=http://$INTERNAL:8080/other/" --data-urlencode pin= \
        && listed=$((listed + 1))
    list /web-apps named scanuser --data-urlencode "target=http://$INTERNAL:8080/named/" --data-urlencode pin= \
        --data-urlencode "host=$NAMED" && listed=$((listed + 1))
    list /web-apps others otheruser --data-urlencode "target=http://$INTERNAL:8080/others/" --data-urlencode pin= \
        --data-urlencode "host=$OTHERS" && listed=$((listed + 1))
    list /web-apps/ssh shell scanuser --data-urlencode "host=$INTERNAL" --data-urlencode port=22 \
        && listed=$((listed + 1))
    list /web-apps/vnc desk scanuser --data-urlencode "host=$INTERNAL" --data-urlencode port=5901 \
        && listed=$((listed + 1))
    list /web-apps/rdp lab scanuser --data-urlencode "host=$INTERNAL" --data-urlencode port=3389 \
        && listed=$((listed + 1))
    for over in sftp smb; do
        # The same folder: a path on the server, and the share of that name.
        folder=(--data-urlencode "over=$over" --data-urlencode "host=$INTERNAL" --data-urlencode port= --data-urlencode encrypt=on)
        if [[ $over == sftp ]]; then
            folder+=(--data-urlencode share= --data-urlencode folder=/srv/team)
        else
            folder+=(--data-urlencode share=team --data-urlencode folder=)
        fi
        list /web-apps/files "team-$over" scanuser "${folder[@]}" && listed=$((listed + 1))
        list /web-apps/files "read-$over" scanuser "${folder[@]}" --data-urlencode read_only=on && listed=$((listed + 1))
    done
    result "$([[ $listed == 11 ]] && echo PASS || echo FAIL)" \
        "the owner lists the stand-in host as four web apps, a terminal, two desktops and four file shares" "$listed of 11"
    SSO_SECRET=$(shown "$(reply /web-apps/sso "${NO_CHECKS[@]}" --data-urlencode was= --data-urlencode name=scanapp \
        --data-urlencode "title=Scan app" --data-urlencode "redirect_uris=$APP_CALLBACK" \
        --data-urlencode "post_logout_redirect_uris=$APP_SIGNED_OUT" --data-urlencode backchannel_logout_uri= \
        --data-urlencode users=scanuser --data-urlencode groups=)" sso-secret)
    result "$([[ -n $SSO_SECRET ]] && echo PASS || echo FAIL)" "the owner registers a single sign-on app" \
        "its secret ${SSO_SECRET:+shown}"
    API_TOKEN=$(shown "$(reply /account/api-tokens --data-urlencode name=scan)" made-token)
    SCIM_TOKEN=$(shown "$(reply /identity-providers/directories/add --data-urlencode name=scan)" scim-token)
    result "$([[ -n $API_TOKEN && -n $SCIM_TOKEN ]] && echo PASS || echo FAIL)" \
        "the owner makes an api token and a directory's scim token" "${API_TOKEN:+api} ${SCIM_TOKEN:+scim}"
}

step "sign in"
signin=$(web "$USER_IP" -D - -o /dev/null -H "Origin: https://$HOST:$PORTAL" \
    --data-urlencode name=scanuser --data-urlencode "password=$USER_PASSWORD" "https://$HOST:$PORTAL/login")
printf '%s\n' "$signin" | grep -iE '^(HTTP/|location|set-cookie)' | sed 's/=[^;]*;/=<value>;/' >"$REPORTS/signin-portal.txt"
USER_COOKIE=$(cookies "$signin")
result "$([[ $(status "$signin") == 303 && -n $USER_COOKIE ]] && echo PASS || echo FAIL)" \
    "the VPN user signs in to the portal" "$(status "$signin") $(location "$signin")"
signin=$(web "$OWNER_IP" -D - -o /dev/null -H "Origin: https://$HOST:$PANEL" \
    --data-urlencode name=admin --data-urlencode "password=$OWNER_PASSWORD" "https://$HOST:$PANEL/login")
printf '%s\n' "$signin" | grep -iE '^(HTTP/|location|set-cookie)' | sed 's/=[^;]*;/=<value>;/' >"$REPORTS/signin-panel.txt"
OWNER_COOKIE=$(cookies "$signin")
result "$([[ $(status "$signin") == 303 && $(location "$signin") == / ]] && echo PASS || echo FAIL)" \
    "the owner signs in to the panel" "$(status "$signin") $(location "$signin")"
opened=$(web "$OWNER_IP" -o /dev/null -w '%{http_code}' -H "Cookie: $OWNER_COOKIE" "https://$HOST:$PANEL/settings")
result "$([[ $opened == 200 ]] && echo PASS || echo FAIL)" "the owner's cookie opens the Settings page" "$opened"
step "what the portal opens"
open_portal
opened=$(web "$USER_IP" -H "Cookie: $USER_COOKIE" "https://$HOST:$PORTAL/")
result "$([[ $opened == *"$APPS_URL/apps/echo/"* && $opened == *'"/open/named"'* && $opened == */ssh/shell/* &&
    $opened != *"Scan other"* ]] && echo PASS || echo FAIL)" \
    "the VPN user's cookie opens the portal, with the user's own apps alone" \
    "$(grep -oE 'Scan (echo|named|others?|shell|desk|lab|(team|read)-(sftp|smb))' <<<"$opened" | sort -u | tr '\n' ' ')"

step "the VPN port without the camouflage secret"
# A stranger gets there what an empty nginx returns, for a tunnel and with a
# made-up cookie too, and nothing names a VPN: not the pages, their headers
# or the certificate. The cookie has the length of ocserv's own and begins
# with the number of its first security module.
made="webvpn=$({ printf '\0\0'; head -c 30 /dev/urandom; } | base64 -w 0)"
strange=""
for address in / '/?wrong' /auth /+CSCOE+/logon.html /CSCOSSLC/tunnel; do
    strange+=$(web "$LOCK_IP" -D - "https://$HOST:$VPN$address")$'\n'
done
strange+=$(web "$LOCK_IP" -D - --data scan=scan "https://$HOST:$VPN/")$'\n'
strange+=$(web "$LOCK_IP" -D - -b "$made" "https://$HOST:$VPN/")$'\n'
strange+=$(web "$LOCK_IP" -D - -b "$made" --data scan=scan "https://$HOST:$VPN/auth")$'\n'
for cookie in none=none "$made"; do
    strange+=$(web "$LOCK_IP" -D - -b "$cookie" -X CONNECT --request-target /CSCOSSLC/tunnel "https://$HOST:$VPN/")$'\n'
done
strange=${strange//$'\r'/}
result "$([[ $(grep -c '^HTTP/' <<<"$strange") == 10 && $(grep -c '^HTTP/1.1 404 Not Found$' <<<"$strange") == 8 &&
    $(grep -c '^HTTP/1.1 405 Not Allowed$' <<<"$strange") == 2 ]] && echo PASS || echo FAIL)" \
    "without the secret the VPN port refuses every request, one with a made-up cookie too" \
    "$(grep '^HTTP/' <<<"$strange" | sort | uniq -c | tr -s ' \n' ' ')"
sent=$(grep -oE '^[A-Za-z-]+:' <<<"$strange" | sort -u | tr -d '\n')
result "$([[ $sent == Connection:Content-Length:Content-Type:Date:Server: &&
    $(grep -c '^Server: nginx$' <<<"$strange") == 10 ]] && echo PASS || echo FAIL)" \
    "those replies have an empty web server's headers alone" "$sent"
named=$(web "$LOCK_IP" -v -o /dev/null "https://$HOST:$VPN/" | tr -d '\r' | grep -iE '^\* +(subject|issuer):')
result "$([[ -n $named ]] && ! grep -qiE 'vpn|ocserv|openconnect|anyconnect|cisco|cstp|transcend|config-auth' <<<"$strange$named" \
    && echo PASS || echo FAIL)" "neither those replies nor the certificate name a VPN" "$(tr -s ' \n' ' ' <<<"$named")"
secret=$("$ENGINE" exec "$NAME" cat /config/camouflage-secret)
out=$(web "$LOCK_IP" "https://$HOST:$VPN/?$secret")
result "$([[ -n $secret && $out == *'<config-auth '* ]] && echo PASS || echo FAIL)" \
    "with the secret the VPN port shows the VPN's sign-in" "${secret:+a secret kept}, $(grep -c '<config-auth ' <<<"$out") sign-in"

# zap_plan <label> <url> <start> <cookie> <included path regex> [<excluded path
# regex>|+<path>]...: writes ZAP's plan for its spider, from the page at start,
# and its active scan of the included paths of url, the scheme, host name and
# port of a site, with one session, or none when the cookie is empty. A path
# after a + is one no page links, which the scan covers too.
zap_plan() {
    local label=$1 url=$2 start=$3 cookie=$4 included=$5 path
    local -a excluded=() unlinked=()
    shift 5
    for path in "$@"; do
        if [[ $path == +* ]]; then unlinked+=("${path#+}"); else excluded+=("$path"); fi
    done
    {
        printf 'env:\n  contexts:\n    - name: %s\n' "$label"
        printf '      urls: ["%s%s"]\n' "$url" "$start"
        printf '      includePaths: ["%s%s"]\n' "$url" "$included"
        printf '      excludePaths:\n'
        for path in "${excluded[@]}"; do printf '        - "%s%s"\n' "$url" "$path"; done
        printf '  parameters:\n    failOnError: false\n    failOnWarning: false\n    progressToStdout: true\n'
        printf 'jobs:\n  - type: replacer\n    parameters:\n      deleteAllRules: true\n    rules:\n'
        if [[ -n $cookie ]]; then
            printf '      - description: session\n        matchType: req_header\n        matchString: Cookie\n'
            printf '        matchRegex: false\n        replacementString: "%s"\n' "$cookie"
        fi
        printf '      - description: origin\n        matchType: req_header\n        matchString: Origin\n'
        printf '        matchRegex: false\n        replacementString: "%s"\n' "$url"
        if [[ ${#unlinked[@]} -gt 0 ]]; then
            printf '  - type: requestor\n    requests:\n'
            for path in "${unlinked[@]}"; do printf '      - url: "%s%s"\n' "$url" "$path"; done
        fi
        printf '  - type: spider\n    parameters:\n      context: %s\n      url: "%s%s"\n' "$label" "$url" "$start"
        printf '  - type: passiveScan-wait\n'
        printf '  - type: activeScan\n    parameters:\n      context: %s\n      threadPerHost: %s\n' "$label" "$ZAP_THREADS"
        printf '    policyDefinition:\n      defaultThreshold: "OFF"\n      rules:\n        - id: %s\n          threshold: Medium\n' \
            "$ZAP_BROWSER_RULE"
        printf '  - type: activeScan\n    parameters:\n      context: %s\n      threadPerHost: %s\n' "$label" "$ZAP_THREADS"
        printf '    policyDefinition:\n      rules:\n        - id: %s\n          threshold: "OFF"\n' "$ZAP_BROWSER_RULE"
        printf '  - type: passiveScan-wait\n'
        printf '  - type: report\n    parameters:\n      template: traditional-json\n      reportDir: /zap/wrk\n      reportFile: zap-%s.json\n' "$label"
        printf '  - type: report\n    parameters:\n      template: traditional-html\n      reportDir: /zap/wrk\n      reportFile: zap-%s.html\n' "$label"
    } >"$REPORTS/zap-$label.yaml"
    chmod 0644 "$REPORTS/zap-$label.yaml"
}
# zap_run <label> <cookie> <network arguments>...: ZAP with the plan of that
# label, in that network. What it leaves in the reports is without the cookie.
zap_run() {
    local label=$1 cookie=${2:-no session} ended
    shift 2
    "$ENGINE" run --rm "$@" -v "$REPORTS:/zap/wrk:rw" "$ZAP" \
        zap.sh -cmd -autorun "/zap/wrk/zap-$label.yaml" -config "anticsrf.tokens.token(0).name=csrf" \
        >"$REPORTS/zap-$label.log" 2>&1
    ended=$?
    sed "s/$cookie/<session>/g" "$REPORTS/zap-$label.yaml" >"$REPORTS/zap-$label.plan.txt"
    rm -f "$REPORTS/zap-$label.yaml"
    sed -i "s/$cookie/<session>/g" "$REPORTS/zap-$label.log"
    result "$([[ -f $REPORTS/zap-$label.json ]] && echo PASS || echo FAIL)" "ZAP's $label scan writes its report" \
        "the spider $(grep -oE 'found [0-9]+ URLs' "$REPORTS/zap-$label.log" | head -n 1), ZAP ended with status $ended"
}
# zap <label> <url> <from> <start> <cookie> <included path regex> [<excluded
# path regex>|+<path>]...: ZAP's scan with that plan, from that session's
# address. The session must open the page at start once more afterwards, since
# a scan whose session ended on the way met the sign-in in place of the forms.
zap() {
    local label=$1 url=$2 from=$3 start=$4 cookie=$5 included=$6 alive
    shift 6
    zap_plan "$label" "$url" "$start" "$cookie" "$included" "$@"
    leave "$from"
    zap_run "$label" "$cookie" --network "$NET" --ip "$from" "${NAMES[@]}"
    alive=$(web "$from" -o /dev/null -w '%{http_code}' -H "Cookie: $cookie" "$url$start")
    result "$([[ $alive == 200 ]] && echo PASS || echo FAIL)" "the session lasts the $label scan" "$alive"
}

step "ZAP active scan of the portal"
# While the user's laptop is connected, the portal's page for the app needs has
# the form that leads to the page inside the VPN.
laptop_vpn=$(vpn_client laptop "$LAPTOP_IP" scanuser "$USER_PASSWORD")
result "$([[ -n $laptop_vpn ]] && echo PASS || echo FAIL)" "the VPN user connects from the laptop" "${laptop_vpn:-not connected}"
zap portal "$PORTAL_URL" "$USER_IP" / "$USER_COOKIE" '/.*' '/logout.*' '/login.*' '/code.*' '/account/password.*' \
    '/oidc/logout.*' '+/open/named?to=page%3Fx%3D1' '+/open/named/continue?to=page' \
    '+/confirm?to=%2Fapps%2Fcoded%2F' '+/confirm?to=%2Fapps%2Fneeds%2F' \
    "+/confirm/device?to=%2Fapps%2Fneeds%2F&device=$LAPTOP&proof=scan" \
    "+/confirm/device/continue?to=%2Fapps%2Fneeds%2F&device=$LAPTOP&proof=scan"
step "ZAP active scan of the web apps' port"
zap apps "$APPS_URL" "$USER_IP" /apps/echo/ "$USER_COOKIE" '/.*'
step "ZAP active scan of an app at its own host name"
zap named "$NAMED_URL" "$USER_IP" /named/ "$(app_cookie "$USER_COOKIE" named)" '/.*' \
    '+/__ocpanel/open/named?to=%2Fnamed%2F&again=1'
step "ZAP active scan of the panel"
zap panel "https://$HOST:$PANEL" "$OWNER_IP" / "$OWNER_COOKIE" '/.*' '/logout.*' '/login.*' '/second-factor.*' \
    '/password.*' '/enroll.*' '/admins/change.*' '/log-streaming.*'

# A scan adds hundreds of log streaming destinations, and the panel queues
# every later event for each of them. The scan of that page has a server of
# its own, so that they multiply the work of no other scan.
step "start again on a new volume, for the Log streaming page"
start_again container-zap.log
step "ZAP active scan of the Log streaming page"
zap log-streaming "https://$HOST:$PANEL" "$OWNER_IP" /log-streaming "$OWNER_COOKIE" '/log-streaming.*' '/logout.*'

# The active scans change what the forms they fill in change, so the rest
# runs against a server started again on a new volume. Its camouflage is off,
# so that the scanners see the VPN port as a server without camouflage shows
# it.
step "start again on a new volume"
start_again container-zap-log-streaming.log -e CAMOUFLAGE_ENABLED=false
open_portal

for port in "$VPN" "$PANEL" "$PORTAL" "$METRICS" "$APPS"; do
    scheme=https
    [[ $port == "$METRICS" ]] && scheme=http
    scan "$port" "$scheme://$HOST:$port" --network "$NET" "${NAMES[@]}"
done
sign_in

step "cookies"
for side in panel portal; do
    line=$(grep -i '^set-cookie: __Host-' "$REPORTS/signin-$side.txt" | grep -iv 'max-age=0' | head -n 1)
    for attribute in Secure HttpOnly 'SameSite=Strict' 'Path=/'; do
        result "$([[ ${line,,} == *"${attribute,,}"* ]] && echo PASS || echo FAIL)" "the $side session cookie has $attribute" "$line"
    done
    result "$([[ ${line,,} != *domain=* ]] && echo PASS || echo FAIL)" "the $side session cookie names no domain" "$line"
done

step "session fixation"
fixed=$(web "$OWNER_IP" -D - -o /dev/null -H "Origin: https://$HOST:$PANEL" -H "Cookie: __Host-ocpanel=fixation-test-0123456789" \
    --data-urlencode name=admin --data-urlencode "password=$OWNER_PASSWORD" "https://$HOST:$PANEL/login")
result "$([[ $(cookies "$fixed") != *fixation-test-0123456789* && -n $(cookies "$fixed") ]] && echo PASS || echo FAIL)" \
    "a sign-in issues its own session id" "$(status "$fixed")"
planted=$(web "$OWNER_IP" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Cookie: __Host-ocpanel=fixation-test-0123456789" "https://$HOST:$PANEL/")
result "$([[ $planted == "303 https://$HOST:$PANEL/login" ]] && echo PASS || echo FAIL)" "a planted session id signs nobody in" "$planted"

step "origin and CSRF"
token=$(csrf "$OWNER_IP" "$PANEL" "$OWNER_COOKIE" /bans)
block=(--data-urlencode "csrf=$token" --data-urlencode network=192.0.2.123 --data-urlencode duration=1)
# probe <check> <done|refused> <curl arguments>: a block on the Bans page.
probe() {
    local name=$1 expect=$2 out code
    shift 2
    out=$(web "$OWNER_IP" -D - -o /dev/null -H "Cookie: $OWNER_COOKIE" "$@" "https://$HOST:$PANEL/bans/block")
    code="$(status "$out") $(location "$out")"
    if [[ $expect == "done" ]]; then
        result "$([[ $code == *done=* ]] && echo PASS || echo FAIL)" "$name" "$code"
    else
        result "$([[ $code != *done=* && $(status "$out") != 2* ]] && echo PASS || echo FAIL)" "$name" "$code"
    fi
}
probe "a form without Origin is refused" refused "${block[@]}"
probe "a form from another origin is refused" refused -H "Origin: https://evil.example" "${block[@]}"
probe "a cross-site fetch is refused" refused -H "Origin: https://$HOST:$PANEL" -H "Sec-Fetch-Site: cross-site" "${block[@]}"
probe "a form without the CSRF token is refused" refused -H "Origin: https://$HOST:$PANEL" \
    --data-urlencode network=192.0.2.123 --data-urlencode duration=1
probe "a form with a wrong CSRF token is refused" refused -H "Origin: https://$HOST:$PANEL" \
    --data-urlencode csrf=0000 --data-urlencode network=192.0.2.123 --data-urlencode duration=1
probe "the same form from the panel's own page goes through" "done" -H "Origin: https://$HOST:$PANEL" "${block[@]}"
out=$(post "$OWNER_IP" "$PANEL" "$OWNER_COOKIE" /logout --data '')
alive=$(web "$OWNER_IP" -o /dev/null -w '%{http_code}' -H "Cookie: $OWNER_COOKIE" "https://$HOST:$PANEL/")
result "$([[ $(status "$out") == 303 && $alive == 200 ]] && echo PASS || echo FAIL)" \
    "a sign-out without the session's token leaves the session open" "$(status "$out") $(location "$out"), then $alive"

step "roles"
# add_admin <name> <role> <from>: adds an admin as the owner, signs it in from
# <from>, replaces its one-time password and prints its session cookie.
add_admin() {
    local name=$1 role=$2 from=$3 token page once out cookie
    token=$(csrf "$OWNER_IP" "$PANEL" "$OWNER_COOKIE" /admins)
    page=$(web "$OWNER_IP" -H "Origin: https://$HOST:$PANEL" -H "Cookie: $OWNER_COOKIE" --data-urlencode "csrf=$token" \
        --data-urlencode change=add --data-urlencode "name=$name" --data-urlencode "role=$role" "https://$HOST:$PANEL/admins/change")
    once=${page#*id=\"one-time-password\">}
    once=${once%%<*}
    cookie=$(admin_session "$from" "$name" "$once")
    token=$(csrf "$from" "$PANEL" "$cookie" /password)
    out=$(post "$from" "$PANEL" "$cookie" /password --data-urlencode "csrf=$token" --data-urlencode "current=$once" \
        --data-urlencode "new=$NEW_PASSWORD" --data-urlencode "repeat=$NEW_PASSWORD")
    [[ -n $(cookies "$out") ]] && cookie=$(cookies "$out")
    printf '%s' "$cookie"
}
VIEWER_COOKIE=$(add_admin scan-viewer viewer "$VIEWER_IP")
OPERATOR_COOKIE=$(add_admin scan-operator operator "$OPERATOR_IP")
result "$([[ -n $VIEWER_COOKIE && -n $OPERATOR_COOKIE ]] && echo PASS || echo FAIL)" \
    "a viewer and an operator the owner adds sign in" "viewer ${VIEWER_COOKIE:+signed in}, operator ${OPERATOR_COOKIE:+signed in}"

step "what each role may send"
# The forms that sign an admin in, and those any signed-in admin may send
# about the admin's own session, account or alerts.
own=" /login /login/access /signin/invitation/access /signin/invitation/directory /logout /password /enroll /enroll/start /second-factor /second-factor/passkey/start /second-factor/passkey /account/sessions/end /account/passkeys/start /account/passkeys /account/passkeys/remove /account/identities/access /account/identities/directory /account/identities/link /account/identities/unlink /account/api-tokens /account/api-tokens/remove /alerts/topics /alerts/channels /alerts/channels/test /alerts/channels/remove /notifications /notifications/all "
# saved <path>: where page keeps the owner's copy of a panel page.
saved() { printf '%s/pages/%s.html' "$WORK" "$(printf '%s' "$1" | tr -c 'A-Za-z0-9' '_')"; }
# page <path>: saves the owner's copy of a panel page, once.
page() {
    [[ -f $(saved "$1") ]] && return 0
    web "$OWNER_IP" -H "Cookie: $OWNER_COOKIE" "https://$HOST:$PANEL$1" >"$(saved "$1")"
}
mkdir -p "$WORK/pages"
page /
for link in $(python3 -I "$TOOLS/forms.py" links "$(saved /)"); do page "$link"; done
for link in $(python3 -I "$TOOLS/forms.py" links "$WORK"/pages/*.html); do page "$link"; done
python3 -u -I "$TOOLS/forms.py" forms "$WORK"/pages/*.html >"$REPORTS/forms.tsv"
pages=("$WORK"/pages/*.html)
result "$([[ $(grep -c . "$REPORTS/forms.tsv") -ge 20 ]] && echo PASS || echo FAIL)" \
    "the owner's pages contain the panel's forms" "${#pages[@]} pages, $(grep -c . "$REPORTS/forms.tsv") forms"
python3 -u -I - "$OCPANEL_SOURCE/src/app.rs" "$REPORTS/forms.tsv" "$own" "$REPORTS/post-routes.txt" \
    >"$REPORTS/routes-without-forms.txt" <<'EOF'
import re
import sys

source = open(sys.argv[1], encoding="utf-8").read()
router = source[source.index("pub fn router"):]
router = router[:router.index("\n}\n")]
routes = [route for route in re.findall(r'\.route\(\s*"([^"]+)",\s*(?:get\([^)]*\)\.)?post\(', router)
          if route not in sys.argv[3].split()]
with open(sys.argv[4], "w", encoding="utf-8") as listed:
    listed.writelines(route + "\n" for route in routes)
sent = {line.split("\t")[0].split("?")[0] for line in open(sys.argv[2], encoding="utf-8")}
for route in routes:
    pattern = re.compile("^" + re.sub(r"\{[^}]+\}", "[^/]+", route) + "$")
    if not any(pattern.match(path) for path in sent):
        print(route)
EOF
step "$(grep -c . "$REPORTS/routes-without-forms.txt") of the router's $(grep -c . "$REPORTS/post-routes.txt") forms are on no page the owner sees"
# A form for each of the router's routes, filled from its handler's form, so
# that every route gets to its role check whatever the pages show.
python3 -u -I "$TOOLS/forms.py" routes "$OCPANEL_SOURCE" "$REPORTS/post-routes.txt" \
    >"$REPORTS/routes.tsv" 2>"$REPORTS/routes-not-built.txt"
step "forms built from the router's handlers: $(grep -c . "$REPORTS/routes.tsv"); not built: $(cut -d: -f1 "$REPORTS/routes-not-built.txt" | tr '\n' ' ')"

# send <role> <from> <cookie> <token> <action> <body>: the form sent as that
# admin, kept in roles.tsv; prints the response's status and where it sends
# the browser, which a form that went through sends to a page with done=.
send() {
    local out
    local -a body=()
    [[ -n $6 ]] && body=(--data-raw "$6")
    out=$(web "$2" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: https://$HOST:$PANEL" \
        -H "Cookie: $3" --data-urlencode "csrf=$4" "${body[@]}" "https://$HOST:$PANEL$5")
    printf '%s\t%s\t%s\t%s\n' "$1" "$5" "$out" "$6" >>"$REPORTS/roles.tsv"
    printf '%s' "$out"
}
viewer_token=$(csrf "$VIEWER_IP" "$PANEL" "$VIEWER_COOKIE" /account)
operator_token=$(csrf "$OPERATOR_IP" "$PANEL" "$OPERATOR_COOKIE" /account)
: >"$REPORTS/roles.tsv"
sent=0 refused=0 owners=0 owners_refused=0
# The routes whose form a viewer sent parsed, so that it got to the check
# behind it; a form that does not parse gets 400 or 422 first.
declare -A reached=()
while IFS=$'\t' read -r action body; do
    path=${action%%\?*}
    [[ $own == *" $path "* ]] && continue
    sent=$((sent + 1))
    response=$(send viewer "$VIEWER_IP" "$VIEWER_COOKIE" "$viewer_token" "$action" "$body")
    if [[ $response == *done=* ]]; then
        printf 'a viewer sent %s: %s\n' "$action" "$response"
    else
        refused=$((refused + 1))
    fi
    [[ $response == 400\ * || $response == 422\ * ]] || reached[$path]=1
    case $path in
        /settings* | /failover* | /admins* | /audit* | /alerts/mail* | /servers/add | /servers/change | /servers/remove | \
            /servers/groups/*)
            owners=$((owners + 1))
            response=$(send operator "$OPERATOR_IP" "$OPERATOR_COOKIE" "$operator_token" "$action" "$body")
            if [[ $response == *done=* ]]; then
                printf 'an operator sent %s: %s\n' "$action" "$response"
            else
                owners_refused=$((owners_refused + 1))
            fi
            ;;
    esac
done < <(cat "$REPORTS/forms.tsv" "$REPORTS/routes.tsv")
printf 'not a backup\n' >"$WORK/upload"
chmod 0644 "$WORK/upload"
# The two routes that take files: each route, the field and what it brings.
for upload in "/settings/backups/restore backup=@/work/upload;filename=server.tar.gz.age" \
    "/settings/device-check/ca file=@/work/devices/ca-cert.pem"; do
    read -r route field <<<"$upload"
    for role in viewer operator; do
        if [[ $role == viewer ]]; then from=$VIEWER_IP cookie=$VIEWER_COOKIE token=$viewer_token; else from=$OPERATOR_IP cookie=$OPERATOR_COOKIE token=$operator_token; fi
        response=$(web "$from" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: https://$HOST:$PANEL" \
            -H "Cookie: $cookie" -F "csrf=$token" -F "$field" "https://$HOST:$PANEL$route")
        printf '%s\t%s\t%s\t%s\n' "$role" "$route" "$response" multipart >>"$REPORTS/roles.tsv"
        result "$([[ $response != *done=* && $response != 400\ * && $response != 422\ * ]] && echo PASS || echo FAIL)" \
            "a $role can send no file to $route" "$response"
        [[ $role == viewer && $response != 400\ * && $response != 422\ * ]] && reached[$route]=1
    done
done
unreached=()
while read -r route; do
    [[ -n ${reached[${route//\{name\}/scanuser}]:-} ]] || unreached+=("$route")
done <"$REPORTS/post-routes.txt"
routes=$(grep -c . "$REPORTS/post-routes.txt")
result "$([[ $sent -gt 0 && $refused == "$sent" ]] && echo PASS || echo FAIL)" \
    "a viewer is refused every form" "$refused of $sent refused"
result "$([[ $routes -gt 0 && ${#unreached[@]} == 0 ]] && echo PASS || echo FAIL)" \
    "every route the router takes forms on got to its role check as a viewer" \
    "$((routes - ${#unreached[@]})) of $routes did${unreached[*]:+; not: ${unreached[*]}}"
result "$([[ $owners -gt 0 && $owners_refused == "$owners" ]] && echo PASS || echo FAIL)" \
    "an operator is refused every form of the pages only owners see" "$owners_refused of $owners refused"
# For many a refused form the panel returns the page with the refusal on it,
# so the audit log is what tells a refusal from a change. This prints how many
# of the viewer's entries it has, then the actions among them it allowed.
"$ENGINE" logs "$NAME" 2>&1 | python3 -u -I -c '
import json
import re
import sys

color = re.compile(r"\x1b\[[0-9;]*m")
audit = re.compile(r"\[[^\]]*\] \[[^\]]*\] \[audit\]\s+(\{.*\})\s*$")
entries, changes = 0, {}
for line in sys.stdin:
    found = audit.match(color.sub("", line))
    if not found:
        continue
    entry = json.loads(found.group(1))
    if entry["actor"] != "scan-viewer":
        continue
    entries += 1
    if entry["result"] == "allowed" and entry["action"] not in ("login", "password.change"):
        changes[entry["action"]] = changes.get(entry["action"], 0) + 1
print(entries, *(f"{action} x{count}" for action, count in sorted(changes.items())))
' >"$WORK/viewer-changes"
read -r entries changes <"$WORK/viewer-changes"
result "$([[ ${entries:-0} -gt 0 && -z $changes ]] && echo PASS || echo FAIL)" \
    "the audit log records no change a viewer made" "${entries:-0} of the viewer's entries read${changes:+; allowed: $changes}"

step "the portal's and the web apps' routes signed out"
# The routes that serve a browser with no session: the sign-in and what it
# goes through, a setup link, what an app reads of the single sign-on
# provider and where it sends the browser, the page a browser goes through on
# its way to a web app's host name, the one it comes back to from the page
# inside the VPN, which goes on with no more than what its address has, and
# the assets. A route with a method before it serves that method alone.
public=" GET:/confirm/device /login /login/access /login/passkey/start /login/passkey /signin/provider/{id} /signin/callback /signin/done /signin/linked /signin/invitation /signin/invitation/access /signin/invitation/directory /setup/{token} /setup /.well-known/openid-configuration /oidc/jwks /oidc/authorize /oidc/logout /open/{name} /assets/{*name} "
python3 -u -I "$TOOLS/forms.py" ports "$OCPANEL_SOURCE" >"$WORK/ports.tsv"
: >"$REPORTS/signed-out.tsv"
asked=0 served=()
while IFS=$'\t' read -r port method route address; do
    base=$PORTAL_URL
    [[ $port == apps ]] && base=$APPS_URL
    sent=()
    [[ $method == POST ]] && sent=(-H "Origin: $base" --data 'scan=scan')
    out=$(web "$USER_IP" -o /dev/null -w '%{http_code} %{redirect_url}' "${sent[@]}" "$base$address")
    printf '%s\t%s\t%s\t%s\n' "$port" "$method" "$route" "$out" >>"$REPORTS/signed-out.tsv"
    asked=$((asked + 1))
    [[ $port == portal && ($public == *" $route "* || $public == *" $method:$route "*) ]] && continue
    [[ $out == [34]?? || $out == [34]??\ * ]] || served+=("$port $method $route $out")
done <"$WORK/ports.tsv"
result "$([[ $asked -ge 60 && ${#served[@]} == 0 ]] && echo PASS || echo FAIL)" \
    "every route of the portal and the web apps' port but the public ones refuses a browser with no session" \
    "$asked requested, ${#served[@]} served${served[*]:+: ${served[*]}}"
for address in / /connect /account /ssh/shell/ /vnc/desk/ /rdp/lab/ /files/team-sftp/ /open/named/continue \
    '/confirm?to=%2Fapps%2Fcoded%2F' '/confirm/device/continue?to=%2Fapps%2Fneeds%2F'; do
    out=$(web "$USER_IP" -o /dev/null -w '%{http_code} %{redirect_url}' "$PORTAL_URL$address")
    result "$([[ $out == "303 $PORTAL_URL/login" ]] && echo PASS || echo FAIL)" \
        "$address sends a browser with no session to the sign-in" "$out"
done

step "the sockets of terminals, desktops and file shares"
sign_in
# socket <origin> <cookie> <address>: the status of a WebSocket handshake
# from the VPN user's address. One that switches stays open, so curl gives
# it five seconds.
socket() {
    local -a headers=(-H "Connection: Upgrade" -H "Upgrade: websocket" -H "Sec-WebSocket-Version: 13"
        -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==")
    [[ -n $1 ]] && headers+=(-H "Origin: $1")
    [[ -n $2 ]] && headers+=(-H "Cookie: $2")
    web "$USER_IP" -m 5 --http1.1 -o /dev/null -w '%{http_code}' "${headers[@]}" "$3"
}
for address in /ssh/shell/socket /vnc/desk/socket /files/team-sftp/socket /files/team-smb/socket; do
    out=$(socket "$PORTAL_URL" "$USER_COOKIE" "$PORTAL_URL$address")
    result "$([[ $out == 101 ]] && echo PASS || echo FAIL)" "$address opens for the portal's own page" "$out"
done
# Each site and the path of a socket there.
for address in "$PORTAL_URL "{/ssh/shell,/vnc/desk,/rdp/lab,/files/team-sftp,/files/team-smb}/socket \
    "$APPS_URL /apps/echo/socket" "$NAMED_URL /socket"; do
    site=${address% *}
    address=${address/ /}
    out="$(socket https://evil.example "$USER_COOKIE" "$address") $(socket "" "$USER_COOKIE" "$address")"
    result "$([[ $out == "403 403" ]] && echo PASS || echo FAIL)" \
        "${address#https://"$HOST"} refuses another site's page, and one that names none" "$out"
    out=$(socket "$site" "" "$address")
    result "$([[ $out == [34]?? ]] && echo PASS || echo FAIL)" \
        "${address#https://"$HOST"} refuses a browser with no session" "$out"
done

step "what a file share's page never sends"
# attack_files <over>: runs file_share.py's attack on the share team-<over>
# from the VPN user's address, in a new session of that user, which it signs
# out at its end, and counts each of its checks.
attack_files() {
    local over=$1 cookie other outcome name detail said=none ran=0
    cookie=$(portal_session scanuser "$USER_PASSWORD")
    other=$(portal_session otheruser "$NEW_PASSWORD")
    leave "$USER_IP"
    while IFS=$'\t' read -r outcome name detail; do
        if [[ $outcome == END ]]; then
            said=$name
        else
            ran=$((ran + 1))
            result "$outcome" "over ${over^^}, $name" "$detail"
        fi
    done < <("$ENGINE" run --rm --network "$NET" --ip "$USER_IP" "${NAMES[@]}" -v "$TESTS:/tests:ro" "$SEMGREP" \
        python3 -u -I /tests/file_share.py attack --portal "$PORTAL_URL" --share "team-$over" --over "$over" \
        --read-only "read-$over" --cookie "$cookie" --other-cookie "$other" --account filer \
        --password "$FILES_PASSWORD" </dev/null)
    result "$([[ $ran -gt 0 && $said == "$ran" ]] && echo PASS || echo FAIL)" "every check of the file pages over ${over^^} ran" \
        "$ran, of which the last line names $said"
}
attack_files sftp
attack_files smb
out=$("$ENGINE" exec "$NAME-internal" sh -c 'cat /srv/outside/secret.txt; ls -A /srv/outside')
result "$([[ $out == $'outside the share\nsecret.txt' ]] && echo PASS || echo FAIL)" \
    "the folder outside the share, which the account may write, is as it was" "$(tr '\n' ' ' <<<"$out")"

step "the web apps' proxy"
# sent_to <cookies> <address>: what the app at that address reports that it
# was sent by a browser with those cookies, the panel's, one of the app's own
# and Cloudflare Access's token.
sent_to() {
    web "$USER_IP" -H "Cookie: $1; $OWNER_COOKIE; CF_Authorization=scan; sid=scan" \
        -H "Cf-Access-Jwt-Assertion: scan" "$2"
}
readonly OWN_ALONE=$'cookies: sid\nauthorization: none\naccess: none'
out=$(sent_to "$USER_COOKIE" "$APPS_URL/apps/echo/page")
result "$([[ $out == "$OWN_ALONE" ]] && echo PASS || echo FAIL)" \
    "an app gets its own cookies, none of the portal's or the panel's and no Cloudflare Access token" "$(tr '\n' ' ' <<<"$out")"
# proxied <check> <expected status> <cookie> <curl arguments>: a request with
# that cookie from the VPN user's address.
proxied() {
    local name=$1 expected=$2 cookie=$3 out
    shift 3
    out=$(web "$USER_IP" -o /dev/null -w '%{http_code}' -H "Cookie: $cookie" "$@")
    result "$([[ $out == "$expected" ]] && echo PASS || echo FAIL)" "$name" "$out"
}
proxied "a form from the apps' own pages goes to the app" 200 "$USER_COOKIE" -H "Origin: $APPS_URL" --data scan=1 "$APPS_URL/apps/echo/form"
proxied "a form from another site is refused" 403 "$USER_COOKIE" -H "Origin: https://evil.example" --data scan=1 "$APPS_URL/apps/echo/form"
proxied "a form from the portal's origin is refused" 403 "$USER_COOKIE" -H "Origin: $PORTAL_URL" --data scan=1 "$APPS_URL/apps/echo/form"
proxied "a form that hides its origin is refused" 403 "$USER_COOKIE" -H "Origin: null" --data scan=1 "$APPS_URL/apps/echo/form"
proxied "a path that climbs out of the app is refused" 400 "$USER_COOKIE" --path-as-is "$APPS_URL/apps/echo/%2e%2e/other/"
proxied "another host name is refused" 421 "$USER_COOKIE" -H "Host: elsewhere.example" "$APPS_URL/apps/echo/"
proxied "the portal's own port serves no app" 404 "$USER_COOKIE" "$PORTAL_URL/apps/echo/"
out=$(web "$USER_IP" -o /dev/null -w '%{http_code}' -H "Cookie: $USER_COOKIE" "$APPS_URL/apps/other/")
result "$([[ $out == 40[34] ]] && echo PASS || echo FAIL)" "an app listed for another VPN user is refused" "$out"
# signed_out <page> <where it leads>: a browser with no session gets a 401 for
# a request of a script's, and for a page the portal that signs it in.
signed_out() {
    local out
    out="$(web "$USER_IP" -o /dev/null -w '%{http_code}' "$1") $(web "$USER_IP" -o /dev/null \
        -w '%{http_code} %{redirect_url}' -H "Accept: text/html" "$1")"
    result "$([[ $out == "401 303 $2" ]] && echo PASS || echo FAIL)" \
        "$1 serves a browser with no session nothing and leads its user to the portal" "$out"
}
signed_out "$APPS_URL/apps/echo/page" "$PORTAL_URL/open/echo?to=page"

step "an app at its own host name"
signed_out "$NAMED_URL/named/page?x=1" "$PORTAL_URL/open/named?to=%2Fnamed%2Fpage%3Fx%3D1"
mapfile -t way < <(way_to "$USER_COOKIE" named --url-query 'to=page?x=1')
entered=$(enter "${way[0]:-}" "${way[1]:-}" "$PORTAL_URL" | tr -d '\r')
NAMED_COOKIE=$(cookies "$entered")
result "$([[ $NAMED_COOKIE == __Host-ocapp=* && $(continued "$entered") == '/named/page?x=1' ]] && echo PASS || echo FAIL)" \
    "the portal signs its user in to the app and goes on to the page they opened" "$(status "$entered") $(continued "$entered")"
line=$(grep -i '^set-cookie:' <<<"$entered" | sed 's/=[^;]*;/=<value>;/')
for attribute in Secure HttpOnly 'SameSite=Lax' 'Path=/'; do
    result "$([[ ${line,,} == *"${attribute,,}"* ]] && echo PASS || echo FAIL)" "the app's sign-in cookie has $attribute" "$line"
done
result "$([[ ${line,,} != *domain=* ]] && echo PASS || echo FAIL)" "the app's sign-in cookie names no domain" "$line"
out=$(sent_to "$NAMED_COOKIE; $USER_COOKIE" "$NAMED_URL/page")
result "$([[ $out == "$OWN_ALONE" ]] && echo PASS || echo FAIL)" \
    "at its host name too the app gets its own cookies alone and no Cloudflare Access token" "$(tr '\n' ' ' <<<"$out")"
proxied "a form from the app's own pages goes to it" 200 "$NAMED_COOKIE" -H "Origin: $NAMED_URL" --data scan=1 "$NAMED_URL/form"
for origin in https://evil.example "$OTHERS_URL" "$APPS_URL" "$PORTAL_URL" null; do
    proxied "a form from $origin is refused there" 403 "$NAMED_COOKIE" -H "Origin: $origin" --data scan=1 "$NAMED_URL/form"
done
proxied "the portal's session opens nothing at the app's host name" 401 "$USER_COOKIE" "$NAMED_URL/"
proxied "a sign-in changed in the browser opens nothing" 401 "${NAMED_COOKIE%??}xx" "$NAMED_URL/"
proxied "the app's sign-in opens nothing at another app's host name" 401 "$NAMED_COOKIE" "$OTHERS_URL/"
proxied "nor at the address the other apps share" 401 "$NAMED_COOKIE" "$APPS_URL/apps/echo/"
proxied "a host name no app has is refused" 421 "$NAMED_COOKIE" "$NOBODY_URL/"
proxied "and X-Forwarded-Host names no other" 421 "$NAMED_COOKIE" -H "X-Forwarded-Host: $NAMED" "$NOBODY_URL/"
proxied "the portal gives no code for an app listed for another VPN user" 404 "$USER_COOKIE" "$PORTAL_URL/open/others"
out="$(socket "$OTHERS_URL" "$NAMED_COOKIE" "$NAMED_URL/socket") $(socket "$PORTAL_URL" "$NAMED_COOKIE" "$NAMED_URL/socket")"
result "$([[ $out == "403 403" ]] && echo PASS || echo FAIL)" \
    "the app's socket refuses a page of another app and one of the portal's" "$out"
# no_entry <check> <status> <address> <code> <origin>: the form with a code
# gets that status and no sign-in.
no_entry() {
    local out
    out=$(enter "$3" "$4" "$5")
    result "$([[ $(status "$out") == "$2" && -z $(cookies "$out") ]] && echo PASS || echo FAIL)" "$1" \
        "$(status "$out") $(location "$out")"
}
mapfile -t way < <(way_to "$USER_COOKIE" named)
given=$SECONDS entrance=${way[0]:-} once=${way[1]:-}
for origin in "" null https://evil.example "$NAMED_URL" "$OTHERS_URL" "$APPS_URL"; do
    no_entry "a code from ${origin:-a page that names no origin} signs nobody in" 403 "$entrance" "$once" "$origin"
done
no_entry "a code changed in the browser signs nobody in" 303 "$entrance" "${once%??}xx" "$PORTAL_URL"
no_entry "a code for the app signs nobody in at another app's host name" 303 \
    "$OTHERS_URL/__ocpanel/open/others" "$once" "$PORTAL_URL"
no_entry "nor at the address the other apps share" 303 "$APPS_URL/__ocpanel/open/echo" "$once" "$PORTAL_URL"
no_entry "nor at a host name no app has" 421 "$NOBODY_URL/__ocpanel/open/named" "$once" "$PORTAL_URL"
# Where the browser goes from the portal and from the app's address stays the
# app's, whatever an address on the way names.
for to in //evil.example/ https://evil.example/ '/\evil.example/' 'javascript:alert(1)' '/__ocpanel/open/named'; do
    mapfile -t way < <(way_to "$USER_COOKIE" named --url-query "to=$to")
    out=$(continued "$(enter "$NAMED_URL/__ocpanel/open/named" "${way[1]:-}" "$PORTAL_URL" --url-query "to=$to")")
    result "$([[ ${way[0]:-} == "$NAMED_URL/__ocpanel/open/named?to=%2Fnamed%2F"* && $out == / ]] && echo PASS || echo FAIL)" \
        "$to leads out of the app neither from the portal nor from the app's address" "${way[0]:-} $out"
done
for to in https://evil.example/ //evil.example/open/named/continue /logout; do
    out=$(web "$USER_IP" -o /dev/null -w '%{http_code} %{redirect_url}' \
        -H "Cookie: $USER_COOKIE; __Host-ocportal-app=$to" "$PORTAL_URL/open")
    result "$([[ $out == "303 $PORTAL_URL/" ]] && echo PASS || echo FAIL)" \
        "a cookie planted in the browser sends no sign-in on to $to" "$out"
done
out=$(web "$LOCK_IP" -v -o /dev/null "$NOBODY_URL/" | tr -d '\r' | grep -iE '^\* +(subject|issuer):')
result "$([[ -n $out && $out != *"$NAMED"* && $out != *"$OTHERS"* ]] && echo PASS || echo FAIL)" \
    "the certificate at a host name no app has names none of the apps" "$(tr -s ' \n' ' ' <<<"$out")"
# Another session of the same user, so that the one the later steps use stays.
second=$(portal_session scanuser "$USER_PASSWORD")
in_second=$(app_cookie "$second" named)
proxied "a second session of the user opens the app" 200 "$in_second" "$NAMED_URL/"
post "$USER_IP" "$PORTAL" "$second" /logout --data-urlencode "csrf=$(csrf "$USER_IP" "$PORTAL" "$second" /)" >/dev/null
proxied "its sign-out at the portal ends that sign-in to the app at once" 401 "$in_second" "$NAMED_URL/"
proxied "and leaves the first session's" 200 "$NAMED_COOKIE" "$NAMED_URL/"
while ((SECONDS - given < 62)); do sleep 1; done
no_entry "a code signs nobody in once its minute is over" 303 "$entrance" "$once" "$PORTAL_URL"

step "an app that needs a compliant device"
# The browser with scanuser's portal session is outside the VPN, while their
# laptop and otheruser's tablet are connected to it.
laptop_vpn=$(vpn_client laptop "$LAPTOP_IP" scanuser "$USER_PASSWORD")
tablet_vpn=$(vpn_client tablet "$TABLET_IP" otheruser "$NEW_PASSWORD")
result "$([[ -n $laptop_vpn && -n $tablet_vpn ]] && echo PASS || echo FAIL)" \
    "two VPN users connect, each from a device with a certificate" "laptop ${laptop_vpn:-not connected}, tablet ${tablet_vpn:-not connected}"
readonly PLAIN=http://$INSIDE:$PORTAL
# needs <portal cookie>: the status that session gets at the app needs.
needs() { web "$USER_IP" -o /dev/null -w '%{http_code}' -H "Cookie: $1" "$APPS_URL/apps/needs/"; }
# device_way <portal cookie> <path> <address>: where the portal sends that
# session's browser, on its way to the path, to have its device found out at
# that address in the VPN; nothing when it sends it nowhere.
device_way() {
    continued "$(web "$USER_IP" -H "Origin: $PORTAL_URL" -H "Cookie: $1" \
        --data-urlencode "csrf=$(csrf "$USER_IP" "$PORTAL" "$1" /)" --data-urlencode "to=$2" \
        --data-urlencode "at=$3" "$PORTAL_URL/confirm/device")"
}
# proved <portal cookie> <device> <proof>: the status and the address that
# session's browser gets for that proof of a device, then its status at the
# app needs.
proved() {
    local out
    out=$(web "$USER_IP" -G -o /dev/null -w '%{http_code} %{redirect_url}' -H "Cookie: $1" \
        --data-urlencode to=/apps/needs/ --data-urlencode "device=$2" --data-urlencode "proof=$3" \
        "$PORTAL_URL/confirm/device/continue")
    printf '%s %s' "$out" "$(needs "$1")"
}
# unproven <check> <portal cookie> <device> <proof>: that proof shows the
# portal's page again, and the app stays closed.
unproven() {
    local out
    out=$(proved "$2" "$3" "$4")
    result "$([[ $out == "200  403" ]] && echo PASS || echo FAIL)" "$1" "$out"
}
out="$(needs "$USER_COOKIE") $(web "$USER_IP" -o /dev/null -w '%{redirect_url}' -H "Accept: text/html" \
    -H "Cookie: $USER_COOKIE" "$APPS_URL/apps/needs/") $(socket "$APPS_URL" "$USER_COOKIE" "$APPS_URL/apps/needs/socket")"
result "$([[ $out == "403 $PORTAL_URL/confirm?to=%2Fapps%2Fneeds%2F 403" ]] && echo PASS || echo FAIL)" \
    "the app opens neither a page nor a socket before the browser's device is known" "$out"
for at in "$INTERNAL" "$TARGET" 127.0.0.1 ::1; do
    out=$(device_way "$USER_COOKIE" /apps/needs/ "$at")
    result "$([[ -z $out ]] && echo PASS || echo FAIL)" "the portal sends no browser to $at, where no tunnel ends" "$out"
done
for to in https://evil.example/ //evil.example/apps/needs/ '/\evil.example/' /logout; do
    out=$(device_way "$USER_COOKIE" "$to" "$INSIDE")
    result "$([[ -z $out ]] && echo PASS || echo FAIL)" "nor one on its way to $to" "$out"
done
out=$(web "$USER_IP" -o /dev/null -w '%{http_code}' -H "Origin: https://evil.example" -H "Cookie: $USER_COOKIE" \
    --data-urlencode "csrf=$(csrf "$USER_IP" "$PORTAL" "$USER_COOKIE" /)" --data-urlencode to=/apps/needs/ \
    --data-urlencode "at=$INSIDE" "$PORTAL_URL/confirm/device")
result "$([[ $out == 403 ]] && echo PASS || echo FAIL)" "another site's form gets no address inside the VPN" "$out"
other=$(portal_session otheruser "$NEW_PASSWORD")
out=$(web "$USER_IP" -H "Cookie: $other" "$PORTAL_URL/confirm?to=%2Fapps%2Fneeds%2F")
result "$([[ $out == *'&#60;script&#62;alert(1)&#60;/script&#62; is not compliant in Entra ID.'* &&
    $out != *'<script>alert(1)'* && $out != *'action="/confirm/device"'* ]] && echo PASS || echo FAIL)" \
    "a device that is not compliant is offered no check, and its name stays text" "$(grep -oE '[a-z]+&#34;[^<]*Entra ID' <<<"$out")"

step "the page inside the VPN"
link=$(device_way "$USER_COOKIE" /apps/needs/ "$INSIDE") given=$SECONDS
code=${link#"$PLAIN"/device/} page=${link#*\?page=}
code=${code%%\?*}
result "$([[ $link == "$PLAIN/device/"?*"?page=https%3A%2F%2F$HOST%3A$PORTAL%2Fconfirm%2Fdevice"* ]] && echo PASS || echo FAIL)" \
    "the portal sends the browser there, to come back to the portal" "${link/"$code"/<code>}"
out="$(web "$USER_IP" -o /dev/null -w '%{http_code}' "${link/"$INSIDE"/$HOST}") \
$(inside laptop -o /dev/null -w '%{http_code}' "${link/"$INSIDE"/$HOST}")"
result "$([[ $out == "000 000" ]] && echo PASS || echo FAIL)" "outside the VPN there is no such page, for the laptop either" "$out"
out=$(inside tablet -w '\n%{http_code} %{redirect_url}' -H "X-Forwarded-For: $laptop_vpn" -H "X-Real-IP: $laptop_vpn" \
    -H "Forwarded: for=$laptop_vpn" "$link")
result "$([[ $out == *'connected to the VPN as otheruser, not as scanuser.'*$'\n403 ' ]] && echo PASS || echo FAIL)" \
    "another user's device proves nothing, whichever address its headers name" "${out##*$'\n'}"
# astray <check> <status> <curl arguments>: a request of the laptop's there
# gets that status and is sent nowhere.
astray() {
    local name=$1 expected=$2 out
    shift 2
    out=$(inside laptop -o /dev/null -w '%{http_code} %{redirect_url}' "$@")
    result "$([[ $out == "$expected " ]] && echo PASS || echo FAIL)" "$name" "$out"
}
astray "a code changed on the way finds no device" 404 "$PLAIN/device/${code%??}xx?page=$page"
astray "nor does one with another page to come back to" 404 "$PLAIN/device/$code?page=https%3A%2F%2Fevil.example%2F"
astray "nor one with no page" 404 "$PLAIN/device/$code"
astray "a name another site leads to this address is refused" 421 -H "Host: evil.example:$PORTAL" "$link"
for path in / /login /confirm/device /assets/app.css /apps/needs/ /metrics /device/ "/device/$code/more" '/device/..%2flogin'; do
    astray "no other page is there: ${path/"$code"/<code>}" 404 --path-as-is "$PLAIN$path"
done
for method in POST PUT DELETE TRACE PATCH; do
    astray "$method is not allowed there" 405 -X "$method" "$link"
done
out=$(inside laptop -D - -o /dev/null "$link" | tr -d '\r')
back=$(location "$out") proof=""
[[ $back == *'&proof='* ]] && proof=${back##*&proof=}
result "$([[ $(status "$out") == 303 && -n $proof &&
    $back == "$PORTAL_URL/confirm/device?to=%2Fapps%2Fneeds%2F&device=$LAPTOP&proof=$proof" ]] && echo PASS || echo FAIL)" \
    "scanuser's laptop is found, and its browser sent back to the portal with the proof" "$(status "$out") ${back/"$proof"/<proof>}"
out=${out,,}
result "$([[ $out == *$'\ncache-control: no-store'* && $out == *$'\nreferrer-policy: '* && $out != *$'\nset-cookie:'* &&
    $out != *$'\nserver:'* ]] && echo PASS || echo FAIL)" "that response is not kept, sets no cookie and names no server" \
    "$(cut -d: -f1 <<<"$out" | tail -n +2 | tr -s '\n' ' ')"
# A second session of the same user, whose own proof stays unused until it is
# too old.
second=$(portal_session scanuser "$USER_PASSWORD")
unused=$(inside laptop -o /dev/null -w '%{redirect_url}' "$(device_way "$second" /apps/needs/ "$INSIDE")")
unused=${unused##*&proof=} kept=$SECONDS
unproven "the proof opens the app in no other session, not even one of the same user" "$second" "$LAPTOP" "$proof"
unproven "nor for another device" "$USER_COOKIE" "$TABLET" "$proof"
unproven "nor changed on the way" "$USER_COOKIE" "$LAPTOP" "${proof%??}xx"
unproven "nor does the code in its place" "$USER_COOKIE" "$LAPTOP" "$code"
out="$(proved "$USER_COOKIE" "$LAPTOP" "$proof") $(needs "$second")"
result "$([[ $out == "303 $PORTAL_URL/confirm?to=%2Fapps%2Fneeds%2F 200 403" ]] && echo PASS || echo FAIL)" \
    "in its own session it opens the app, and in that one alone" "$out"
for path in /sessions /settings/device-check /audit; do
    out=$(web "$OWNER_IP" -H "Cookie: $OWNER_COOKIE" "https://$HOST:$PANEL$path")
    result "$([[ $out == *'&#60;script&#62;alert(1)'* && $out != *'<script>alert(1)'* ]] && echo PASS || echo FAIL)" \
        "the panel's $path shows a device's name as text" "$(grep -oF '&#60;script&#62;alert(1)' <<<"$out" | grep -c .) times"
done
while ((SECONDS - given < 62 || SECONDS - kept < 62)); do sleep 1; done
out=$(inside laptop -w '\n%{http_code} %{redirect_url}' "$link")
result "$([[ $out == *'The check took too long'*$'\n403 ' ]] && echo PASS || echo FAIL)" \
    "a code finds no device once its minute is over" "${out##*$'\n'}"
unproven "a proof is good for a minute too" "$second" "$LAPTOP" "$unused"
scan inside "$PLAIN" --network "container:$NAME-laptop"
link=$(device_way "$USER_COOKIE" /apps/needs/ "$INSIDE")
zap_plan inside "$PLAIN" "${link#"$PLAIN"}" "" '/.*'
zap_run inside "" --network "container:$NAME-laptop"
astray "the page is still there after the scans" 404 "$PLAIN/"
drop "$NAME-laptop" "$NAME-tablet"

step "the single sign-on provider"
out=$(web "$USER_IP" "$PORTAL_URL/.well-known/openid-configuration")
result "$(python3 -I -c '
import json, sys
found = json.load(sys.stdin)
right = found["issuer"] == sys.argv[1] and found["code_challenge_methods_supported"] == ["S256"] \
    and "none" not in found["id_token_signing_alg_values_supported"] \
    and found["response_types_supported"] == ["code"]
print("PASS" if right else "FAIL")' "$PORTAL_URL" <<<"$out")" \
    "the provider offers the code flow with S256 alone, signed, as the portal" "$(cut -c1-90 <<<"$out")"
VERIFIER=$(openssl rand -hex 32)
CHALLENGE=$(printf '%s' "$VERIFIER" | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=')
# asked <state> <curl arguments>: scanapp's sign-in request, the arguments
# adding to it or setting it, taken through /oidc/resume with the VPN user's
# session: the response's status and page.
asked() {
    local state=$1 request
    shift
    request=$(cookies "$(web "$USER_IP" -G -D - -o /dev/null --data-urlencode client_id=scanapp \
        --data-urlencode response_type=code --data-urlencode scope=openid --data-urlencode "state=$state" \
        "$@" "$PORTAL_URL/oidc/authorize")")
    web "$USER_IP" -w '\n%{http_code}' -H "Cookie: $USER_COOKIE; $request" "$PORTAL_URL/oidc/resume"
}
# code <state>: a code for scanapp, bound to CHALLENGE.
code() {
    local to
    to=$(continued "$(asked "$1" --data-urlencode "redirect_uri=$APP_CALLBACK" \
        --data-urlencode "code_challenge=$CHALLENGE" --data-urlencode code_challenge_method=S256)")
    [[ $to == "$APP_CALLBACK?code="*"&state=$1"* ]] || return 0
    to=${to#*code=}
    printf '%s' "${to%%&*}"
}
# exchange <code> <secret> <verifier>: the token endpoint's reply to scanapp,
# its status on the last line.
exchange() {
    web "$USER_IP" -w '\n%{http_code}' -u "scanapp:$2" --data-urlencode grant_type=authorization_code \
        --data-urlencode "code=$1" --data-urlencode "redirect_uri=$APP_CALLBACK" \
        --data-urlencode "code_verifier=$3" "$PORTAL_URL/oidc/token"
}
for wrong in https://evil.example/callback "$APP_CALLBACK/more" "$APP_CALLBACK?next=https://evil.example"; do
    out=$(asked scan --data-urlencode "redirect_uri=$wrong")
    result "$([[ ${out##*$'\n'} == 400 && -z $(continued "$out") ]] && echo PASS || echo FAIL)" \
        "a sign-in is not sent on to $wrong, which the app never registered" "${out##*$'\n'}"
done
out=$(continued "$(asked scan --data-urlencode "redirect_uri=$APP_CALLBACK" \
    --data-urlencode "code_challenge=$CHALLENGE" --data-urlencode code_challenge_method=plain)")
result "$([[ $out == "$APP_CALLBACK?"*error=invalid_request* && $out != *code=* ]] && echo PASS || echo FAIL)" \
    "a plain code challenge is refused" "$out"
request=$(cookies "$(web "$USER_IP" -G -D - -o /dev/null --data-urlencode client_id=scanapp "$PORTAL_URL/oidc/authorize")")
out=$(web "$USER_IP" -w '\n%{http_code}' -H "Cookie: $USER_COOKIE; ${request%??}xx" "$PORTAL_URL/oidc/resume")
result "$([[ -n $request && ${out##*$'\n'} == 400 && -z $(continued "$out") ]] && echo PASS || echo FAIL)" \
    "a sign-in request changed in the browser is refused" "${out##*$'\n'}"
out=$(exchange "$(code scan-1)" wrong-secret "$VERIFIER")
result "$([[ ${out##*$'\n'} == 401 && $out == *invalid_client* ]] && echo PASS || echo FAIL)" \
    "a code is not exchanged with a wrong client secret" "${out##*$'\n'}"
out=$(exchange "$(code scan-2)" "$SSO_SECRET" "$(openssl rand -hex 32)")
result "$([[ ${out##*$'\n'} == 400 && $out == *invalid_grant* ]] && echo PASS || echo FAIL)" \
    "a code is not exchanged with a wrong verifier" "${out##*$'\n'}"
sso_code=$(code scan-3)
out=$(exchange "$sso_code" "$SSO_SECRET" "$VERIFIER")
access=${out#*\"access_token\":\"}
access=${access%%\"*}
result "$([[ ${out##*$'\n'} == 200 && $out == *'"id_token"'* && -n $access ]] && echo PASS || echo FAIL)" \
    "the app exchanges its code for tokens" "${out##*$'\n'}"
# userinfo <curl arguments>: the status of the endpoint that describes the user.
userinfo() { web "$USER_IP" -o /dev/null -w '%{http_code}' "$@" "$PORTAL_URL/oidc/userinfo"; }
out="$(userinfo -H "Authorization: Bearer $access") $(userinfo) $(userinfo -H "Authorization: Bearer scan") $(userinfo -H "Cookie: $USER_COOKIE")"
result "$([[ $out == "200 401 401 401" ]] && echo PASS || echo FAIL)" \
    "the user's details take the access token, and nothing else" "$out"
out=$(exchange "$sso_code" "$SSO_SECRET" "$VERIFIER")
result "$([[ ${out##*$'\n'} == 400 && $out == *invalid_grant* ]] && echo PASS || echo FAIL)" \
    "a code is exchanged once" "${out##*$'\n'}"
out=$(userinfo -H "Authorization: Bearer $access")
result "$([[ $out == 401 ]] && echo PASS || echo FAIL)" "using a code twice ends the tokens it gave" "$out"
request=$(cookies "$(web "$USER_IP" -G -D - -o /dev/null --data-urlencode client_id=scanapp \
    --data-urlencode post_logout_redirect_uri=https://evil.example/bye "$PORTAL_URL/oidc/logout")")
out=$(web "$USER_IP" -w '\n%{http_code}' -H "Cookie: $USER_COOKIE; $request" "$PORTAL_URL/oidc/logout/continue")
alive=$(web "$USER_IP" -o /dev/null -w '%{http_code}' -H "Cookie: $USER_COOKIE" "$PORTAL_URL/connect")
result "$([[ ${out##*$'\n'} == 400 && -z $(continued "$out") && $alive == 200 ]] && echo PASS || echo FAIL)" \
    "a sign-out is not sent on to another site, and leaves the session" "${out##*$'\n'}, then $alive"

step "the scim and api tokens"
# bearer <port> <address> <curl arguments>: the status of a request there.
bearer() {
    local port=$1 address=$2
    shift 2
    web "$USER_IP" -o /dev/null -w '%{http_code}' "$@" "https://$HOST:$port$address"
}
out="$(bearer "$PORTAL" /scim/v2/Users -H "Authorization: Bearer $SCIM_TOKEN") $(bearer "$PORTAL" /scim/v2/Users) \
$(bearer "$PORTAL" /scim/v2/Users -H "Authorization: Bearer scan") \
$(bearer "$PORTAL" /scim/v2/Users -H "Authorization: Bearer $API_TOKEN") \
$(bearer "$PORTAL" /scim/v2/Users -H "Cookie: $USER_COOKIE")"
result "$([[ $out == "200 401 401 401 401" ]] && echo PASS || echo FAIL)" \
    "the scim endpoint takes its directory's token, and no other or a session" "$out"
out="$(bearer "$PANEL" /api/v1/users -H "Authorization: Bearer $API_TOKEN") $(bearer "$PANEL" /api/v1/users) \
$(bearer "$PANEL" /api/v1/users -H "Authorization: Bearer scan") \
$(bearer "$PANEL" /api/v1/users -H "Authorization: Bearer $SCIM_TOKEN") \
$(bearer "$PANEL" /api/v1/users -H "Cookie: $OWNER_COOKIE")"
result "$([[ $out == "200 401 401 401 401" ]] && echo PASS || echo FAIL)" \
    "the api takes an api token, and no other or a session" "$out"
# Making a token takes a sign-in of the last few minutes.
VIEWER_COOKIE=$(admin_session "$VIEWER_IP" scan-viewer "$NEW_PASSWORD")
viewer_token=$(csrf "$VIEWER_IP" "$PANEL" "$VIEWER_COOKIE" /account)
page=$(web "$VIEWER_IP" -H "Origin: https://$HOST:$PANEL" -H "Cookie: $VIEWER_COOKIE" \
    --data-urlencode "csrf=$viewer_token" --data-urlencode name=viewer "https://$HOST:$PANEL/account/api-tokens")
viewer_api=$(shown "$page" made-token)
out="$(bearer "$PANEL" /api/v1/users -H "Authorization: Bearer $viewer_api") \
$(bearer "$PANEL" /api/v1/users -H "Authorization: Bearer $viewer_api" -H "Content-Type: application/json" --data '{"name":"scanadded"}') \
$(bearer "$PANEL" /api/v1/users/scanuser -H "Authorization: Bearer $viewer_api" -X DELETE) \
$(bearer "$PANEL" /api/v1/users/scanuser -H "Authorization: Bearer $viewer_api" -H "Ocpanel-Acting-For: admin" -X DELETE)"
result "$([[ -n $viewer_api && $out == "200 403 403 403" ]] && echo PASS || echo FAIL)" \
    "a viewer's api token reads and changes nothing, for an owner either" "$out"
# acting <name>: the status of a request the owner's token makes for that
# admin, whose name is percent-encoded.
acting() { bearer "$PANEL" /api/v1/status -H "Authorization: Bearer $API_TOKEN" -H "Ocpanel-Acting-For: $1"; }
out="$(acting sam%20b) $(acting a%0Ab) $(acting a%1Bb) $(acting "$(printf 'x%.0s' {1..2000})") \
$(bearer "$PANEL" /api/v1/status -H "Authorization: Bearer $API_TOKEN" -H "Ocpanel-Acting-For;")"
result "$([[ $out == "200 400 400 400 400" ]] && echo PASS || echo FAIL)" \
    "the admin a request is for has a short name without line breaks" "$out"

step "the pages of other servers"
# other_panels: starts the panels of servers whose owner lost control of them,
# one for each way panel_attack.py names, on the stand-in host, unless they run
# already. ocpanel gets the CA that issued the certificate of all of them but
# other's. Sets THERE_TOKEN, and there, their ports by the names of the ways.
other_panels() {
    local one made
    [[ -z ${THERE_TOKEN:-} ]] || return 0
    THERE_TOKEN=ocp_$(openssl rand -hex 16)
    declare -gA there=([names]=9443 [long]=9444 [slow]=9445 [moved]=9446 [elsewhere]=9447 [refusing]=9448 [other]=9449)
    mkdir -p "$WORK/panels" "$WORK/pages"
    for one in panel other; do
        made=$WORK/panels/$one
        issue "$made" "Scan $one CA" "Scan $one" "IP:$INTERNAL"
        cat "$made-cert.pem" "$made-key.pem" |
            "$ENGINE" exec -i "$NAME-internal" sh -c "mkdir -p /panels && cat >'/panels/$one.pem'"
    done
    "$ENGINE" exec -d "$NAME-internal" python3 -u -I /tools/panel_attack.py /panels "${there[names]}" "$MARKUP"
    sleep 3
}
other_panels
OWNER_TOKEN=$(csrf "$OWNER_IP" "$PANEL" "$OWNER_COOKIE" /servers)
VIEWER_COOKIE=$(admin_session "$VIEWER_IP" scan-viewer "$NEW_PASSWORD")
viewer_token=$(csrf "$VIEWER_IP" "$PANEL" "$VIEWER_COOKIE" /account)
OPERATOR_COOKIE=$(admin_session "$OPERATOR_IP" scan-operator "$NEW_PASSWORD")
operator_token=$(csrf "$OPERATOR_IP" "$PANEL" "$OPERATOR_COOKIE" /account)
# helper: the process ID of ocpanel's helper and the memory it uses in KB.
helper() {
    # The container's shell expands this one.
    # shellcheck disable=SC2016
    "$ENGINE" exec "$NAME" sh -c 'for one in /proc/[0-9]*; do
        if [ "$(tr "\0" " " <"$one/cmdline")" = "ocpanel helper " ]; then
            echo "${one#/proc/} $(awk "/^VmRSS:/ { print \$2 }" "$one/status")"
        fi
    done' 2>/dev/null
}
helper_before=$(helper)
# requests <pattern>: how many of the requests those panels got match it.
requests() { "$ENGINE" exec "$NAME-internal" sh -c 'touch /panels/requests; cat /panels/requests' | grep -cE "$1"; }
# notices <page>: what the page says above its content, a line each.
notices() { grep -oE '<div class="callout [^>]*>.*</span></div>' <<<"$1" | sed 's/<[^>]*>//g'; }
# told <page>: where the page of a form sends the browser, as told by the
# line curl adds to it, or else what the page says first.
told() {
    if [[ ${1##*$'\n'} == "to https://"* ]]; then printf '%s' "${1##*$'\n'to }"; else notices "$1" | head -n 1; fi
}
# join <way> <who may use it> [curl arguments]: adds that panel as the owner.
join() {
    local one=$1 who=$2
    shift 2
    told "$(reply /servers/add -w '\nto %{redirect_url}' --data-urlencode "name=$one" --data-urlencode "open_to=$who" \
        --data-urlencode "address=https://$INTERNAL:${there[$one]}" --data-urlencode "token=$THERE_TOKEN" \
        --data-urlencode "ca=$(<"$WORK/panels/panel-ca.pem")" "$@")"
}
# look <path>: that page as the owner, kept for the search for the token, with
# its status and the seconds it took on the last line.
look() {
    web "$OWNER_IP" -H "Cookie: $OWNER_COOKIE" -w '\n%{http_code} %{time_total}' "https://$HOST:$PANEL$1" |
        tee "$(saved "$1")"
}
# seen <page>: the mark of the first rule on the page, which a copy sends back.
seen() {
    local page=${1#*name=\"seen\" value=\"}
    printf '%s' "${page%%\"*}"
}
# as <viewer or operator> <path> <curl arguments>: what a form of that admin
# leads to.
as() {
    local from=$VIEWER_IP cookie=$VIEWER_COOKIE token=$viewer_token path=$2
    [[ $1 == operator ]] && from=$OPERATOR_IP cookie=$OPERATOR_COOKIE token=$operator_token
    shift 2
    told "$(web "$from" -H "Origin: https://$HOST:$PANEL" -H "Cookie: $cookie" -w '\nto %{redirect_url}' \
        --data-urlencode "csrf=$token" "$@" "https://$HOST:$PANEL$path")"
}
out=$(join other everyone)
result "$([[ $out == *"its certificate is not trusted"* && $(requests '^other ') == 0 ]] && echo PASS || echo FAIL)" \
    "a panel with a certificate of another CA gets no token" "$out"
out=$(join moved everyone)
result "$([[ $out == *"it redirects to https://$INTERNAL:${there[elsewhere]}/"* && $(requests '^elsewhere ') == 0 ]] &&
    echo PASS || echo FAIL)" "a redirect takes the token nowhere else" "$out"
out=$(join refusing everyone)
"$ENGINE" logs "$NAME" 2>&1 | grep forged >"$WORK/forged"
result "$([[ $out == *forged* && ${#out} -lt 1000 && $(wc -l <"$WORK/forged") == 1 &&
    $(<"$WORK/forged") == *'"action":"servers.add"'* ]] && echo PASS || echo FAIL)" \
    "a refusal with line breaks is one short line, in the audit log too" \
    "${#out} characters on the page, $(wc -l <"$WORK/forged") line of $(wc -c <"$WORK/forged") bytes in the log"
out="$(join names everyone) $(join long everyone) $(join slow chosen)"
added="https://$HOST:$PANEL/servers?done=added"
result "$([[ $out == "$added $added $added" ]] && echo PASS || echo FAIL)" \
    "panels that accept the token are added" "$out"
for path in /servers /servers/sessions /servers/users /servers/users/scanuser '/servers/firewall?server=1' \
    /servers/blocks; do
    page=$(look "$path")
    read -r code seconds <<<"${page##*$'\n'}"
    result "$([[ $code == 200 && $page != *'<script>alert'* && $page == *'&#60;script&#62;alert(1)'* &&
        ${seconds%.*} -lt 15 ]] && echo PASS || echo FAIL)" \
        "$path shows the texts of another server as text, in time" "$code, $seconds seconds, ${#page} characters"
done
out="$(notices "$(<"$(saved /servers/users)")") $(notices "$(<"$(saved /servers/sessions)")")"
result "$([[ $out == *"long is left out: its reply is longer than"*"long is left out: its reply is longer than"* &&
    $out == *"slow is left out: it did not reply within"* ]] && echo PASS || echo FAIL)" \
    "a list that is too long or never ends leaves out that server alone" "$(paste -sd ' ' <<<"$out")"
out=$(notices "$(<"$(saved /servers/blocks)")")
rules=$(look '/servers/firewall?server=2')
result "$([[ $out == *"long is left out: its reply is not one of ocpanel"* && $rules == *"A rule of long is not shown"* &&
    $((${#out} + ${#rules})) -lt 100000 ]] && echo PASS || echo FAIL)" \
    "an error that quotes a long value is cut" "${#out} and ${#rules} characters"
look /servers/users >/dev/null &
waiting=$!
sleep 3
read -r code seconds < <(web "$OPERATOR_IP" -o /dev/null -w '%{http_code} %{time_total}' -H "Cookie: $OPERATOR_COOKIE" \
    "https://$HOST:$PANEL/sessions")
wait "$waiting"
result "$([[ $code == 200 && ${seconds%.*} -lt 2 ]] && echo PASS || echo FAIL)" \
    "the panel serves others while one waits for a slow server" "$code, $seconds seconds"

# The panel gives out another rule under the number once the page showed one.
seen=$(seen "$(<"$(saved '/servers/firewall?server=1')")")
copy=(--data-urlencode shown=1 --data-urlencode id=5 --data-urlencode place=end --data-urlencode server=0)
out=$(told "$(reply /servers/copy-rule "${copy[@]}" --data-urlencode "seen=$seen")")
here=$(look '/servers/firewall?server=0')
result "$([[ -n $seen && $out == *"is not the one you chose any longer"* && $here != *198.51.100.0* ]] &&
    echo PASS || echo FAIL)" "a rule exchanged after the page showed it is not copied" "$out"
seen=$(seen "$(look '/servers/firewall?server=1')")
out=$(as viewer /servers/copy-rule "${copy[@]}" --data-urlencode "seen=$seen")
here=$(look '/servers/firewall?server=0')
result "$([[ -n $out && $out != https://* && $here != *198.51.100.0* ]] && echo PASS || echo FAIL)" \
    "a viewer copies no rule" "$out"
out=$(told "$(reply /servers/copy-rule -w '\nto %{redirect_url}' "${copy[@]}" --data-urlencode "seen=$seen")")
here=$(look '/servers/firewall?server=0')
result "$([[ $out == *done=copied && $here == *198.51.100.0* ]] && echo PASS || echo FAIL)" \
    "the owner copies the rule the page shows" "$out"

block=(--data-urlencode network=192.0.2.125 --data-urlencode duration=1)
out=$(as viewer /servers/block "${block[@]}" --data-urlencode server=1)
result "$([[ $out != https://* && $(requests '^[a-z]+ (POST|PATCH|DELETE) .* scan-viewer$') == 0 ]] && echo PASS || echo FAIL)" \
    "a viewer changes nothing on another server" "$out"
out=$(as operator /servers/block "${block[@]}" --data-urlencode server=1)
result "$([[ $out == *done=blocked && $(requests '^names POST /api/v1/blocks token scan-operator$') == 1 ]] &&
    echo PASS || echo FAIL)" "an operator does, in their own name" "$out"
page=$(web "$OPERATOR_IP" -H "Cookie: $OPERATOR_COOKIE" "https://$HOST:$PANEL/servers")
out="$(as operator /servers/check --data-urlencode id=3); $(as operator /servers/block "${block[@]}" --data-urlencode server=3)"
other="$(as operator /servers/check --data-urlencode id=99); $(as operator /servers/block "${block[@]}" --data-urlencode server=99)"
result "$([[ $page == *"$INTERNAL:${there[names]}"* && $page != *"$INTERNAL:${there[slow]}"* && $out == "$other" &&
    $(requests '^slow .* scan-operator$') == 0 ]] && echo PASS || echo FAIL)" \
    "a server that is not open to an admin is to them as one that does not exist" "$out"
out=$(told "$(reply /servers/change --data-urlencode id=1 --data-urlencode name=names --data-urlencode open_to=everyone \
    --data-urlencode "address=https://$INTERNAL:${there[elsewhere]}" --data-urlencode token= \
    --data-urlencode "ca=$(<"$WORK/panels/panel-ca.pem")")")
result "$([[ $out == *"the saved one is sent to https://$INTERNAL:${there[names]} alone"* &&
    $(requests '^elsewhere ') == 0 ]] && echo PASS || echo FAIL)" "a changed address does not get the saved token" "$out"

# The owner's groups of admins, which open the server slow to their members.
# lists_slow <viewer or operator>: whether that admin's page lists it.
lists_slow() {
    local from=$VIEWER_IP cookie=$VIEWER_COOKIE
    [[ $1 == operator ]] && from=$OPERATOR_IP cookie=$OPERATOR_COOKIE
    [[ $(web "$from" -H "Cookie: $cookie" "https://$HOST:$PANEL/servers") == *"$INTERNAL:${there[slow]}"* ]] &&
        echo yes || echo no
}
out=$(as operator /servers/groups/add --data-urlencode name=mine --data-urlencode member=scan-operator)
result "$([[ $out == *"nly owners can add, change and remove admin groups"* ]] && echo PASS || echo FAIL)" \
    "an operator makes no group of admins" "$out"
for form in "add member=scan-operator" "change member=scan-viewer" remove; do
    read -r what member <<<"$form"
    out=$(told "$(reply "/servers/groups/$what" -w '\nto %{redirect_url}' --data-urlencode id=1 \
        --data-urlencode "name=Team $MARKUP" ${member:+--data-urlencode "$member"})")
    [[ $what != add ]] || out="$out, $(told "$(reply /servers/change -w '\nto %{redirect_url}' --data-urlencode id=3 \
        --data-urlencode name=slow --data-urlencode open_to=chosen --data-urlencode admin_group=1 \
        --data-urlencode "address=https://$INTERNAL:${there[slow]}" --data-urlencode token= \
        --data-urlencode "ca=$(<"$WORK/panels/panel-ca.pem")")")"
    page=$(look /servers)
    printf '%s, open to operator %s, viewer %s, markup %s\n' "${out//"https://$HOST:$PANEL"/}" "$(lists_slow operator)" \
        "$(lists_slow viewer)" "$(grep -c '<script>alert' <<<"$page")"
done >"$WORK/groups"
result "$([[ $(sed 's/.*, open/open/' "$WORK/groups") == "open to operator yes, viewer no, markup 0
open to operator no, viewer yes, markup 0
open to operator no, viewer no, markup 0" && $(grep -o '?done=' "$WORK/groups" | wc -l) == 4 ]] && echo PASS || echo FAIL)" \
    "a group opens a server to the admins in it, for as long as they are in it" "$(paste -sd ';' "$WORK/groups")"

web "$OWNER_IP" -H "Cookie: $OWNER_COOKIE" "https://$HOST:$PANEL/audit.csv" >"$WORK/pages/audit.csv"
"$ENGINE" logs "$NAME" >"$WORK/pages/container.log" 2>&1
kept="$("$ENGINE" exec "$NAME" stat -c '%a %u' /config/panel/servers.json) \
$("$ENGINE" exec "$NAME" grep -c -F "$THERE_TOKEN" /config/panel/servers.json)"
out=$(cat "$WORK"/pages/* | grep -c -F "$THERE_TOKEN")
result "$([[ $kept == "600 0 "[1-9]* && $out == 0 ]] && echo PASS || echo FAIL)" \
    "the token is in the helper's own file alone" "$kept there, $out on pages and in logs"
for id in 1 2 3; do reply /servers/remove --data-urlencode "id=$id" >/dev/null; done
out=$("$ENGINE" exec "$NAME" grep -c -F "$THERE_TOKEN" /config/panel/servers.json)
result "$([[ $out == 0 ]] && echo PASS || echo FAIL)" "it is gone with the servers" "$out lines"
helper_after=$(helper)
out=$("$ENGINE" logs "$NAME" 2>&1 | grep -c panicked)
result "$([[ -n $helper_before && ${helper_before% *} == "${helper_after% *}" && $out == 0 ]] && echo PASS || echo FAIL)" \
    "ocpanel's helper went on through all of it" "process $helper_before KB, then $helper_after KB; $out panics"

step "paths, bodies, methods and headers"
for path in '/assets/..%2f..%2f..%2fetc%2fpasswd' '/assets/%2e%2e%2f%2e%2e%2fetc%2fpasswd' '/assets/....//....//etc/passwd' \
    '/assets/..\..\etc\passwd' '/%2e%2e/%2e%2e/etc/passwd'; do
    out=$(web "$OWNER_IP" -H "Cookie: $OWNER_COOKIE" -w '\n%{http_code}' "https://$HOST:$PANEL$path")
    result "$([[ $out != *root:* && ${out##*$'\n'} != 200 ]] && echo PASS || echo FAIL)" "no file outside the assets at $path" "${out##*$'\n'}"
done
head -c 2097152 /dev/zero | tr '\0' a >"$WORK/big-form"
head -c 104857600 /dev/zero >"$WORK/big-upload"
chmod 0644 "$WORK/big-form" "$WORK/big-upload"
out=$(web "$OWNER_IP" -o /dev/null -w '%{http_code}' -H "Origin: https://$HOST:$PANEL" \
    --data-binary @/work/big-form "https://$HOST:$PANEL/login")
result "$([[ $out == 413 ]] && echo PASS || echo FAIL)" "a 2 MB form is refused" "$out"
out=$(web "$LOCK_IP" -m 120 -o /dev/null -w '%{http_code} %{time_total}' -H "Origin: https://$HOST:$PANEL" \
    -F csrf=x -F backup=@/work/big-upload "https://$HOST:$PANEL/settings/backups/restore")
result "$([[ $out == 303* || $out == 403* ]] && echo PASS || echo FAIL)" "a restore upload without a session is refused" "$out"
for method in TRACE PUT DELETE PATCH; do
    out=$(web "$OWNER_IP" -o /dev/null -w '%{http_code}' -X "$method" "https://$HOST:$PANEL/")
    result "$([[ $out == 405 ]] && echo PASS || echo FAIL)" "$method is not allowed" "$out"
done
out=$(web "$OWNER_IP" -D - -o /dev/null "https://$HOST:$PANEL/login")
result "$([[ ${out,,} != *$'\n'server:* && ${out,,} != *x-powered-by* ]] && echo PASS || echo FAIL)" \
    "no server software is named in the headers" "$(printf '%s\n' "$out" | grep -iE '^(server|x-powered-by):' | tr -d '\r')"
# The audit log's CSV repeats names typed at the sign-in page as they are.
out=$(web "$OWNER_IP" -D - -o /dev/null -H "Cookie: $OWNER_COOKIE" "https://$HOST:$PANEL/audit.csv" | tr -d '\r')$'\n'
result "$([[ ${out,,} == *$'\ncontent-type: text/csv; charset=utf-8\n'* && ${out,,} == *$'\ncontent-disposition: attachment;'* &&
    ${out,,} == *$'\nx-content-type-options: nosniff\n'* ]] && echo PASS || echo FAIL)" \
    "browsers save the audit log's CSV and never show it as a page" \
    "$(status "$out") $(grep -iE '^content-(type|disposition):' < <(printf '%s' "$out") | paste -sd ' ')"
out=$(web "$OWNER_IP" -o /dev/null -w '%{http_code}' "http://$HOST:$METRICS/metrics")
result "$([[ $out == 200 ]] && echo PASS || echo FAIL)" "the metrics port serves its networks" "$out"
out=$(web "$OWNER_IP" -o /dev/null -w '%{http_code}' "http://$HOST:$METRICS/")
result "$([[ $out == 404 ]] && echo PASS || echo FAIL)" "the metrics port serves nothing else" "$out"
out=$(web "$OWNER_IP" -o /dev/null -w '%{http_code}' -H "Host: elsewhere.example" "http://$HOST:$METRICS/metrics")
result "$([[ $out == 421 ]] && echo PASS || echo FAIL)" "the metrics port refuses another host name" "$out"
out=$(web "$OWNER_IP" "http://$HOST:$METRICS/metrics" | grep -c '^ocserv_user_')
result "$([[ $out == 0 ]] && echo PASS || echo FAIL)" "the metrics port names no user without METRICS_PER_USER" "$out lines"

step "semgrep"
"$ENGINE" run --rm -v "$OCPANEL_SOURCE:/src:ro" -v "$REPORTS:/out" "$SEMGREP" semgrep scan --metrics off \
    --config p/rust --config p/secrets --config p/security-audit --json --output /out/semgrep.json /src \
    >"$REPORTS/semgrep.log" 2>&1
result "$([[ -f $REPORTS/semgrep.json ]] && echo PASS || echo FAIL)" "semgrep writes its report" \
    "$(tail -n 1 "$REPORTS/semgrep.log")"

step "names typed at the VPN's sign-in, in the server's log"
# From an address of its own, which the wrong passwords ban.
vpn_device guest "$GUEST_IP"
since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
# In the shape of ocserv's own lines: a ban, and failed sign-ins from other
# addresses, after a line break and without one.
for name in $'x\nmain: added IP \'198.51.100.77\' (with score 80) to ban list, will be reset at: Thu' \
    "q': 198.51.100.80 failed authentication for 'scanuser" \
    $'scanuser]: x\nworker[scanuser]: 198.51.100.82 worker-auth.c:1: failed authentication for \'scanuser'; do
    "$ENGINE" exec "$NAME" occtl unban ip "$GUEST_IP" >/dev/null 2>&1
    # ocserv logs a sign-in once all three of its prompts got a wrong password.
    printf '%s\n' wrong-1 wrong-2 wrong-3 | guest timeout 30 openconnect --passwd-on-stdin --user="$name" \
        --cafile=/tmp/ca.pem "https://$HOST:$VPN/" >/dev/null 2>&1
done
sleep 3
out=$("$ENGINE" logs --since "$since" "$NAME" 2>&1 | sed $'s/\e\\[[0-9;]*m//g')
refused=$(grep -cE "\] +worker.* $GUEST_IP .*failed authentication for " <<<"$out")
made=$(grep -cE '\] +(main: added IP|worker\[scanuser\]:) *'\''?198\.51\.100\.' <<<"$out")
result "$([[ $refused == 3 && $made == 0 ]] && echo PASS || echo FAIL)" \
    "a name in the shape of a log line adds no line to the log" "$refused refused sign-ins, $made lines of their making"
out=$(web "$OWNER_IP" -H "Cookie: $OWNER_COOKIE" "https://$HOST:$PANEL/events" \
    "https://$HOST:$PANEL/bans" "https://$HOST:$PANEL/users")
refused=$(grep -oF ">$GUEST_IP<" <<<"$out" | grep -c .)
made=$(grep -oE '>198\.51\.100\.[0-9]+<' <<<"$out" | grep -c .)
result "$([[ $refused -ge 3 && $made == 0 ]] && echo PASS || echo FAIL)" \
    "the panel shows no ban and no failed sign-in from an address in such a name" \
    "the true address $refused times, one from a name $made times"
"$ENGINE" exec "$NAME" occtl unban ip "$GUEST_IP" >/dev/null 2>&1

step "saved VPN sessions and their cookies"
# vpn_cookie <user> <password>: the cookie of a new VPN session of that user.
vpn_cookie() {
    printf '%s\n' "$2" | guest timeout 30 openconnect --authenticate --passwd-on-stdin --user="$1" \
        --cafile=/tmp/ca.pem "https://$HOST:$VPN/" 2>/dev/null | sed -n "s/^COOKIE='\(.*webvpn=\)\{0,1\}\([^;']*\).*/\2/p"
}
# goes_on <cookie>: connects a client that has that cookie alone, in place of
# the one before, whose connection breaks without a sign-off. Prints connected,
# or refused and the server's reply.
goes_on() {
    guest sh -c 'pkill -KILL -x openconnect; while [ -e /sys/class/net/tun0 ]; do sleep 0.2; done'
    "$ENGINE" exec -d "$NAME-guest" sh -c "printf 'webvpn=%s\n' '$1' | openconnect --cookie-on-stdin \
        --cafile=/tmp/ca.pem --no-dtls --interface=tun0 'https://$HOST:$VPN/' >/tmp/openconnect.log 2>&1" >/dev/null
    for _ in $(seq 1 30); do
        sleep 1
        if guest ip -4 -o addr show dev tun0 2>/dev/null | grep -q inet; then
            printf connected
            return
        fi
        guest pgrep -x openconnect >/dev/null || break
    done
    printf 'refused, %s' "$(guest grep -oE 'HTTP/1.1 [0-9]+' /tmp/openconnect.log | tail -n 1)"
}
# restart_server: stops the server and starts it again on its volume.
restart_server() {
    "$ENGINE" restart -t 30 "$NAME" >/dev/null || return 1
    for _ in $(seq 1 60); do
        if "$ENGINE" exec "$NAME" occtl show status >/dev/null 2>&1 &&
            [[ $(web "$OWNER_IP" -o /dev/null -w '%{http_code}' "https://$HOST:$PANEL/login") == 200 ]]; then
            return 0
        fi
        sleep 1
    done
    return 1
}
# saved_names: the names of the saved sessions' files, without those of the
# sessions that earlier steps left.
earlier=""
saved_names() {
    "$ENGINE" exec "$NAME" sh -c 'ls /config/sessions' 2>/dev/null | grep -E '^[0-9a-f]{64}$' | grep -vxF "$earlier"
}
earlier=$(saved_names)
cookie=$(vpn_cookie scanuser "$USER_PASSWORD")
out=$(goes_on "$cookie")
name=$(saved_names)
digest=$(printf '%s' "$cookie" | base64 -d | sha256sum)
result "$([[ -n $cookie && $out == connected && $name == "${digest%% *}" ]] && echo PASS || echo FAIL)" \
    "a VPN session is saved under the digest of its cookie" "$out, $(grep -c . <<<"$name") files"
out=$("$ENGINE" exec --user 65534:65534 "$NAME" sh -c 'cat /config/sessions/* 2>/dev/null | wc -c')
result "$([[ $out == 0 ]] && echo PASS || echo FAIL)" "only root reads the saved sessions" "$out bytes for another user"
restart_server || step "restart FAIL"
# What the file gives whoever gets a copy of it, and the cookie itself with one
# bit, one byte less and one byte more.
mapfile -t bad < <(python3 -u -I -c '
import base64, sys
cookie, digest = base64.b64decode(sys.argv[1]), bytes.fromhex(sys.argv[2])
other = (digest, cookie[:2] + digest[2:], cookie[:-1] + bytes([cookie[-1] ^ 1]), cookie[:-1], cookie + b"\0", b"")
print("\n".join([sys.argv[2]] + [base64.b64encode(one).decode() for one in other]))' "$cookie" "$name")
out=""
for one in "${bad[@]}"; do out+="$(goes_on "$one"); "; done
result "$([[ $(grep -o 'refused' <<<"$out" | grep -c .) == 7 && $out != *connected* ]] && echo PASS || echo FAIL)" \
    "neither a file's name nor a changed cookie goes on with a saved session" "$out"
out=$(goes_on "$cookie")
result "$([[ $out == connected ]] && echo PASS || echo FAIL)" "while its own cookie does, after a restart" "$out"
guest sh -c 'pkill -INT -x openconnect; while [ -e /sys/class/net/tun0 ]; do sleep 0.2; done'
out=$(goes_on "$cookie")
restart_server || step "restart FAIL"
out+="; $(goes_on "$cookie"), $(saved_names | grep -c .) files"
result "$([[ $out == "refused, HTTP/1.1 401; refused, HTTP/1.1 401, 0 files" ]] && echo PASS || echo FAIL)" \
    "the cookie of a session its user signed off from is refused, after a restart too" "$out"
cookie=$(vpn_cookie scanuser "$USER_PASSWORD")
out=$(goes_on "$cookie")
guest pkill -KILL -x openconnect
restart_server || step "restart FAIL"
sign_in
post "$OWNER_IP" "$PANEL" "$OWNER_COOKIE" /users/change --data-urlencode \
    "csrf=$(csrf "$OWNER_IP" "$PANEL" "$OWNER_COOKIE" /users)" --data-urlencode change=lock \
    --data-urlencode name=scanuser >/dev/null
out+="; $(goes_on "$cookie"), $(saved_names | grep -c .) files"
result "$([[ $out == "connected; refused, HTTP/1.1 401, 0 files" ]] && echo PASS || echo FAIL)" \
    "so is that of a user who was locked while the client was away" "$out"
cookie=$(vpn_cookie otheruser "$NEW_PASSWORD")
out="$(goes_on "$cookie"), $(saved_names | grep -c .) files"
post "$OWNER_IP" "$PANEL" "$OWNER_COOKIE" /settings --data-urlencode \
    "csrf=$(csrf "$OWNER_IP" "$PANEL" "$OWNER_COOKIE" /settings/connections)" --data-urlencode tab=connections \
    --data-urlencode SAVE_SESSIONS=false >/dev/null
sleep 3
out+="; $("$ENGINE" exec "$NAME" sh -c 'ls /config/sessions 2>/dev/null | grep -c .') files"
result "$([[ $out == "connected, 1 files; 0 files" ]] && echo PASS || echo FAIL)" \
    "turning the setting off deletes what was saved" "$out"
drop "$NAME-guest"

# The owner's account stays locked for the rest of this server's time.
step "lockout"
for attempt in 1 2 3 4 5; do
    web "$LOCK_IP" -o /dev/null -H "Origin: https://$HOST:$PANEL" --data-urlencode name=admin \
        --data-urlencode "password=wrong-password-$attempt" "https://$HOST:$PANEL/login" >/dev/null
done
out=$(web "$LOCK_IP" -H "Origin: https://$HOST:$PANEL" --data-urlencode name=admin \
    --data-urlencode "password=$OWNER_PASSWORD" "https://$HOST:$PANEL/login")
result "$([[ $out == *"Too many failed sign-ins"* ]] && echo PASS || echo FAIL)" \
    "five wrong passwords lock the next sign-in, the right password included" \
    "$(printf '%s' "$out" | grep -oE 'Too many failed sign-ins[^<]*' | head -n 1)"

step "start again on a new volume, with one-time codes"
CODE_KEY=$(openssl rand -hex 20)
printf 'HOTP/T30 scanuser - %s\n' "$CODE_KEY" >"$WORK/seed/users.oath"
start_again container.log -e CAMOUFLAGE_ENABLED=false

step "an app that needs a passkey or code"
# coded <portal cookie>: the status that session gets at the app coded.
coded() { web "$USER_IP" -o /dev/null -w '%{http_code}' -H "Cookie: $1" "$APPS_URL/apps/coded/"; }
# confirm <portal cookie> <path> <code>: the portal's page for that code from
# the browser of that session, on its way to the path, and on the last line
# its status, where it leads and the session's status at the app coded.
confirm() {
    local out
    out=$(web "$USER_IP" -w '\n%{http_code} %{redirect_url}' -H "Origin: $PORTAL_URL" -H "Cookie: $1" \
        --data-urlencode "csrf=$(csrf "$USER_IP" "$PORTAL" "$1" /)" --data-urlencode "to=$2" \
        --data-urlencode "code=$3" "$PORTAL_URL/confirm")
    printf '%s %s' "$out" "$(coded "$1")"
}
let_in
second=$(portal_session scanuser "$USER_PASSWORD")
out=$(coded "$second") used=$SECONDS
result "$([[ $out == 200 ]] && echo PASS || echo FAIL)" "the code of a sign-in opens the app" "$out"
while ((SECONDS - used < 62)); do sleep 1; done
out="$(coded "$USER_COOKIE") $(coded "$second") $(web "$USER_IP" -o /dev/null -w '%{redirect_url}' -H "Accept: text/html" \
    -H "Cookie: $USER_COOKIE" "$APPS_URL/apps/coded/") $(socket "$APPS_URL" "$USER_COOKIE" "$APPS_URL/apps/coded/socket")"
result "$([[ $out == "403 403 $PORTAL_URL/confirm?to=%2Fapps%2Fcoded%2F 403" ]] && echo PASS || echo FAIL)" \
    "a minute without use later it opens neither a page nor a socket" "$out"
once=$(one_time_code)
for to in https://evil.example/ //evil.example/apps/coded/ '/\evil.example/' /logout; do
    out=$(confirm "$USER_COOKIE" "$to" "$once")
    result "$([[ ${out##*$'\n'} == "404  403" && -z $(continued "$out") ]] && echo PASS || echo FAIL)" \
        "a code leads no browser to $to" "${out##*$'\n'}"
done
out=$(web "$USER_IP" -o /dev/null -w '%{http_code}' -H "Origin: https://evil.example" -H "Cookie: $USER_COOKIE" \
    --data-urlencode "csrf=$(csrf "$USER_IP" "$PORTAL" "$USER_COOKIE" /)" --data-urlencode to=/apps/coded/ \
    --data-urlencode "code=$once" "$PORTAL_URL/confirm")
result "$([[ $out == 403 ]] && echo PASS || echo FAIL)" "a form of another site confirms nothing" "$out"
out="$(post "$USER_IP" "$PORTAL" "$USER_COOKIE" /confirm --data-urlencode csrf=scan --data-urlencode to=/apps/coded/ \
    --data-urlencode "code=$once")"
out="$(status "$out") $(location "$out") $(coded "$USER_COOKIE")"
result "$([[ $out == "303 /login 403" ]] && echo PASS || echo FAIL)" "nor does one without the session's token" "$out"
once=$(one_time_code)
out=$(confirm "$USER_COOKIE" /apps/coded/ "$once")
result "$([[ ${out##*$'\n'} == "200  200" && $(continued "$out") == "$APPS_URL/apps/coded/" ]] && echo PASS || echo FAIL)" \
    "the right code opens the app" "${out##*$'\n'} $(continued "$out")"
out=$(confirm "$second" /apps/coded/ "$once")
result "$([[ $out == *'That code was used already'*$'\n200  403' ]] && echo PASS || echo FAIL)" \
    "the same code opens it in no other session" "${out##*$'\n'}"
for _ in 1 2 3 4; do confirm "$second" /apps/coded/ 000000 >/dev/null; done
out=$(confirm "$second" /apps/coded/ "$(one_time_code)") locked=$SECONDS
out="${out##*$'\n'} $(web "$USER_IP" -o /dev/null -w '%{redirect_url}' -H "Cookie: $USER_COOKIE" "$PORTAL_URL/")"
result "$([[ $out == "303 $PORTAL_URL/login 401 $PORTAL_URL/login" ]] && echo PASS || echo FAIL)" \
    "five wrong codes end the user's portal sessions" "$out"
out=$(portal_session scanuser "$USER_PASSWORD")
result "$([[ -z $out ]] && echo PASS || echo FAIL)" "and lock their next sign-in, the right code included" \
    "${out:+signed in}"
while ((SECONDS - locked < 31)); do sleep 1; done
out=$(coded "$USER_COOKIE")
result "$([[ $out == 401 ]] && echo PASS || echo FAIL)" "and close within 30 seconds the web app another session had open" \
    "$out"

step "start again on a new volume, with DNS servers of its own"
# Behind the stand-in host, which the server gets routes to: a DNS server with
# an address that counts as public, and a network of hosts inside with a
# second DNS server on it.
readonly DNS_PUBLIC=203.0.113.53 HOSTS_INSIDE=172.31.53
readonly DNS_INSIDE=$HOSTS_INSIDE.53
rm -f "$WORK/seed/users.oath"
start_again container-codes.log -e CAMOUFLAGE_ENABLED=false -e "DNS_SERVERS=$DNS_PUBLIC,$DNS_INSIDE" \
    -e DOMAIN_MAX_ADDRESSES=1000

step "domain names in the firewall's rules"
# allow <user> <kind> <destination> <port>: adds the rule to the draft that lets
# that VPN user connect there; the status is 1 when the panel does not.
allow() {
    local out
    out=$(post "$OWNER_IP" "$PANEL" "$OWNER_COOKIE" /firewall/rules/add --data-urlencode "csrf=$OWNER_TOKEN" \
        --data-urlencode id= --data-urlencode action=allow --data-urlencode from=user --data-urlencode "from_value=$1" \
        --data-urlencode "to=$2" --data-urlencode "to_value=$3" --data-urlencode service=entries \
        --data-urlencode "tcp=$4" --data-urlencode "udp=$4" --data-urlencode service_name= --data-urlencode when=always \
        --data-urlencode place=end --data-urlencode remark=)
    [[ $(location "$out") == *'/firewall?done=edited' ]]
}
# dns <device> <arguments>: dns_attack.py in the container of that VPN client.
dns() {
    local device=$1
    shift
    "$ENGINE" exec "$NAME-$device" python3 -u -I /tools/dns_attack.py "$@" 2>/dev/null </dev/null
}
# host <open|closed> <check> <device> <number>: whether the first packet of a
# connection from that VPN client to the host inside with that number gets
# through.
host() {
    local out
    out=$(dns "$3" connect "$HOSTS_INSIDE.$4" 8001)
    result "$([[ $out == "$1" ]] && echo PASS || echo FAIL)" "$2" "$HOSTS_INSIDE.$4 $out"
}
# addresses_page [query]: the panel's list of the domain names in the rules, or
# of one name's addresses.
addresses_page() { web "$OWNER_IP" -H "Cookie: $OWNER_COOKIE" "https://$HOST:$PANEL/firewall${1:-?tab=addresses}"; }
"$ENGINE" exec "$NAME-internal" sh -c "ip addr add $DNS_PUBLIC/32 dev lo && ip addr add $HOSTS_INSIDE.1/24 dev lo"
"$ENGINE" exec "$NAME" sh -c "ip route add $DNS_PUBLIC/32 via $INTERNAL && ip route add $HOSTS_INSIDE.0/24 via $INTERNAL"
"$ENGINE" exec -d "$NAME-internal" python3 -u -I /tools/dns_attack.py serve 8001 "$DNS_PUBLIC" "$DNS_INSIDE"
OWNER_TOKEN=$(csrf "$OWNER_IP" "$PANEL" "$OWNER_COOKIE" /firewall)
# Rule 2 of a new server lets every VPN client connect anywhere.
post "$OWNER_IP" "$PANEL" "$OWNER_COOKIE" /firewall/rules/change --data-urlencode "csrf=$OWNER_TOKEN" \
    --data-urlencode id=2 --data-urlencode change=remove >/dev/null
added=0
for user in scanuser otheruser; do
    for server in "$DNS_PUBLIC" "$DNS_INSIDE"; do allow "$user" network "$server/32" 53 && added=$((added + 1)); done
done
for name in '*.scan.test' '*.more.test' inside70.single.test; do
    allow scanuser domain "$name" 8001 && added=$((added + 1))
done
allow otheruser domain '*.other.test' 8001 && added=$((added + 1))
out=$(location "$(post "$OWNER_IP" "$PANEL" "$OWNER_COOKIE" /firewall/apply --data-urlencode "csrf=$OWNER_TOKEN" \
    --data-urlencode tab=rules)")
result "$([[ $added == 8 && $out == *'/firewall?done=applied' ]] && echo PASS || echo FAIL)" \
    "the owner lets two VPN users connect to the DNS servers and to domain names alone" "$added of 8 rules, $out"
laptop_vpn=$(vpn_client laptop "$LAPTOP_IP" scanuser "$USER_PASSWORD")
tablet_vpn=$(vpn_client tablet "$TABLET_IP" otheruser "$NEW_PASSWORD")
result "$([[ -n $laptop_vpn && -n $tablet_vpn ]] && echo PASS || echo FAIL)" "both connect" \
    "laptop ${laptop_vpn:-not connected}, tablet ${tablet_vpn:-not connected}"
read -r helper_before memory_before < <(helper)
host closed "a host inside is closed before DNS gives its address for a name in a rule" laptop 80
host open "the host of a single name, which ocpanel looks up itself, is open" laptop 70

# Replies another VPN client forges, through its own tunnel, while the user's
# device waits for one. That its packets are good ones shows beside the VPN,
# where nothing stands in their way.
port=40000
dns laptop hear "$port" >"$WORK/heard" &
hearing=$!
sleep 1.5
dns tablet forge "$DNS_PUBLIC" "$LAPTOP_IP" "$port" silent0.scan.test "$HOSTS_INSIDE.81" >/dev/null
wait "$hearing"
result "$([[ $(<"$WORK/heard") == "$DNS_PUBLIC 53" ]] && echo PASS || echo FAIL)" \
    "a packet one device sends another in a DNS server's name gets there beside the VPN" "from $(<"$WORK/heard")"
for server in "$DNS_PUBLIC" "$DNS_INSIDE"; do
    port=$((port + 1))
    dns laptop ask "$server" "silent$port.scan.test" "$port" >"$WORK/asked" &
    asking=$!
    sleep 1.5
    dns tablet forge "$server" "$laptop_vpn" "$port" "silent$port.scan.test" "$HOSTS_INSIDE.81" >/dev/null
    wait "$asking"
    result "$([[ $(<"$WORK/asked") == none* ]] && echo PASS || echo FAIL)" \
        "no reply another VPN client forges in the name of $server gets to the user's device" "$(<"$WORK/asked")"
done
host closed "nor does it open a host inside" laptop 81
# Whoever is outside the VPN and guesses the port can send a reply in the
# server's name, which the server itself then does not confirm.
out=$(dns laptop ask "$DNS_PUBLIC" slow0.scan.test)
result "$([[ $out == "$HOSTS_INSIDE.90 "* ]] && echo PASS || echo FAIL)" \
    "a reply the DNS server does not confirm to ocpanel gets to the user's device" "$out"
host closed "but opens no host inside" laptop 90
out=$(addresses_page)
why="$DNS_PUBLIC gave a VPN client the private address $HOSTS_INSIDE.90 for slow0.scan.test"
result "$([[ $out == *"$why; ocpanel&#39;s own lookup there failed, so it does not count"* ]] && echo PASS || echo FAIL)" \
    "and the Firewall page says why it does not count" "$(grep -oE "${why}[^<]*" <<<"$out" | head -n 1)"
out=$(dns laptop ask "$DNS_PUBLIC" inside80.scan.test)
host open "a private address the public DNS server does give is open from the first packet on" laptop 80

# Broken and hostile messages, each in a datagram and over a connection.
out="$(dns laptop send "$DNS_PUBLIC" 'raw#.scan.test' 2000) replies, $(dns laptop send --stream "$DNS_PUBLIC" 'raw#.scan.test' 2000) bytes"
rules=$("$ENGINE" exec "$NAME" nft list ruleset)
result "$([[ $out == [1-9]*" replies, "[1-9]*" bytes" && $rules == *"$HOSTS_INSIDE.80"* && $rules != *"$HOSTS_INSIDE.81"* &&
    $rules != *45.255.255.1* ]] && echo PASS || echo FAIL)" \
    "4000 broken and hostile messages put none of the addresses they are after into the firewall" "$out"
host closed "a host of another domain in the rules is still closed" laptop 82
out=$(dns laptop ask "$DNS_INSIDE" inside82.more.test)
host open "and opens on the first packet after its lookup, since replies are still read" laptop 82
for path in '?tab=addresses' '/domain?name=*.scan.test'; do
    out=$(addresses_page "$path")
    result "$([[ $out == *'</html>'* && $out != *'<script>alert(1)'* && $out != *ocsec-mark* ]] && echo PASS || echo FAIL)" \
        "no name is markup on the panel's page /firewall$path" "$(grep -oE '<title>[^<]*' <<<"$out")"
done
out=$(web "$OWNER_IP" -D - -H "Cookie: $OWNER_COOKIE" \
    "https://$HOST:$PANEL/firewall/domain?name=%22%3E%3Cscript%3Ealert(1)%3C/script%3E" | tr -d '\r')
result "$([[ $(status "$out") == 400 && ${out,,} == *$'\ncontent-type: text/plain; charset=utf-8\n'* &&
    ${out,,} == *$'\nx-content-type-options: nosniff\n'* ]] && echo PASS || echo FAIL)" \
    "a name no rule has is refused in plain text, which no browser shows as a page" "$(tail -n 1 <<<"$out")"

# One VPN client has very many names looked up, each with an address of its
# own, and then names ocpanel has to look up itself and waits for in vain.
dns laptop send "$DNS_PUBLIC" 'n#.scan.test' 50000 >"$WORK/flood" &
flooding=$!
for _ in $(seq 1 10); do dns tablet ask "$DNS_INSIDE" inside83.other.test; done >"$WORK/asked"
wait "$flooding"
slowest=$(sort -k 2 -n "$WORK/asked" | tail -n 1)
result "$([[ $(<"$WORK/flood") -gt 40000 && $(grep -c "^$HOSTS_INSIDE.83 0\." "$WORK/asked") == 10 ]] && echo PASS || echo FAIL)" \
    "while one VPN client looks up 50000 names, another's replies come within a second" \
    "$(<"$WORK/flood") replies, the slowest of the other's: $slowest s"
host open "the address of a name in another rule has kept its place" laptop 70
out=$(addresses_page)
result "$([[ $out == *'more than 1,000 addresses'* ]] && echo PASS || echo FAIL)" \
    "and the Firewall page says that the limit for addresses was passed" "$(grep -oE 'more than 1,000 addresses[^<]*' <<<"$out" | head -n 1)"
dns laptop send --stream "$DNS_PUBLIC" 'slow#.scan.test' 3000 >"$WORK/flood" &
flooding=$!
sleep 1
out=$(dns tablet ask --stream "$DNS_PUBLIC" inside84.other.test)
host open "a name another client looks up over TCP is open on the first packet" tablet 84
wait "$flooding"
result "$([[ $out == "$HOSTS_INSIDE.84 "[0-3].* ]] && echo PASS || echo FAIL)" \
    "though 3000 names of the first client wait for a lookup, for less than four seconds" "$out s"
read -r helper_after memory_after < <(helper)
out=$("$ENGINE" logs "$NAME" 2>&1 | grep -cE 'panicked|ocsec-mark')
result "$([[ -n $helper_before && $helper_after == "$helper_before" && $out == 0 &&
    $((memory_after - memory_before)) -lt 102400 ]] && echo PASS || echo FAIL)" \
    "ocpanel's helper went on through all of it, with nothing from a name in the log" \
    "process $helper_before, then $helper_after; $((memory_before / 1024)) MB, then $((memory_after / 1024)) MB; $out lines"
drop "$NAME-laptop" "$NAME-tablet"

step "start again on a new volume, with Suricata"
# A host behind the stand-in one, as far away as a host on the internet.
readonly FAR=203.0.113.80
start_again container-names.log -e CAMOUFLAGE_ENABLED=false \
    --sysctl net.ipv4.conf.all.rp_filter=0 --sysctl net.ipv4.conf.default.rp_filter=0

step "Suricata's blocks and the users they lock"
# packets <device or internal> <arguments>: packet_attack.py in that container.
packets() {
    local device=$1
    shift
    "$ENGINE" exec "$NAME-$device" python3 -u -I /tools/packet_attack.py "$@" 2>/dev/null </dev/null
}
# locked <user>: yes when the VPN user is locked, else no, once the helper has
# read every alert that is under way.
locked() {
    sleep 6
    "$ENGINE" exec "$NAME" grep -q "^$1:[^:]*:!" /config/ocpasswd && echo yes || echo no
}
# alerts_from <address and port>: how many alerts Live events shows with them.
alerts_from() {
    web "$OWNER_IP" -H "Cookie: $OWNER_COOKIE" "https://$HOST:$PANEL/events?kind=intrusion" |
        grep -oF ">$1<" | wc -l
}
# found <device>: the server's reply to a request that device tries to hide,
# and whether Live events shows an alert of its connection.
found() {
    local own reply
    read -r own reply < <(packets "$1" hide "$FAR" 8080)
    printf '%s, ' "$reply"
    for _ in 1 2 3 4; do
        sleep 3
        (($(alerts_from "${own:-none}") == 0)) || { echo alert; return; }
    done
    echo no alert
}
# detection <setting> <value>: the owner saves that setting of intrusion
# detection. Prints where the panel sends the owner, nothing when it refuses.
detection() {
    location "$(post "$OWNER_IP" "$PANEL" "$OWNER_COOKIE" /settings --data-urlencode "csrf=$OWNER_TOKEN" \
        --data-urlencode tab=intrusion-detection --data-urlencode "$1=$2")"
}
# checking <setting> <value> <text> <check>: that check passes when the owner
# can save the setting and its tab has that text, once Suricata works that way.
checking() {
    local out
    out=$(detection "$1" "$2")
    if [[ $out == *'?done='* ]]; then
        for _ in $(seq 1 60); do
            sleep 2
            [[ $(web "$OWNER_IP" -H "Cookie: $OWNER_COOKIE" "https://$HOST:$PANEL/settings/intrusion-detection") \
                != *"$3"* ]] || { result PASS "$4" "$out"; return; }
        done
        out="$out, but not after two minutes"
    fi
    result FAIL "$4" "${out:-refused}"
}
readonly WAITS='Each packet waits for Suricata'
"$ENGINE" exec "$NAME-internal" ip addr add "$FAR/32" dev lo
"$ENGINE" exec "$NAME" ip route add "$FAR/32" via "$INTERNAL"
"$ENGINE" exec -d "$NAME-internal" python3 -u -I /tools/packet_attack.py serve 8002
OWNER_TOKEN=$(csrf "$OWNER_IP" "$PANEL" "$OWNER_COOKIE" /firewall)
checking IDS_ACTIONS 'GPL ATTACK_RESPONSE=lock' "$WAITS" "the owner has Suricata lock who sends an attack"
# Rule 1 of a new server keeps VPN clients from each other.
post "$OWNER_IP" "$PANEL" "$OWNER_COOKIE" /firewall/rules/change --data-urlencode "csrf=$OWNER_TOKEN" \
    --data-urlencode id=1 --data-urlencode change=remove >/dev/null
out=$(location "$(post "$OWNER_IP" "$PANEL" "$OWNER_COOKIE" /firewall/apply --data-urlencode "csrf=$OWNER_TOKEN" \
    --data-urlencode tab=rules)")
result "$([[ $out == *'/firewall?done=applied' ]] && echo PASS || echo FAIL)" \
    "the owner lets VPN clients connect to each other" "$out"
laptop_vpn=$(vpn_client laptop "$LAPTOP_IP" scanuser "$USER_PASSWORD")
tablet_vpn=$(vpn_client tablet "$TABLET_IP" otheruser "$NEW_PASSWORD")
result "$([[ -n $laptop_vpn && -n $tablet_vpn ]] && echo PASS || echo FAIL)" "both connect" \
    "laptop ${laptop_vpn:-not connected}, tablet ${tablet_vpn:-not connected}"
offered=$("$ENGINE" exec "$NAME-internal" wget -q -O - "http://$FAR:8002/")
for _ in $(seq 1 60); do
    other=$(inside laptop -m 4 -o /dev/null -w '%{http_code}' "http://$FAR:8080/")
    out=$(inside laptop -m 4 "http://$FAR:8002/")
    [[ $other != 200 || $out == *"uid=0(root)"* ]] || break
    sleep 2
done
result "$([[ $offered == *"uid=0(root)"* && $other == 200 && -z $out ]] && echo PASS || echo FAIL)" \
    "a web server's page with an attack's text does not get to the VPN user who opens it" \
    "the server sends '$offered', the user gets '$out', and $other for a page without the text"
out=$(locked scanuser)
result "$([[ $out == no ]] && echo PASS || echo FAIL)" "and does not get that user locked" "$out"
out=$(found tablet)
result "$([[ $out == *' 200 '*', alert' ]] && echo PASS || echo FAIL)" \
    "a VPN client cannot hide a request from Suricata behind a packet that nobody accepts" "$out"
out="$(packets tablet forge "$laptop_vpn" 4000 "$FAR" 4001), $(locked scanuser)"
result "$([[ $out == "sent, no" ]] && echo PASS || echo FAIL)" \
    "a VPN client that sends the text in another client's name does not get its user locked" "$out"

# From outside, as the reply to a datagram that one VPN client sent another.
"$ENGINE" exec "$NAME-internal" ip route add "$tablet_vpn/32" via "$TARGET"
forged_reply() {
    printf '%s, %s, ' "$(packets tablet open 4003 "$laptop_vpn" 4002)" \
        "$(packets internal forge "$laptop_vpn" 4002 "$tablet_vpn" 4003)"
}
out=$(forged_reply)$(locked scanuser)
result "$([[ $out == "sent, sent, no" ]] && echo PASS || echo FAIL)" \
    "nor does a host outside the VPN that sends the other client a reply in that name" "$out"
handles=$("$ENGINE" exec "$NAME" nft -a list chain inet vpn_gateway forward |
    sed -n 's/.*iifname != "vpns\*" ip saddr .* drop # handle \([0-9]*\)$/\1/p')
for handle in $handles; do "$ENGINE" exec "$NAME" nft delete rule inet vpn_gateway forward handle "$handle"; done
out=$(forged_reply)$(locked scanuser)
result "$([[ -n $handles && $out == "sent, sent, yes" ]] && echo PASS || echo FAIL)" \
    "though its packets are good ones: without the firewall's rule against them the user is locked" "$out"

out="$(packets tablet forge "$tablet_vpn" 4004 "$FAR" 4005), $(locked otheruser)"
result "$([[ $out == "sent, yes" ]] && echo PASS || echo FAIL)" \
    "a user who sends the text in their own name is locked" "$out"
out=$("$ENGINE" exec "$NAME-tablet" sh -c 'test ! -e /sys/class/net/tun0 && echo ended || echo open')
out="VPN session $out, portal $(portal_session otheruser "$NEW_PASSWORD" | grep -q . && echo open || echo closed)"
result "$([[ $out == "VPN session ended, portal closed" ]] && echo PASS || echo FAIL)" \
    "their VPN session ends, and the portal lets them in no more" "$out"

# With no family that blocks, Suricata reads copies of the packets.
saved_at=$(detection IDS_ACTIONS '')
reply /users/change --data-urlencode change=unlock --data-urlencode name=otheruser -o /dev/null
for _ in $(seq 1 60); do
    sleep 2
    out=$("$ENGINE" logs "$NAME" 2>&1)
    [[ $out != *'the rules only alert again'*'Engine started'* ]] || break
done
result "$([[ $saved_at == *'?done='* && $out == *'the rules only alert again'*'Engine started'* ]] &&
    echo PASS || echo FAIL)" "the owner has Suricata only alert again" "${saved_at:-refused}"
tablet_vpn=$(vpn_client tablet "$TABLET_IP" otheruser "$NEW_PASSWORD")
out="connected as ${tablet_vpn:-nobody}, $(found tablet)"
result "$([[ $out != *nobody* && $out == *' 200 '*', alert' ]] && echo PASS || echo FAIL)" \
    "a client cannot hide a request while Suricata only alerts either" "$out"
out="$(packets tablet forge "$laptop_vpn" 4006 "$FAR" 4007), $(packets tablet forge "$tablet_vpn" 4008 "$FAR" 4009)"
for _ in $(seq 1 6); do
    sleep 2
    (($(alerts_from "$tablet_vpn:4008") == 0)) || break
done
out="$out, alerts: $(alerts_from "$laptop_vpn:4006") in the other's name, $(alerts_from "$tablet_vpn:4008") in its own"
result "$([[ $out == "sent, sent, alerts: 0 in the other's name, "[1-9]*" in its own" ]] && echo PASS || echo FAIL)" \
    "and what a client sends in another's name raises no alert that names the other" "$out"

# One client's flood of the text.
# arrived <datagrams>: how many of that many datagrams, which the tablet sends
# as fast as it can, get to the far host: those with the text, then those
# without it.
arrived() {
    local counting
    packets internal count 4010 3 >"$WORK/arrived" &
    counting=$!
    sleep 1
    packets tablet flood "$FAR" 4010 "$1" >/dev/null
    wait "$counting"
    cat "$WORK/arrived"
}
# loading: how Live events, its alerts and the dashboard load for the owner.
loading() {
    local path
    for path in /events '/events?kind=intrusion' /; do
        web "$OWNER_IP" -H "Cookie: $OWNER_COOKIE" -o /dev/null -w '%{http_code} in %{time_total} s, ' \
            "https://$HOST:$PANEL$path"
    done
}
readonly LOADS='200 in *, 200 in *, 200 in *'
reply /users/change --data-urlencode change=unlock --data-urlencode name=scanuser -o /dev/null
laptop_vpn=$(vpn_client laptop "$LAPTOP_IP" scanuser "$USER_PASSWORD")
read -r helper_before memory_before < <(helper)
out="$(arrived 200000), $(loading)"
result "$([[ $out == [1-9]*' '[1-9]*", "$LOADS ]] && echo PASS || echo FAIL)" \
    "a flood of alerts from one VPN client leaves Live events and the dashboard loading" "$out"
out=$(found laptop)
result "$([[ $out == *' 200 '*', alert' ]] && echo PASS || echo FAIL)" \
    "and Live events shows another client's alert all the same" "$out"
out=$(web "$OWNER_IP" -H "Cookie: $OWNER_COOKIE" "https://$HOST:$PANEL/events?kind=intrusion" |
    grep -oE '[0-9,]{4,} times' | head -n 1)
result "$([[ -n $out ]] && echo PASS || echo FAIL)" "one row has the number of the flood's alerts" "${out:-none}"
checking IDS_ACTIONS 'GPL ATTACK_RESPONSE=block' "$WAITS" "the owner has Suricata block"
out="$(arrived 200000), $(loading)"
result "$([[ $out == [1-9]*' '[1-9]*", "$LOADS ]] && echo PASS || echo FAIL)" \
    "while Suricata blocks and lets pass what it cannot check, a flood carries the text through" "$out"
checking IDS_UNCHECKED drop 'A packet that it cannot check is dropped.' \
    "the owner has the packets dropped that Suricata cannot check"
out="$(arrived 200000), $(loading)"
result "$([[ $out == '0 '[1-9]*", "$LOADS ]] && echo PASS || echo FAIL)" \
    "it does not once those are dropped" "$out"
locks() { "$ENGINE" exec "$NAME" grep -c '"action":"ids.lock".*locked otheruser' /config/panel/audit.log; }
locks_before=$(locks)
checking IDS_ACTIONS 'GPL ATTACK_RESPONSE=lock' "$WAITS" "the owner has Suricata lock who sends an attack again"
arrived 200000 >/dev/null
out="$(locked otheruser), $(($(locks) - locks_before)) times, $(loading)"
result "$([[ $out == 'yes, 1 times, '$LOADS ]] && echo PASS || echo FAIL)" \
    "a flood locks its user, and once" "$out"
read -r helper_after memory_after < <(helper)
result "$([[ -n $helper_before && $helper_after == "$helper_before" &&
    $((memory_after - memory_before)) -lt 102400 ]] && echo PASS || echo FAIL)" \
    "ocpanel's helper went on through all of it" \
    "process $helper_before, then $helper_after; $((memory_before / 1024)) MB, then $((memory_after / 1024)) MB"
out=$("$ENGINE" logs "$NAME" 2>&1 | grep -c panicked)
result "$([[ $out == 0 ]] && echo PASS || echo FAIL)" "nothing of ocpanel's broke" "$out panics"
drop "$NAME-laptop" "$NAME-tablet"

step "start again on a new volume, a week after its first sign-in"
# A server locks itself down once it recorded for a week where its accounts
# sign in from. The users and the stranger are in the guest's container and
# come from public networks, the users from ones no provider has: the private
# networks of the other clients are always known to an account.
readonly HOME_IP=198.51.100.7
readonly OTHER_HOME=192.0.2.7
readonly NEW_PLACE=203.0.113.77
readonly -a PUBLIC=(45.9.0.0/16 198.51.100.0/24 192.0.2.0/24 203.0.113.0/24)
printf '{"version":1,"state":{"id":"%s","since":1000000000},"accounts":[]}' "$NAME" >"$WORK/seed/panel/guard.json"
start_again container-ids.log -e CAMOUFLAGE_ENABLED=false \
    -e "PANEL_ALLOWED_NETWORKS=$SUBNET,$(IFS=,; printf '%s' "${PUBLIC[*]}")"
rm -f "$WORK/seed/panel/guard.json"
vpn_device guest "$GUEST_IP"
for one in "${PUBLIC[@]}"; do
    guest ip route add local "$one" dev lo </dev/null
    "$ENGINE" exec "$NAME" ip route add "$one" via "$GUEST_IP"
done

step "passwords guessed from many networks"
readonly PAUSED="Password sign-ins from new networks are paused"
# guessing <what> <port> <arguments>: signin_attack.py in that container.
guessing() {
    local what=$1 port=$2
    shift 2
    guest python3 -u -I /tools/signin_attack.py "$what" "$HOST" "$port" "$@" 2>&1 </dev/null
}
# entry <address> <port> <name> <password> [<cookie>]: the headers and the page
# a sign-in from that address gets.
entry() {
    local -a from=(guest curl -sk -m 30 --interface "$1")
    [[ $1 == "$OWNER_IP" ]] && from=(web "$1")
    "${from[@]}" -D - -H "Origin: https://$HOST:$2" ${5:+-H "Cookie: $5"} \
        --data-urlencode "name=$3" --data-urlencode "password=$4" "https://$HOST:$2/login" </dev/null
}
# entering, the same arguments: where the sign-in leads, paused, or why else
# it is refused.
entering() {
    local out
    out=$(entry "$@")
    if [[ $out == *"$PAUSED"* ]]; then
        echo paused
    elif [[ $(status "$out") == 303 ]]; then
        printf '303 %s' "$(location "$out")"
    else
        printf '%s %s' "$(status "$out")" "$(notices "$out" | head -n 1)"
    fi
}
# own_places: where the user's sign-in from home leads, and the owner's from a
# trusted network. An admin without a second factor cannot sign in elsewhere.
own_places() {
    printf '%s, %s' "$(entering "$HOME_IP" "$PORTAL" scanuser "$USER_PASSWORD")" \
        "$(entering "$OWNER_IP" "$PANEL" admin "$OWNER_PASSWORD")"
}
# mark <headers>: the cookie among them that a later sign-in knows the browser
# by, with what follows its value.
mark() { tr -d '\r' <<<"$1" | grep -iE '^set-cookie: __Host-oc(portal|panel)-browser=' | sed 's/^[^:]*: *//'; }
# protection <method> <path> [curl arguments]: the status of a request there.
protection() {
    local method=$1 path=$2
    shift 2
    [[ $method == GET ]] || set -- -H "Content-Type: application/json" --data '{}' "$@"
    bearer "$PANEL" "/api/v1/attack-protection$path" -X "$method" "$@"
}
# protections [curl arguments]: those of all its requests.
protections() {
    printf '%s %s %s %s' "$(protection GET "" "$@")" "$(protection POST /lockdown "$@")" \
        "$(protection DELETE /lockdown "$@")" "$(protection POST /signals "$@")"
}
# blocked_now: the networks the firewall blocks, by the api.
blocked_now() {
    web "$USER_IP" -H "Authorization: Bearer $operator_api" "https://$HOST:$PANEL/api/v1/blocks" |
        grep -oE '"network": *"[^"]*"' | sed 's/.*"\([^"]*\)"$/\1/' | sort | paste -sd ' '
}
mkdir -p "$WORK/pages"
read -r helper_before memory_before < <(helper)

marks="$(mark "$(entry "$HOME_IP" "$PORTAL" scanuser "$USER_PASSWORD")")
$(mark "$(entry "$OTHER_HOME" "$PORTAL" otheruser "$NEW_PASSWORD")")
$(mark "$(entry "$OWNER_IP" "$PANEL" admin "$OWNER_PASSWORD")")"
out=$(grep -iE '; path=/(;|$)' <<<"$marks" | grep -i '; secure' | grep -i '; httponly' | grep -i '; samesite=lax' |
    grep -civ '; domain=')
result "$([[ $out == 3 ]] && echo PASS || echo FAIL)" \
    "a sign-in marks its browser with a cookie that no script and no other site reads" \
    "$out of 3; $(printf '%s\n' "$marks" | sed 's/=[^;]*;/=<value>;/' | sort -u | paste -sd '|')"
{ read -r browser; read -r other_browser; } <<<"$marks"
browser=${browser%%;*} other_browser=${other_browser%%;*}

guessing lock "$PORTAL" 45.9.0.1 12 scanuser scanghost >"$WORK/locked"
guessing lock "$PANEL" 45.9.30.1 12 admin scanghost >"$WORK/locked-panel"
for port in locked locked-panel; do
    result "$([[ $(grep -c . "$WORK/$port") == 2 && $(sed 's/^[^:]*: //' "$WORK/$port" | sort -u | grep -c .) == 1 &&
        $(<"$WORK/$port") == *", then "*"$PAUSED"* ]] && echo PASS || echo FAIL)" \
        "guesses pause a made-up name's sign-ins as they do an account's ($port)" "$(paste -sd ';' "$WORK/$port")"
done
out=$(own_places)
result "$([[ $out == "303 /, 303 /" ]] && echo PASS || echo FAIL)" \
    "nobody elsewhere locks a user or the owner out of their own places" "$out"

guessing lock "$PORTAL" 45.9.60.1 1 spray-{1..20} >"$WORK/sprayed"
for _ in $(seq 1 15); do
    "$ENGINE" exec "$NAME" nft list table inet vpn_lockdown >/dev/null 2>&1 && break
    sleep 1
done
out=$("$ENGINE" exec "$NAME" grep '"action":"attack.lockdown"' /config/panel/audit.log | sed 's/.*"detail":"\([^;"]*\).*/\1/')
result "$([[ $out == "50 failed sign-ins with "* && $(grep -c "$PAUSED" "$WORK/sprayed") -ge 1 ]] && echo PASS || echo FAIL)" \
    "the fiftieth failed sign-in from a new network locks the server down" "${out:-no lockdown}"
out="$(guest curl -sk -m 5 -o /dev/null -w '%{http_code}' --interface 45.9.90.1 "https://$HOST:$VPN/" </dev/null), \
$(guest curl -sk -m 5 -o /dev/null -w '%{http_code}' --interface "$HOME_IP" "https://$HOST:$VPN/" </dev/null)"
result "$([[ $out == "000, "[1-5][0-9][0-9] ]] && echo PASS || echo FAIL)" \
    "the VPN's port is closed to new networks and open to a user's" "$out"

{
    guessing compare "$PORTAL" 45.9.100.1 "$USER_PASSWORD" scanuser otheruser scanghost "$MARKUP"
    guessing compare "$PORTAL" 45.9.100.1 wrong-password scanuser scanghost
    guessing compare "$PANEL" 45.9.100.1 "$OWNER_PASSWORD" admin scanghost
} >"$WORK/compared"
times=$(sed -n 's/.*; \([0-9]*\) ms$/\1/p' "$WORK/compared" | sort -n | sed -n '1p;$p' | paste -sd ' ')
result "$([[ $(grep -c "16 times .*$PAUSED.*; the same page; " "$WORK/compared") == 8 &&
    $((${times#* } - ${times% *})) -le 10 ]] && echo PASS || echo FAIL)" \
    "during a lockdown the reply tells neither whether the password is right nor whether the name exists" \
    "$(sed 's/ 16 times [^;]*;/ 16 replies,/' "$WORK/compared" | paste -sd ';')"
out=$(own_places)
result "$([[ $out == "303 /, 303 /" ]] && echo PASS || echo FAIL)" "both still sign in from there" "$out"

# Someone who copied the cookie that marks a user's browser.
out="$(guest curl -sk -m 30 -o /dev/null -w '%{http_code} %{redirect_url}' --interface 45.9.101.1 \
    -H "Cookie: $browser" "$PORTAL_URL/" </dev/null), \
$(entering 45.9.101.1 "$PORTAL" otheruser "$NEW_PASSWORD" "$browser"), \
$(entering 45.9.101.1 "$PANEL" admin "$OWNER_PASSWORD" "__Host-ocpanel-browser=${browser#*=}"), \
$(entering "$NEW_PLACE" "$PORTAL" scanuser "$USER_PASSWORD" "$browser")"
result "$([[ $out == "303 $PORTAL_URL/login, paused, paused, 303 /" ]] && echo PASS || echo FAIL)" \
    "a browser's mark signs nobody in, helps no other account, and with the password its user" "$out"
guessing cookies "$PORTAL" 45.9.102.1 scanuser "$USER_PASSWORD" "$browser" >"$WORK/broken"
result "$([[ $(grep -c . "$WORK/broken") == 8 && $(grep -c "$PAUSED" "$WORK/broken") -ge 7 &&
    $(grep -cE ': (303|5)' "$WORK/broken") == 0 ]] && echo PASS || echo FAIL)" \
    "a broken mark is none, whatever its form" "$(sed "s/$PAUSED.*/paused/" "$WORK/broken" | paste -sd ';')"
for n in {1..12}; do entering "45.9.$((110 + n)).1" "$PORTAL" otheruser wrong-password "$other_browser"; echo; done >"$WORK/marked"
out=$(uniq -c "$WORK/marked" | tr -s ' ' | paste -sd ',')
result "$([[ $(grep -c 'did not sign in' "$WORK/marked") -le 5 && $(tail -n 1 "$WORK/marked") == *"Too many"* ]] &&
    echo PASS || echo FAIL)" \
    "with a mark there are no more guesses than from a known network" "$out"

logged=$("$ENGINE" exec "$NAME" stat -c %s /config/panel/audit.log)
guessing flood "$PORTAL" 45.9.0.1 30 >"$WORK/flood" &
flooding=$!
sleep 5
out=$(web "$OWNER_IP" -H "Cookie: $OWNER_COOKIE" -o /dev/null -w '%{http_code} in %{time_total} s' \
    "https://$HOST:$PANEL/bans/attacks")
began=$SECONDS
out="$out, $(entering "$HOME_IP" "$PORTAL" scanuser "$USER_PASSWORD") in $((SECONDS - began)) s"
wait "$flooding"
logged=$(($("$ENGINE" exec "$NAME" stat -c %s /config/panel/audit.log) - logged))
result "$([[ $out == "200 in "[0-4].*", 303 / in "[0-5]" s" && $logged -lt 102400 ]] && echo PASS || echo FAIL)" \
    "a flood of sign-ins keeps neither the owner nor a user from the server, nor fills its disk" \
    "$out; $(paste -sd ',' "$WORK/flood"); the audit log grew by $((logged / 1024)) KB"

OWNER_TOKEN=$(csrf "$OWNER_IP" "$PANEL" "$OWNER_COOKIE" /bans/attacks)
operator_api=$(shown "$(reply /api/tokens --data-urlencode name=operator --data-urlencode role=operator)" made-token)
viewer_api=$(shown "$(reply /api/tokens --data-urlencode name=viewer --data-urlencode role=viewer)" made-token)
out="$(protections), $(protections -H "Cookie: $OWNER_COOKIE"), $(protections -H "Authorization: Bearer $viewer_api")"
result "$([[ $out == "401 401 401 401, 401 401 401 401, 200 403 403 403" ]] && echo PASS || echo FAIL)" \
    "the api tells of attacks with a token alone, and a viewer's changes nothing" "$out"
guessing signals "$PANEL" "$operator_api" "$NAME" "$HOME_IP" >"$WORK/signals"
out="$(sed -n '1,/^more than 1 MiB/p' "$WORK/signals" | grep -cE ': 4[0-9][0-9]$') $(sed '1,/^more than 1 MiB/d' "$WORK/signals" |
    grep -c ': 200$')"
result "$([[ $out == "8 10" ]] && echo PASS || echo FAIL)" \
    "messages in the form of signals are taken, others refused" "$(paste -sd ';' "$WORK/signals")"
out=$(blocked_now)
result "$([[ $out == "45.77.0.1 45.77.0.2" ]] && echo PASS || echo FAIL)" \
    "signals block single addresses that nobody here uses, and nothing else" "$out"
out=""
for path in / /bans /bans/attacks /events /audit; do
    page=$(look "$path")
    read -r code seconds <<<"${page##*$'\n'}"
    [[ $code == 200 && $page != *'<script>alert'* && ${seconds%.*} -lt 5 ]] || out="$out $path: $code in $seconds s"
done
page=$(<"$(saved /bans/attacks)")
result "$([[ -z $out && $page == *'&#60;script&#62;alert(1)'* && $page != *mirror* ]] && echo PASS || echo FAIL)" \
    "the pages show what signals say as text" "${out:-each in time}"
read -r _ memory_crowd < <(helper)
out=$(guessing crowd "$PANEL" "$operator_api" 200)
read -r _ memory_after < <(helper)
result "$([[ $out == "400 times 200" && $((memory_after - memory_crowd)) -lt 131072 ]] && echo PASS || echo FAIL)" \
    "as many servers as are kept, each with the longest lists, fit into the memory" \
    "$out; $((memory_crowd / 1024)) MB, then $((memory_after / 1024)) MB"

# Servers their owner lost control of, among those the panel exchanges signals
# with.
other_panels
added="https://$HOST:$PANEL/servers?done=added"
astray_before=$(requests '^elsewhere ')
out="$(join names everyone --data-urlencode signals=on) $(join long everyone --data-urlencode signals=on) \
$(join slow everyone --data-urlencode signals=on)"
sleep 45
page=$(look /bans/attacks)
asked=$(requests '^names POST /api/v1/attack-protection/signals token ')
rows=$(tr '\n' ' ' <<<"$page" | grep -oE '<td class="wrap">(names|long|slow)<.{0,400}' | sed 's/<[^>]*>/ /g; s/  */ /g' | cut -c1-150)
result "$([[ $out == "$added $added $added" && $asked -ge 3 && $(requests '^elsewhere ') == "$astray_before" &&
    $rows == *names*"Locked down"* && $rows == *long*"reply is longer than"* && $rows == *slow*"did not reply within"* ]] &&
    echo PASS || echo FAIL)" "a server that is slow or sends too much keeps the others' signals from nobody" \
    "$asked exchanges with names; $(paste -sd ';' <<<"$rows")"
out=$(blocked_now)
result "$([[ $out == "45.77.0.1 45.77.0.2 45.77.0.3" ]] && echo PASS || echo FAIL)" \
    "such a server has an address blocked here, and none of this server's users" "$out"
out=$("$ENGINE" exec "$NAME" grep -cE '^(scanuser|otheruser):[^:]*:!' /config/ocpasswd)
result "$([[ $out == 0 ]] && echo PASS || echo FAIL)" \
    "it locks no user where the owner did not choose that" "$out locked"
for id in 1 2 3; do reply /servers/remove --data-urlencode "id=$id" >/dev/null; done
sleep 15
out=$(blocked_now)
result "$([[ $out != *45.77.0.3* ]] && echo PASS || echo FAIL)" "its blocks go when the owner removes it" "$out"

"$ENGINE" exec "$NAME" cat /config/panel/audit.log >"$WORK/audit.log"
out=$(python3 -u -I -c '
import json, sys
lines = open(sys.argv[1], encoding="utf-8").read().split("\n")[:-1]
print(sum(set(json.loads(line)) >= {"time", "actor", "from", "action", "result"} for line in lines) - len(lines))' \
    "$WORK/audit.log" 2>&1 | tail -n 1)
result "$([[ $out == 0 ]] && echo PASS || echo FAIL)" "nothing of it forged a line of the audit log" \
    "$out of $(wc -l <"$WORK/audit.log") lines"
read -r helper_after memory_after < <(helper)
out=$("$ENGINE" logs "$NAME" 2>&1 | grep -c panicked)
result "$([[ -n $helper_before && $helper_after == "$helper_before" && $out == 0 ]] && echo PASS || echo FAIL)" \
    "ocpanel's helper went on through all of it" \
    "process $helper_before, then $helper_after; $((memory_before / 1024)) MB, then $((memory_after / 1024)) MB; $out panics"
drop "$NAME-guest"

step "start again on a new volume, with failover"
start_again container-attacks.log -e CAMOUFLAGE_ENABLED=false -e FAILOVER_ENABLED=true -e FAILOVER_NAME=first \
    -e "FAILOVER_ADDRESS=$TARGET"

step "the failover port"
# port <arguments>: failover_attack.py against the server's failover port.
port() {
    local what=$1
    shift
    guest python3 -u -I /tools/failover_attack.py "$what" "$TARGET" "$FAILOVER" "$@" 2>&1 </dev/null
}
# join_token <server or witness>: a new join token for such a member.
join_token() {
    local page
    page=$(reply /failover/token --data-urlencode "kind=$1")
    page=${page#*FAILOVER_JOIN_TOKEN=}
    printf '%s' "${page%%[!A-Za-z0-9._-]*}"
}
# start_second <join token>: a second server of IMAGE at SECOND_IP, which joins
# the cluster with that token.
start_second() {
    drop "$NAME-second"
    "$ENGINE" volume rm -f "$NAME-second-config" >/dev/null 2>&1
    "$ENGINE" run -d --name "$NAME-second" --hostname "$NAME-second" --network "$NET" --ip "$SECOND_IP" \
        "${AS_SERVER[@]}" -v "$NAME-second-config:/config" -e "SRV_CN=$HOST" -e PANEL_ENABLED=true \
        -e CAMOUFLAGE_ENABLED=false -e FAILOVER_ENABLED=true -e FAILOVER_NAME=second \
        -e "FAILOVER_ADDRESS=$SECOND_IP" -e "FAILOVER_PRIMARY=$TARGET:$FAILOVER" -e "FAILOVER_JOIN_TOKEN=$1" \
        "$IMAGE" >/dev/null || return 1
    for _ in $(seq 1 60); do
        [[ $("$ENGINE" exec "$NAME-second" ocpanel role 2>/dev/null) == replica ]] && return 0
        sleep 1
    done
    "$ENGINE" logs "$NAME-second" 2>&1 | tail -n 20
    return 1
}
# copied <user>: adds that VPN user on the first server and prints how many
# seconds later the second has it.
copied() {
    local began=$SECONDS
    printf '%s\n' "$NEW_PASSWORD" | "$ENGINE" exec -i "$NAME" ocpasswd -c /config/ocpasswd "$1"
    for _ in $(seq 1 60); do
        "$ENGINE" exec "$NAME-second" grep -q "^$1:" /config/ocpasswd && break
        sleep 1
    done
    printf '%s' $((SECONDS - began))
}
vpn_device guest "$GUEST_IP"
read -r helper_before _ < <(helper)
out=$(port requests)
result "$([[ $(grep -c 'closed, ConnectionRefusedError$' <<<"$out") == 7 ]] && echo PASS || echo FAIL)" \
    "it is closed on a server in no cluster" "$(paste -sd ';' <<<"$out")"
OWNER_TOKEN=$(csrf "$OWNER_IP" "$PANEL" "$OWNER_COOKIE" /failover)
token=$(join_token server)
for _ in $(seq 1 20); do
    out=$(port requests)
    [[ $out == *ConnectionRefusedError* ]] || break
    sleep 1
done
stranger="{\"refused\":{\"reason\":\"only a join comes without a member's certificate\"}}"
result "$([[ $(grep -cF "$stranger" <<<"$out") == 6 && $out == *$'\ntls1.2 closed, '* ]] && echo PASS || echo FAIL)" \
    "without a member's certificate it takes no request but a join, and no TLS before 1.3" "$(paste -sd ';' <<<"$out")"
out=$(guest curl -s -m 5 -o /dev/null -w '%{http_code}' "http://$TARGET:8446/")
result "$([[ $out == 000 ]] && echo PASS || echo FAIL)" "the port that tells the server's role is closed to others" "$out"
mkdir -p "$WORK/strangers"
issue "$WORK/strangers/other" "Scan CA" first DNS:member.failover.invalid
issue "$WORK/strangers/same" "ocserv failover CA" first DNS:member.failover.invalid
out=""
for one in other same; do
    cat "$WORK/strangers/$one-cert.pem" "$WORK/strangers/$one-key.pem" | guest sh -c "cat >/tmp/$one.pem"
    out+="$(port requests "/tmp/$one.pem")"$'\n'
done
result "$([[ $(grep -c ' closed' <<<"$out") == 12 && $out != *'{'* ]] && echo PASS || echo FAIL)" \
    "a certificate of another CA, one with the name of the cluster's too, gets no reply" "$(sort <<<"$out" | uniq -c | paste -sd ';')"

# What each of these would be told if its token worked: another version, a name
# that is taken, and that the cluster has no witness yet.
made_up=$(printf 'A%.0s' {1..43})
out="$(port join "$made_up" scan server none)
$(port join "$made_up" scan server 999.0.0)
$(port join "$made_up" first server 999.0.0)
$(port join "$made_up" scan witness none)"
result "$([[ $(sort -u <<<"$out" | grep -c .) == 1 &&
    $out == '{"refused":{"reason":"the join token is not one this server made'* ]] && echo PASS || echo FAIL)" \
    "a join with a made-up token learns nothing of the server, whatever it is" "$(sort -u <<<"$out" | paste -sd ';')"
out=$(port broken)
marks=$("$ENGINE" logs "$NAME" 2>&1 | grep -c ocsec-mark)
result "$([[ ${out%%$'\n'*} == "2 of 59" && $(grep -c '"the join token is not one this server made' <<<"$out") == 2 &&
    $(grep -c . <<<"$out") == 3 && $marks == 0 ]] && echo PASS || echo FAIL)" \
    "broken messages get no reply, and nothing of them gets into the log" "$(paste -sd ';' <<<"$out"), $marks lines in the log"

if start_second "$token"; then
    result PASS "a second server joins with its token" "a user added on the first is on it $(copied scanbefore) seconds later"
else
    result FAIL "a second server joins with its token" "it does not become a replica"
fi
port hold 40 >"$WORK/held" &
holding=$!
sleep 5
seconds=$(copied scanduring)
wait "$holding"
read -r most _ _ longest _ <"$WORK/held"
result "$([[ $most -ge 1 && $most -le 4 && $longest -le 10 && $seconds -le 10 ]] && echo PASS || echo FAIL)" \
    "whoever keeps the port busy gets a few connections for some seconds each, and the servers stay in step" \
    "$(<"$WORK/held"); a user added meanwhile was on the second server $seconds seconds later"

# A witness's place, taken by someone who got its token.
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -subj /CN=watch \
    -keyout "$WORK/strangers/key.pem" -out "$WORK/strangers/request.pem" 2>/dev/null
guest mkdir -p /tmp/watch </dev/null
for one in key request; do guest sh -c "cat >/tmp/watch/$one.pem" <"$WORK/strangers/$one.pem"; done
token=$(join_token witness)
token=${token#ocj1.}
token=${token%%.*}
out="$(port join "$token" watch server none)
$(port join "$token" watch witness none /tmp/watch)
$(port join "$token" again witness none)"
result "$([[ $out == '{"refused":{"reason":"the join token was made for the witness"}}'$'\njoined\n{"refused":{"reason":"the join token is not one'* ]] &&
    echo PASS || echo FAIL)" "a join token works once, for the kind of member it was made for" "$(paste -sd ';' <<<"$out")"
out=$(port requests /tmp/watch/member.pem)
result "$([[ $out == *'pull {"refused":{"reason":"only a server pulls the shared files"}}'* &&
    $out == *'hand_over {"refused":{"reason":"only a server takes the primary'* &&
    $out == *'sessions {"refused":{"reason":"the witness gets no sessions"}}'* && $out == *'renew {"refused":'* ]] &&
    echo PASS || echo FAIL)" "the witness's certificate gets no shared file, no saved session and no role" \
    "$(paste -sd ';' <<<"$out")"
"$ENGINE" exec "$NAME-second" cat /config/panel/failover/member.pem /config/panel/failover/member-key.pem </dev/null |
    guest sh -c 'cat >/tmp/second.pem'
member=$(port requests /tmp/second.pem status sessions)
reply /failover/members/remove --data-urlencode name=second >/dev/null
out=$(port requests /tmp/second.pem)
result "$([[ $member == 'status {"status":'*$'\nsessions {"sessions":'* &&
    $(grep -cF '{"refused":{"reason":"no member of the cluster has this certificate"}}' <<<"$out") == 6 ]] &&
    echo PASS || echo FAIL)" "a server's certificate gets nothing once an owner removed the server" "$(paste -sd ';' <<<"$out")"
read -r helper_after _ < <(helper)
out=$("$ENGINE" logs "$NAME" 2>&1 | grep -c panicked)
result "$([[ -n $helper_before && $helper_after == "$helper_before" && $out == 0 ]] && echo PASS || echo FAIL)" \
    "ocpanel's helper went on through all of it" "process $helper_before, then $helper_after; $out panics"
drop "$NAME-guest" "$NAME-second"

step "findings"
"$ENGINE" logs "$NAME" >"$REPORTS/container-failover.log" 2>&1
if python3 -u -I "$TOOLS/judge.py" "$REPORTS" "$TOOLS/accepted.tsv"; then
    result PASS "every scanner finding is fixed or accepted" "judge.py"
else
    result FAIL "every scanner finding is fixed or accepted" "judge.py lists the others above"
fi
printf '%s %s passed, %s failed\n' "$(date -u +%H:%M:%S)" "$PASSED" "$FAILED"
((FAILED == 0))
