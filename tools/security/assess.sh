#!/bin/bash
# The security assessment before a release, of IMAGE as the internet reaches
# it. A server of IMAGE runs with the admin panel, the user portal and the
# metrics port on, on a network of its own, and every client reaches it by
# its host name. ZAP spiders and actively scans the portal signed in as a VPN
# user and the panel signed in as the owner, kept away from the pages that
# sign in or out, change a password or change admins, so a scan cannot end
# its own session or lock its account. A server started again on a new
# volume, so that nothing the active scans changed remains, then takes the
# rest: nuclei and nikto on every port signed out, and the checks a scanner
# cannot judge: cookie attributes, session fixation, the origin and CSRF
# checks, every form on the owner's pages and one built from each route's
# handler sent again as a viewer, and those of the pages only owners see as
# an operator, each route reaching its role check, path traversal, body
# limits, methods, the metrics port and, last, the sign-in lockout. semgrep reads the ocpanel source the image was built
# from. judge.py holds each scanner's findings against accepted.tsv.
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
readonly TOOLS
readonly ZAP=ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c
readonly NUCLEI=docker.io/projectdiscovery/nuclei:v3.11.1@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb
readonly NIKTO=ghcr.io/sullo/nikto:2.6.1@sha256:2ea1d2107af52638445807059f8ae2877b9fb8aed7792771dd1dc1d31c5016dd
readonly SEMGREP=docker.io/semgrep/semgrep:1.187.0@sha256:0c8dfa7aa1ca8c50233ec9110e8cd88d139dedd603d56507493f74c6f4b3e062
readonly CURL=docker.io/curlimages/curl:8.23.0@sha256:3fb7e13e5d179a845c97d78204f3f1064d1907037f26a3ebf91710571151fd93
# A private range none of tests/run.sh's networks takes. The server and each
# signed-in client have fixed addresses, so locking or banning one leaves the
# others alone; the scanners take addresses from the start of the range.
readonly SUBNET=10.89.78.0/24
readonly TARGET=10.89.78.10
readonly OWNER_IP=10.89.78.50
readonly VIEWER_IP=10.89.78.51
readonly OPERATOR_IP=10.89.78.52
readonly USER_IP=10.89.78.53
readonly LOCK_IP=10.89.78.60
readonly HOST=ocsec.test
readonly VPN=4443
readonly PANEL=8443
readonly PORTAL=8444
readonly METRICS=8447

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

# Runs every step whatever the steps before it returned.
cleanup() {
    step "cleanup"
    "$ENGINE" rm -f "$NAME" >/dev/null 2>&1
    "$ENGINE" network rm "$NET" >/dev/null 2>&1
    "$ENGINE" volume rm -f "$NAME-config" >/dev/null 2>&1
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
for image in "$ZAP" "$NUCLEI" "$NIKTO" "$SEMGREP" "$CURL"; do
    "$ENGINE" pull --quiet "$image" >/dev/null || { step "pull FAIL $image"; exit 1; }
done

OWNER_PASSWORD=$(openssl rand -hex 16)
USER_PASSWORD=$(openssl rand -hex 16)
NEW_PASSWORD=$(openssl rand -hex 16)
readonly OWNER_PASSWORD USER_PASSWORD NEW_PASSWORD
printf '%s\n' "$OWNER_PASSWORD" >"$WORK/secrets/admin-password"
chmod 0644 "$WORK/secrets/admin-password"

# start_server: a server of IMAGE at TARGET on a new config volume, with the
# panel, the portal and the metrics port on, and the VPN user scanuser.
start_server() {
    "$ENGINE" rm -f "$NAME" >/dev/null 2>&1
    "$ENGINE" volume rm -f "$NAME-config" >/dev/null 2>&1
    "$ENGINE" run -d --name "$NAME" --hostname "$NAME" --network "$NET" --ip "$TARGET" \
        --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add KILL \
        --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE --cap-add NET_RAW --cap-add SETGID --cap-add SETUID \
        --security-opt no-new-privileges:true --read-only --tmpfs /run --tmpfs /tmp \
        --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 \
        --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0 \
        -v "$NAME-config:/config" -v "$WORK/secrets:/secrets:ro" -e "SRV_CN=$HOST" -e PANEL_ENABLED=true \
        -e "PANEL_ALLOWED_NETWORKS=$SUBNET" -e "PANEL_LAN_NETWORKS=$SUBNET" \
        -e PANEL_ADMIN_PASSWORD_FILE=/secrets/admin-password -e PANEL_PORTAL_ENABLED=true \
        -e "METRICS_PORT=$METRICS" -e "METRICS_NETWORKS=$SUBNET" "$IMAGE" >/dev/null || return 1
    for _ in $(seq 1 90); do
        grep -q "serving the VPN user portal on port $PORTAL" < <("$ENGINE" logs "$NAME" 2>&1) && break
        sleep 2
    done
    sleep 5
    printf '%s\n' "$USER_PASSWORD" | "$ENGINE" exec -i "$NAME" ocpasswd -c /config/ocpasswd scanuser
}

step "start"
"$ENGINE" network create --subnet "$SUBNET" "$NET" >/dev/null || exit 1
start_server || { step "start FAIL"; "$ENGINE" logs "$NAME" 2>&1 | tail -n 40; exit 1; }
step "started at $TARGET as $HOST"

# web <from> <curl arguments>: curl from a container at address <from>.
web() {
    local from=$1
    shift
    "$ENGINE" run --rm --network "$NET" --ip "$from" --add-host "$HOST:$TARGET" "$CURL" -sk -m 60 "$@" 2>&1 </dev/null
}
# scanner <image> <arguments>: a scanner at an address the network gives it.
scanner() { "$ENGINE" run --rm --network "$NET" --add-host "$HOST:$TARGET" -v "$REPORTS:/out" "$@"; }
# cookies <headers>: the cookies a response sets, as a Cookie header's value.
cookies() {
    printf '%s\n' "$1" | tr -d '\r' | grep -i '^set-cookie:' | sed 's/^set-cookie: *//I; s/;.*//' \
        | grep -v '=$' | paste -sd ';' | sed 's/;/; /g'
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
# answer to a form posted with the site's own origin.
post() {
    local from=$1 port=$2 cookie=$3 path=$4
    shift 4
    web "$from" -D - -o /dev/null -H "Origin: https://$HOST:$port" -H "Cookie: $cookie" "$@" "https://$HOST:$port$path"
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
opened=$(web "$USER_IP" -o /dev/null -w '%{http_code}' -H "Cookie: $USER_COOKIE" "https://$HOST:$PORTAL/")
result "$([[ $opened == 200 ]] && echo PASS || echo FAIL)" "the VPN user's cookie opens the portal" "$opened"

# zap <label> <from> <port> <cookie> <excluded path regex>...: ZAP's spider
# and active scan of one port with one session, from that session's address.
zap() {
    local label=$1 from=$2 port=$3 cookie=$4 path
    shift 4
    {
        printf 'env:\n  contexts:\n    - name: %s\n' "$label"
        printf '      urls: ["https://%s:%s/"]\n' "$HOST" "$port"
        printf '      includePaths: ["https://%s:%s/.*"]\n' "$HOST" "$port"
        printf '      excludePaths:\n'
        for path in "$@"; do printf '        - "https://%s:%s%s"\n' "$HOST" "$port" "$path"; done
        printf '  parameters:\n    failOnError: false\n    failOnWarning: false\n    progressToStdout: true\n'
        printf 'jobs:\n  - type: replacer\n    parameters:\n      deleteAllRules: true\n    rules:\n'
        printf '      - description: session\n        matchType: req_header\n        matchString: Cookie\n'
        printf '        matchRegex: false\n        replacementString: "%s"\n' "$cookie"
        printf '      - description: origin\n        matchType: req_header\n        matchString: Origin\n'
        printf '        matchRegex: false\n        replacementString: "https://%s:%s"\n' "$HOST" "$port"
        printf '  - type: spider\n    parameters:\n      context: %s\n      url: "https://%s:%s/"\n' "$label" "$HOST" "$port"
        printf '  - type: passiveScan-wait\n'
        printf '  - type: activeScan\n    parameters:\n      context: %s\n' "$label"
        printf '  - type: passiveScan-wait\n'
        printf '  - type: report\n    parameters:\n      template: traditional-json\n      reportDir: /zap/wrk\n      reportFile: zap-%s.json\n' "$label"
        printf '  - type: report\n    parameters:\n      template: traditional-html\n      reportDir: /zap/wrk\n      reportFile: zap-%s.html\n' "$label"
    } >"$REPORTS/zap-$label.yaml"
    chmod 0644 "$REPORTS/zap-$label.yaml"
    "$ENGINE" run --rm --network "$NET" --ip "$from" --add-host "$HOST:$TARGET" -v "$REPORTS:/zap/wrk:rw" "$ZAP" \
        zap.sh -cmd -autorun "/zap/wrk/zap-$label.yaml" -config "anticsrf.tokens.token(0).name=csrf" \
        >"$REPORTS/zap-$label.log" 2>&1
    sed "s/$cookie/<session>/g" "$REPORTS/zap-$label.yaml" >"$REPORTS/zap-$label.plan.txt"
    rm -f "$REPORTS/zap-$label.yaml"
    result "$([[ -f $REPORTS/zap-$label.json ]] && echo PASS || echo FAIL)" "ZAP's scan of the $label writes its report" \
        "the spider $(grep -oE 'found [0-9]+ URLs' "$REPORTS/zap-$label.log" | head -n 1)"
}

step "ZAP active scan of the portal"
zap portal "$USER_IP" "$PORTAL" "$USER_COOKIE" '/logout.*' '/login.*' '/code.*' '/account/password.*'
step "ZAP active scan of the panel"
zap panel "$OWNER_IP" "$PANEL" "$OWNER_COOKIE" '/logout.*' '/login.*' '/second-factor.*' '/password.*' \
    '/enroll.*' '/admins/change.*'
alive=$(web "$OWNER_IP" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Cookie: $OWNER_COOKIE" "https://$HOST:$PANEL/")
result "$([[ $alive == "200 " ]] && echo PASS || echo FAIL)" "the owner's session lasts the scans" "$alive"

# The active scans change what the forms they fill in change, so the rest
# runs against a server started again on a new volume.
step "start again on a new volume"
"$ENGINE" logs "$NAME" >"$REPORTS/container-zap.log" 2>&1
start_server || { step "start FAIL"; "$ENGINE" logs "$NAME" 2>&1 | tail -n 40; exit 1; }
OWNER_COOKIE=$(cookies "$(web "$OWNER_IP" -D - -o /dev/null -H "Origin: https://$HOST:$PANEL" \
    --data-urlencode name=admin --data-urlencode "password=$OWNER_PASSWORD" "https://$HOST:$PANEL/login")")
result "$([[ -n $OWNER_COOKIE ]] && echo PASS || echo FAIL)" "the owner signs in to the new server" \
    "${OWNER_COOKIE:+signed in}"

for port in "$VPN" "$PANEL" "$PORTAL" "$METRICS"; do
    scheme=https
    [[ $port == "$METRICS" ]] && scheme=http
    step "nuclei $port"
    if scanner "$NUCLEI" -u "$scheme://$HOST:$port" -silent -jsonl -o "/out/nuclei-$port.jsonl" \
        >"$REPORTS/nuclei-$port.log" 2>&1; then
        # nuclei writes no file when it finds nothing.
        [[ -f $REPORTS/nuclei-$port.jsonl ]] || : >"$REPORTS/nuclei-$port.jsonl"
        result PASS "nuclei scans port $port" "$(grep -c . "$REPORTS/nuclei-$port.jsonl") findings"
    else
        result FAIL "nuclei scans port $port" "$(tail -n 3 "$REPORTS/nuclei-$port.log" | tr '\n' ' ')"
    fi
    step "nikto $port"
    scanner "$NIKTO" -h "$scheme://$HOST:$port/" -nointeractive -Format json -output "/out/nikto-$port.json" \
        >"$REPORTS/nikto-$port.log" 2>&1
    result "$([[ -s $REPORTS/nikto-$port.json ]] && echo PASS || echo FAIL)" "nikto scans port $port" \
        "$(grep -oE '[0-9]+ requests: [0-9]+ error[^ ]* and [0-9]+ item[^ ]*' "$REPORTS/nikto-$port.log")"
done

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
    out=$(web "$from" -D - -o /dev/null -H "Origin: https://$HOST:$PANEL" \
        --data-urlencode "name=$name" --data-urlencode "password=$once" "https://$HOST:$PANEL/login")
    cookie=$(cookies "$out")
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
# The forms any signed-in admin may send about the admin's own session,
# account or alerts.
own=" /login /logout /password /enroll /enroll/start /account/sessions/end /account/passkeys/start /account/passkeys /account/passkeys/remove /second-factor /second-factor/passkey/start /second-factor/passkey /alerts/topics /alerts/channels /alerts/channels/test /alerts/channels/remove "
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
    "the owner's pages hold the panel's forms" "${#pages[@]} pages, $(grep -c . "$REPORTS/forms.tsv") forms"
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
# that every route reaches its role check whatever the pages show.
python3 -u -I "$TOOLS/forms.py" routes "$OCPANEL_SOURCE" "$REPORTS/post-routes.txt" \
    >"$REPORTS/routes.tsv" 2>"$REPORTS/routes-not-built.txt"
step "forms built from the router's handlers: $(grep -c . "$REPORTS/routes.tsv"); not built: $(cut -d: -f1 "$REPORTS/routes-not-built.txt" | tr '\n' ' ')"

# send <role> <from> <cookie> <token> <action> <body>: the form sent as that
# admin, kept in roles.tsv; prints the answer's status and where it sends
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
# The routes whose form a viewer sent parsed, so that it reached the check
# behind it; a form that does not parse gets 400 or 422 first.
declare -A reached=()
while IFS=$'\t' read -r action body; do
    path=${action%%\?*}
    [[ $own == *" $path "* ]] && continue
    sent=$((sent + 1))
    answer=$(send viewer "$VIEWER_IP" "$VIEWER_COOKIE" "$viewer_token" "$action" "$body")
    if [[ $answer == *done=* ]]; then
        printf 'a viewer sent %s: %s\n' "$action" "$answer"
    else
        refused=$((refused + 1))
    fi
    [[ $answer == 400\ * || $answer == 422\ * ]] || reached[$path]=1
    case $path in
        /settings* | /failover* | /admins* | /audit* | /alerts/mail*)
            owners=$((owners + 1))
            answer=$(send operator "$OPERATOR_IP" "$OPERATOR_COOKIE" "$operator_token" "$action" "$body")
            if [[ $answer == *done=* ]]; then
                printf 'an operator sent %s: %s\n' "$action" "$answer"
            else
                owners_refused=$((owners_refused + 1))
            fi
            ;;
    esac
done < <(cat "$REPORTS/forms.tsv" "$REPORTS/routes.tsv")
printf 'not a backup\n' >"$WORK/upload"
chmod 0644 "$WORK/upload"
for role in viewer operator; do
    if [[ $role == viewer ]]; then from=$VIEWER_IP cookie=$VIEWER_COOKIE token=$viewer_token; else from=$OPERATOR_IP cookie=$OPERATOR_COOKIE token=$operator_token; fi
    answer=$("$ENGINE" run --rm --network "$NET" --ip "$from" --add-host "$HOST:$TARGET" -v "$WORK:/work:ro" "$CURL" -sk -m 60 \
        -o /dev/null -w '%{http_code} %{redirect_url}' -H "Origin: https://$HOST:$PANEL" -H "Cookie: $cookie" \
        -F "csrf=$token" -F "backup=@/work/upload;filename=server.tar.gz.age" \
        "https://$HOST:$PANEL/settings/backups/restore" 2>&1 </dev/null)
    printf '%s\t%s\t%s\t%s\n' "$role" /settings/backups/restore "$answer" multipart >>"$REPORTS/roles.tsv"
    result "$([[ $answer != *done=* && $answer != 400\ * && $answer != 422\ * ]] && echo PASS || echo FAIL)" \
        "a $role cannot restore a backup" "$answer"
    [[ $role == viewer && $answer != 400\ * && $answer != 422\ * ]] && reached[/settings/backups/restore]=1
done
unreached=()
while read -r route; do
    [[ -n ${reached[${route//\{name\}/scanuser}]:-} ]] || unreached+=("$route")
done <"$REPORTS/post-routes.txt"
routes=$(grep -c . "$REPORTS/post-routes.txt")
result "$([[ $sent -gt 0 && $refused == "$sent" ]] && echo PASS || echo FAIL)" \
    "a viewer is refused every form" "$refused of $sent refused"
result "$([[ $routes -gt 0 && ${#unreached[@]} == 0 ]] && echo PASS || echo FAIL)" \
    "every route the router takes forms on reached its role check as a viewer" \
    "$((routes - ${#unreached[@]})) of $routes reached${unreached[*]:+; not: ${unreached[*]}}"
result "$([[ $owners -gt 0 && $owners_refused == "$owners" ]] && echo PASS || echo FAIL)" \
    "an operator is refused every form of the pages only owners see" "$owners_refused of $owners refused"
"$ENGINE" logs "$NAME" 2>&1 | python3 -u -I -c '
import json
import sys

changes = {}
for line in sys.stdin:
    if line.startswith("audit: "):
        entry = json.loads(line[len("audit: "):])
        if entry.get("actor") == "scan-viewer" and entry.get("result") == "allowed" \
                and entry.get("action") not in ("login", "password.change"):
            changes[entry["action"]] = changes.get(entry["action"], 0) + 1
print(" ".join(f"{action} x{count}" for action, count in sorted(changes.items())))
' >"$WORK/viewer-changes"
result "$([[ -z $(tr -d '[:space:]' <"$WORK/viewer-changes") ]] && echo PASS || echo FAIL)" \
    "the audit log records no change a viewer made" "$(cat "$WORK/viewer-changes")"

step "paths, bodies, methods and headers"
for path in '/assets/..%2f..%2f..%2fetc%2fpasswd' '/assets/%2e%2e%2f%2e%2e%2fetc%2fpasswd' '/assets/....//....//etc/passwd' \
    '/assets/..\..\etc\passwd' '/%2e%2e/%2e%2e/etc/passwd'; do
    out=$(web "$OWNER_IP" -H "Cookie: $OWNER_COOKIE" -w '\n%{http_code}' "https://$HOST:$PANEL$path")
    result "$([[ $out != *root:* && ${out##*$'\n'} != 200 ]] && echo PASS || echo FAIL)" "no file outside the assets at $path" "${out##*$'\n'}"
done
head -c 2097152 /dev/zero | tr '\0' a >"$WORK/big-form"
head -c 104857600 /dev/zero >"$WORK/big-upload"
chmod 0644 "$WORK/big-form" "$WORK/big-upload"
out=$("$ENGINE" run --rm --network "$NET" --ip "$OWNER_IP" --add-host "$HOST:$TARGET" -v "$WORK:/work:ro" "$CURL" -sk -m 60 \
    -o /dev/null -w '%{http_code}' -H "Origin: https://$HOST:$PANEL" --data-binary @/work/big-form "https://$HOST:$PANEL/login" 2>&1)
result "$([[ $out == 413 ]] && echo PASS || echo FAIL)" "a 2 MB form is refused" "$out"
out=$("$ENGINE" run --rm --network "$NET" --ip "$LOCK_IP" --add-host "$HOST:$TARGET" -v "$WORK:/work:ro" "$CURL" -sk -m 120 \
    -o /dev/null -w '%{http_code} %{time_total}' -H "Origin: https://$HOST:$PANEL" -F csrf=x -F backup=@/work/big-upload \
    "https://$HOST:$PANEL/settings/backups/restore" 2>&1)
result "$([[ $out == 303* || $out == 403* ]] && echo PASS || echo FAIL)" "a restore upload without a session is refused" "$out"
for method in TRACE PUT DELETE PATCH; do
    out=$(web "$OWNER_IP" -o /dev/null -w '%{http_code}' -X "$method" "https://$HOST:$PANEL/")
    result "$([[ $out == 405 ]] && echo PASS || echo FAIL)" "$method is not allowed" "$out"
done
out=$(web "$OWNER_IP" -D - -o /dev/null "https://$HOST:$PANEL/login")
result "$([[ ${out,,} != *$'\n'server:* && ${out,,} != *x-powered-by* ]] && echo PASS || echo FAIL)" \
    "no server software is named in the headers" "$(printf '%s\n' "$out" | grep -iE '^(server|x-powered-by):' | tr -d '\r')"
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

step "findings"
"$ENGINE" logs "$NAME" >"$REPORTS/container.log" 2>&1
if python3 -u -I "$TOOLS/judge.py" "$REPORTS" "$TOOLS/accepted.tsv"; then
    result PASS "every scanner finding is fixed or accepted" "judge.py"
else
    result FAIL "every scanner finding is fixed or accepted" "judge.py lists the others above"
fi
printf '%s %s passed, %s failed\n' "$(date -u +%H:%M:%S)" "$PASSED" "$FAILED"
((FAILED == 0))
