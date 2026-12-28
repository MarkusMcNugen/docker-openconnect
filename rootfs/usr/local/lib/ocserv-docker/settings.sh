# shellcheck shell=bash
# Reads and validates every environment variable the container understands.
# load_settings normalizes each variable in place and is the only place
# defaults are applied. Requires common.sh.

# The ML-KEM hybrid groups come first, so a client that offers one gets
# post-quantum key exchange, then the classical groups with P-384 and P-521
# ahead of P-256 and X25519, then the FFDHE groups; GnuTLS's NORMAL enables no
# ML-KEM group.
readonly DEFAULT_TLS_PRIORITIES='NORMAL:%SERVER_PRECEDENCE:%COMPAT:-VERS-ALL:+VERS-TLS1.3:+VERS-TLS1.2:-RSA:-DHE-RSA:-AES-128-CBC:-AES-256-CBC:-CAMELLIA-128-CBC:-CAMELLIA-256-CBC:-3DES-CBC:-ARCFOUR-128:-SHA1:-SIGN-RSA-SHA1:-SIGN-ECDSA-SHA1:-SIGN-DSA-SHA1:-GROUP-ALL:+GROUP-X25519-MLKEM768:+GROUP-SECP256R1-MLKEM768:+GROUP-SECP384R1-MLKEM1024:+GROUP-SECP384R1:+GROUP-SECP521R1:+GROUP-SECP256R1:+GROUP-X25519:+GROUP-X448:+GROUP-FFDHE2048:+GROUP-FFDHE3072:+GROUP-FFDHE4096:+GROUP-FFDHE6144:+GROUP-FFDHE8192'

# What the default gets at its end on a processor without instructions for
# AES: the same ciphers with ChaCha20-Poly1305 first, which takes less than
# half of AES-GCM's time there.
readonly CHACHA20_FIRST=':-CIPHER-ALL:+CHACHA20-POLY1305:+AES-256-GCM:+AES-256-CCM:+AES-128-GCM:+AES-128-CCM'

# The TLS priorities FIPS_MODE gives ocserv, FIPS-approved algorithms only:
# TLS 1.3 and 1.2 with AES-GCM, ECDHE over P-384 then P-256, and ECDSA
# signatures by P-384 and P-256 keys, with SHA-384 in TLS 1.2. It has no
# %COMPAT, which turns off the extended master secret that GnuTLS's strict
# FIPS mode requires of TLS 1.2 and DTLS 1.2.
readonly FIPS_TLS_PRIORITIES='NORMAL:%SERVER_PRECEDENCE:-VERS-ALL:+VERS-TLS1.3:+VERS-TLS1.2:-CIPHER-ALL:+AES-256-GCM:+AES-128-GCM:-MAC-ALL:+AEAD:-KX-ALL:+ECDHE-ECDSA:-GROUP-ALL:+GROUP-SECP384R1:+GROUP-SECP256R1:-SIGN-ALL:+SIGN-ECDSA-SECP384R1-SHA384:+SIGN-ECDSA-SECP256R1-SHA256:+SIGN-ECDSA-SHA384'

# Variables that map one-to-one onto a numeric ocserv option.
# Columns: variable, ocserv option, default ("-" leaves the option unset).
readonly NUMERIC_OPTIONS='
MAX_CLIENTS                 max-clients                 128
MAX_SAME_CLIENTS            max-same-clients            4
IDLE_TIMEOUT                idle-timeout                -
MOBILE_IDLE_TIMEOUT         mobile-idle-timeout         -
SESSION_TIMEOUT             session-timeout             -
RX_DATA_PER_SEC             rx-data-per-sec             -
TX_DATA_PER_SEC             tx-data-per-sec             -
AUTH_TIMEOUT                auth-timeout                240
COOKIE_TIMEOUT              cookie-timeout              300
MAX_BAN_SCORE               max-ban-score               80
BAN_TIME                    ban-time                    300
BAN_RESET_TIME              ban-reset-time              1200
BAN_POINTS_WRONG_PASSWORD   ban-points-wrong-password   10
RATE_LIMIT_MS               rate-limit-ms               100
KEEPALIVE                   keepalive                   32400
DPD                         dpd                         90
MOBILE_DPD                  mobile-dpd                  1800
SWITCH_TO_TCP_TIMEOUT       switch-to-tcp-timeout       25
MTU                         mtu                         -
SERVER_DRAIN_MS             server-drain-ms             -
LOG_LEVEL                   log-level                   2
'

# Settings an owner may change on the admin panel's Settings page while the
# environment leaves them unset, stored one per line in
# CONFIG_DIR/panel/settings.env as the variable, an equals sign and the
# value. Columns: variable; when a change applies to ocserv ("reload" keeps
# sessions, "start" waits for the next container start); the ocserv option
# it becomes ("-" for firewall settings).
readonly PANEL_SETTINGS='
DNS_SERVERS                 reload  dns
SPLIT_DNS_DOMAINS           reload  split-dns
DEFAULT_DOMAIN              reload  default-domain
TUNNEL_ALL_DNS              reload  tunnel-all-dns
PROXY_PAC_URL               reload  proxy-url
BANNER                      reload  banner
PRE_LOGIN_BANNER            reload  pre-login-banner
MAX_CLIENTS                 reload  max-clients
MAX_SAME_CLIENTS            reload  max-same-clients
IDLE_TIMEOUT                reload  idle-timeout
MOBILE_IDLE_TIMEOUT         reload  mobile-idle-timeout
SESSION_TIMEOUT             reload  session-timeout
RX_DATA_PER_SEC             reload  rx-data-per-sec
TX_DATA_PER_SEC             reload  tx-data-per-sec
AUTH_TIMEOUT                reload  auth-timeout
COOKIE_TIMEOUT              reload  cookie-timeout
SAVE_SESSIONS               reload  session-dir
PACKET_BURSTS               reload  packet-bursts
DYNAMIC_DNS                reload  listen-host-is-dyndns
MAX_BAN_SCORE               reload  max-ban-score
BAN_TIME                    reload  ban-time
BAN_RESET_TIME              reload  ban-reset-time
BAN_POINTS_WRONG_PASSWORD   reload  ban-points-wrong-password
RATE_LIMIT_MS               reload  rate-limit-ms
KEEPALIVE                   reload  keepalive
DPD                         reload  dpd
MOBILE_DPD                  reload  mobile-dpd
SWITCH_TO_TCP_TIMEOUT       reload  switch-to-tcp-timeout
MTU                         reload  mtu
SERVER_DRAIN_MS             reload  server-drain-ms
BACKUP_SERVERS              reload  user-profile
PROXY_PROTOCOL              reload  listen-proxy-proto
SIGN_IN_GROUPS              reload  select-group
GROUP_BY_URL                reload  select-group-by-url
AUTH_MODE                   start   auth
DTLS                        start   udp-port
TUNNEL_MODE                 start   route
TUNNEL_ROUTES               start   route
NO_ROUTES                   start   no-route
RESTRICT_TO_ROUTES          start   restrict-user-to-routes
NAT                         start   -
CISCO_COMPAT                start   cisco-client-compat
FIPS_MODE                   start   tls-priorities
LOG_LEVEL                   start   log-level
DOMAIN_LOOKUP_MINUTES       reload  -
DOMAIN_MAX_ADDRESSES        reload  -
RADIUS_SERVER               start   auth
RADIUS_SECRET               start   auth
RADIUS_SIGN_IN              start   auth
RADIUS_ACCOUNTING           start   acct
RADIUS_NAS_IDENTIFIER       start   auth
RADIUS_TIMEOUT              start   auth
RADIUS_RETRIES              start   auth
OIDC_ISSUER                 start   enable-auth
OIDC_CLIENT_ID              start   enable-auth
OIDC_CLIENT_SECRET          start   enable-auth
OIDC_REDIRECT_URI           start   enable-auth
OIDC_USER_CLAIM             start   enable-auth
OIDC_GROUPS_CLAIM           start   enable-auth
OIDC_CA_FILE                start   enable-auth
OIDC_UNREACHABLE            start   enable-auth
DEVICE_CHECK_CLOUD          reload  -
DEVICE_CHECK_TENANT         reload  -
DEVICE_CHECK_CLIENT_ID      reload  -
DEVICE_CHECK_CLIENT_SECRET  reload  -
DEVICE_CHECK_MINUTES        reload  -
DDNS_PROVIDER               reload  -
DDNS_NAME                   reload  -
DDNS_TOKEN                  reload  -
DDNS_ZONE_ID                reload  -
METRICS_PORT                start   -
METRICS_NETWORKS            start   -
METRICS_PER_USER            reload  -
IDS_ENABLED                 start   -
IDS_ALERT_PRIORITY          reload  -
IDS_SKIP_FAMILIES           reload  -
IDS_GROUP_MINUTES           reload  -
IDS_ACTIONS                 reload  -
IDS_UNCHECKED               reload  -
IDS_UNCHECKED_SERVER        reload  -
BACKUP_MAX_MB               reload  -
BACKUP_UNPACKED_MAX_MB      reload  -
BACKUP_PASSPHRASE_MIN_LENGTH reload -
BACKUP_WORK_FACTOR          reload  -
ATTACK_ACTION               reload  -
ATTACK_FAILED_SIGN_INS      reload  -
ATTACK_LOCKDOWN_MINUTES     reload  -
ATTACK_RECORDING_DAYS       reload  -
ATTACK_KNOWN_NETWORKS       reload  -
ATTACK_KNOWN_DAYS           reload  -
ATTACK_ACCOUNT_FAILED_SIGN_INS reload -
ATTACK_GUESSED_PASSWORD     reload  -
ATTACK_LOCKS_DOUBLE         reload  -
ATTACK_LONGEST_LOCK_HOURS   reload  -
ATTACK_LONGEST_BLOCK_DAYS   reload  -
ATTACK_SIGNALS              reload  -
QUOTA_PERIODS               reload  -
QUOTA_COUNTS                reload  -
QUOTA_WARN_PERCENT          reload  -
ONBOARDING_LINK_HOURS       reload  -
ONBOARDING_EMAIL_KIT        reload  -
GOOGLE_PULL_MINUTES         reload  -
PORTAL_CONNECTIONS_KEEP_ALIVE reload -
PORTAL_UPLOAD_MAX_MB        reload  -
OIDC_KEY_ROTATION_DAYS      reload  -
PORTAL_APPS_VIEW            reload  -
PORTAL_APPS_ICONS           reload  -
PORTAL_APPS_LIST            reload  -
PORTAL_APPS_DETAILS         reload  -
PORTAL_APPS_PANELS          reload  -
PORTAL_APPS_DOMAIN          reload  -
'

# The panel settings that are secrets: the record of where each setting
# came from says only whether one is set, and the panel never shows them.
readonly SECRET_SETTINGS='RADIUS_SECRET OIDC_CLIENT_SECRET DEVICE_CHECK_CLIENT_SECRET DDNS_TOKEN'

# The settings the environment set, and those the panel's file set because
# the environment did not; filled by load_panel_settings.
declare -A ENV_SETTINGS=()
declare -A PANEL_SET=()

# Whether the name is a row of PANEL_SETTINGS.
is_panel_setting() {
    local wanted=$1 name
    while read -r name _; do
        [[ $name == "$wanted" ]] && return 0
    done <<<"$PANEL_SETTINGS"
    return 1
}

# Notes which panel settings the environment set, then gives every other one
# the value stored by the panel, before load_settings applies the defaults
# and checks each value. A line naming anything else stops the start.
load_panel_settings() {
    local file=${CONFIG_DIR:-/config}/panel/settings.env line name value
    ENV_SETTINGS=()
    PANEL_SET=()
    while read -r name _; do
        [[ -n $name && -n ${!name:-} ]] && ENV_SETTINGS[$name]=1
    done <<<"$PANEL_SETTINGS"
    STORED_CLIENT_TO_CLIENT=""
    [[ -f $file ]] || return 0
    while IFS= read -r line || [[ -n $line ]]; do
        [[ -z $line || $line == '#'* ]] && continue
        [[ $line =~ ^([A-Z0-9_]+)=(.*)$ ]] || die "$file: '$line' is not a setting and a value"
        name=${BASH_REMATCH[1]}
        value=${BASH_REMATCH[2]}
        # A stored CLIENT_TO_CLIENT seeds the firewall policy's isolation
        # rule once: ocpanel site-sync reads it and removes the line.
        if [[ $name == CLIENT_TO_CLIENT ]]; then
            STORED_CLIENT_TO_CLIENT=$value
            continue
        fi
        is_panel_setting "$name" || die "$file: $name is not a setting the admin panel manages"
        if [[ -z ${!name:-} ]]; then
            printf -v "$name" '%s' "$value"
            PANEL_SET[$name]=1
        fi
    done <"$file"
    if ((${#PANEL_SET[@]} > 0)); then
        local -a names
        mapfile -t names < <(printf '%s\n' "${!PANEL_SET[@]}" | sort)
        info "settings from the admin panel: ${names[*]}"
    fi
}

# Gives every setting that waits for the next start the value and source the
# server started with, from the state file write_settings_state wrote. One
# that took its default is left unset, so load_settings gives it the same
# default rather than reading it as set, and a secret keeps the value it has,
# since the state records only whether it is set.
keep_start_settings() {
    local file=$1 name when source value
    while IFS=$'\t' read -r name when source value; do
        is_panel_setting "$name" || die "$file names an unknown setting '$name'"
        [[ $when == start ]] || continue
        if [[ $source == default ]]; then
            unset "$name"
        elif [[ " $SECRET_SETTINGS " != *" $name "* ]]; then
            printf -v "$name" '%s' "$value"
        fi
        if [[ $source == panel ]]; then
            PANEL_SET[$name]=1
        else
            unset "PANEL_SET[$name]"
        fi
    done <"$file"
}

# Notes in OIDC_BUILT whether this image's ocserv, whose --version output is
# $1, was built with single sign-on, and stops the start when OIDC_ISSUER
# is set without it.
check_oidc_build() {
    if [[ $1 == *"Compiled with: "*oidc_auth* ]]; then
        OIDC_BUILT=true
    else
        OIDC_BUILT=false
        [[ -z ${OIDC_ISSUER:-} ]] ||
            die "OIDC_ISSUER needs the image built with single sign-on, published with the -oidc tags; this image's ocserv was built without it"
    fi
}

# Normalizes a route given as CIDR or address/netmask to CIDR on stdout.
normalize_route() {
    local route=$1 prefix
    if is_ipv4_cidr "$route" || is_ipv6_cidr "$route"; then
        printf '%s\n' "$route"
    elif [[ $route == */*.*.*.* ]] && is_ipv4 "${route%%/*}" \
        && prefix=$(netmask_to_prefix "${route#*/}"); then
        printf '%s/%s\n' "${route%%/*}" "$prefix"
    else
        return 1
    fi
}

# Splits the comma-separated route variable into the named array of CIDRs.
load_route_list() {
    local var=$1
    local -n _routes=$2
    local raw normalized
    local -a items
    split_list items "${!var:-}"
    _routes=()
    for raw in "${items[@]}"; do
        normalized=$(normalize_route "$raw") || die "$var: '$raw' is not a route in CIDR or address/netmask form"
        _routes+=("$normalized")
    done
}

# Splits SIGN_IN_GROUPS on commas into SIGN_IN_GROUP_LIST, each entry a group
# name the password file can store, optionally followed straight away by the
# name the sign-in form shows, in brackets, and writes the list back to
# SIGN_IN_GROUPS in that form. ocserv writes each entry into a 128-byte
# buffer as <option value="group">label</option> and a newline, which leaves
# 100 bytes for the two names; a longer entry would be cut off and break the
# sign-in form for every user, so it stops the start.
load_sign_in_groups() {
    local LC_ALL=C
    local raw name label known bytes
    local -a items
    local re='^([^][]*)\[([^][]*)\]$'
    split_list items "${SIGN_IN_GROUPS:-}"
    SIGN_IN_GROUP_LIST=()
    for raw in "${items[@]}"; do
        if [[ $raw =~ $re ]]; then
            name=${BASH_REMATCH[1]}
            label=${BASH_REMATCH[2]}
            label=${label#"${label%%[![:space:]]*}"}
            label=${label%"${label##*[![:space:]]}"}
            [[ -n $label ]] || die "SIGN_IN_GROUPS: '$raw' has no name in its brackets"
            [[ $label != *'"'* && $label != *\\* ]] \
                || die "SIGN_IN_GROUPS: the name in '$raw' must not contain double quotes or backslashes"
        elif [[ $raw != *[][]* ]]; then
            name=$raw
            label=
        else
            die "SIGN_IN_GROUPS: '$raw' is not a group name followed by a name in brackets; commas separate the groups"
        fi
        name=${name%"${name##*[![:space:]]}"}
        [[ $name =~ ^[A-Za-z0-9._@+][A-Za-z0-9._@+-]{0,63}$ ]] \
            || die "SIGN_IN_GROUPS: '$name' is not a group name: 1 to 64 letters, digits, dots, underscores, at signs, plus signs and hyphens, not starting with a hyphen"
        for known in "${SIGN_IN_GROUP_LIST[@]}"; do
            [[ ${known%%\[*} != "$name" ]] || die "SIGN_IN_GROUPS names the group '$name' twice"
        done
        if [[ -n $label ]]; then
            bytes=$((${#name} + ${#label}))
        else
            bytes=$((${#name} * 2))
        fi
        ((bytes <= 100)) \
            || die "SIGN_IN_GROUPS: '$raw' is too long for ocserv's sign-in form: a group's name and the name users see may take 100 bytes together, a group shown by its own name counting it twice, and these take $bytes"
        if [[ -n $label ]]; then
            SIGN_IN_GROUP_LIST+=("${name}[$label]")
        else
            SIGN_IN_GROUP_LIST+=("$name")
        fi
    done
    local IFS=,
    SIGN_IN_GROUPS="${SIGN_IN_GROUP_LIST[*]}"
}

# client_ca_cert <dir> and client_ca_key <dir> print the client CA's
# certificate and key: CLIENT_CA_CERT and CLIENT_CA_KEY when the admin names
# their own, else the pair the image makes in <dir>.
client_ca_cert() { printf '%s\n' "${CLIENT_CA_CERT:-$1/client-ca.pem}"; }
client_ca_key() { printf '%s\n' "${CLIENT_CA_KEY:-$1/client-ca-key.pem}"; }

# client_ca_trust <dir> prints the file ocserv.conf's ca-cert names:
# CLIENT_CA_CERT when the admin names their own CA, else the bundle of the
# image's CA and any CA that replaces it, in <dir>.
client_ca_trust() { printf '%s\n' "${CLIENT_CA_CERT:-$1/client-ca-bundle.pem}"; }

# lacks_aes <file>: whether the processor has no instructions for AES, by the
# features the kernel lists in <file>, /proc/cpuinfo. False when it lists none.
lacks_aes() {
    local line
    while read -r line; do
        case $line in
            flags*:* | Features*:*)
                [[ " $line " != *" aes "* ]]
                return
                ;;
        esac
    done <"$1"
    return 1
}

# The file in CONFIG_DIR that keeps the camouflage secret the image made.
# Every server of a cluster shares it, so each uses its primary's secret.
readonly CAMOUFLAGE_FILE=camouflage-secret

# The directory in CONFIG_DIR where ocserv saves its open sessions.
readonly SESSIONS_DIR=sessions

# Sets CAMOUFLAGE_ENABLED and CAMOUFLAGE_SECRET. CAMOUFLAGE_SECRET from
# the environment turns camouflage on with that secret, and
# CAMOUFLAGE_ENABLED=false turns it off. Otherwise the secret kept in
# CONFIG_DIR turns it on. Without that file, camouflage is on when
# CAMOUFLAGE_ENABLED=true, or when CONFIG_WAS_EMPTY=true, which the
# entrypoint sets for a start that found CONFIG_DIR empty; CAMOUFLAGE_SECRET
# then stays empty until make_camouflage_secret makes one. Reads the file and
# never writes it.
load_camouflage() {
    local file=$CONFIG_DIR/$CAMOUFLAGE_FILE asked=${CAMOUFLAGE_ENABLED:-}
    if [[ -n $asked ]]; then
        set_bool CAMOUFLAGE_ENABLED false
        asked=$CAMOUFLAGE_ENABLED
    fi
    if [[ -n ${CAMOUFLAGE_SECRET:-} ]]; then
        [[ $asked != false ]] ||
            die "CAMOUFLAGE_SECRET is set while CAMOUFLAGE_ENABLED=false; unset one of them"
        CAMOUFLAGE_ENABLED=true
    elif [[ $asked == false ]]; then
        CAMOUFLAGE_ENABLED=false
    elif [[ -f $file ]]; then
        CAMOUFLAGE_SECRET=$(<"$file")
        [[ $CAMOUFLAGE_SECRET =~ ^[A-Za-z0-9._~-]+$ ]] ||
            die "$file must contain only the camouflage secret: letters, digits and . _ ~ -"
        CAMOUFLAGE_ENABLED=true
    elif [[ $asked == true || ${CONFIG_WAS_EMPTY:-false} == true ]]; then
        CAMOUFLAGE_ENABLED=true
    else
        CAMOUFLAGE_ENABLED=false
    fi
}

load_settings() {
    local var default item unit least most

    set_bool POWER_USER false
    set_bool PANEL_ENABLED false

    set_default LISTEN_PORT 4443
    require_port LISTEN_PORT
    # set_default has assigned LISTEN_PORT.
    # shellcheck disable=SC2153
    set_default UDP_PORT "$LISTEN_PORT"
    require_port UDP_PORT
    set_bool DTLS true
    if [[ -n ${LISTEN_HOST:-} ]]; then
        require_plain_text LISTEN_HOST
    fi

    set_default TUNNEL_MODE all
    TUNNEL_MODE=${TUNNEL_MODE,,}
    require_choice TUNNEL_MODE all split-include
    load_route_list TUNNEL_ROUTES TUNNEL_ROUTE_LIST
    load_route_list NO_ROUTES NO_ROUTE_LIST
    if [[ $TUNNEL_MODE == split-include && ${#TUNNEL_ROUTE_LIST[@]} -eq 0 ]]; then
        die "TUNNEL_MODE=split-include needs at least one route in TUNNEL_ROUTES"
    fi

    set_default VPN_NETWORK 192.168.255.0/24
    is_ipv4_cidr "$VPN_NETWORK" || die "VPN_NETWORK must be an IPv4 network in CIDR form (got '$VPN_NETWORK')"

    set_default IPV6 auto
    IPV6=${IPV6,,}
    if [[ $IPV6 != auto ]]; then
        set_bool IPV6 auto
    fi
    set_default VPN_IPV6_NETWORK fd3e:7a0c:5b19::/48
    is_ipv6_cidr "$VPN_IPV6_NETWORK" || die "VPN_IPV6_NETWORK must be an IPv6 network in CIDR form (got '$VPN_IPV6_NETWORK')"

    set_default DNS_SERVERS 9.9.9.9,1.1.1.1
    split_list DNS_LIST "$DNS_SERVERS"
    for item in "${DNS_LIST[@]}"; do
        is_ipv4 "$item" || is_ipv6 "$item" || die "DNS_SERVERS: '$item' is not an IP address"
    done
    split_list SPLIT_DNS_LIST "${SPLIT_DNS_DOMAINS:-}"
    for item in "${SPLIT_DNS_LIST[@]}"; do
        [[ $item =~ ^[A-Za-z0-9.-]+$ ]] || die "SPLIT_DNS_DOMAINS: '$item' is not a domain name"
    done
    if [[ -n ${DEFAULT_DOMAIN:-} && ! $DEFAULT_DOMAIN =~ ^[A-Za-z0-9.\ -]+$ ]]; then
        die "DEFAULT_DOMAIN must be one or more space-separated domain names"
    fi
    set_bool TUNNEL_ALL_DNS true

    set_default RESTRICT_TO_ROUTES auto
    RESTRICT_TO_ROUTES=${RESTRICT_TO_ROUTES,,}
    if [[ $RESTRICT_TO_ROUTES != auto ]]; then
        set_bool RESTRICT_TO_ROUTES auto
    fi
    # Set, CLIENT_TO_CLIENT keeps the firewall policy's isolation rule;
    # ocpanel site-sync reads CLIENT_TO_CLIENT_SET to tell it from the
    # default.
    CLIENT_TO_CLIENT_SET=false
    [[ -n ${CLIENT_TO_CLIENT:-} ]] && CLIENT_TO_CLIENT_SET=true
    set_bool CLIENT_TO_CLIENT false
    set_bool NAT true
    set_default FIREWALL_BACKEND auto
    FIREWALL_BACKEND=${FIREWALL_BACKEND,,}
    require_choice FIREWALL_BACKEND auto nftables iptables
    # Unset, the country rules are the admin panel's, which ocpanel reads.
    if [[ -n ${COUNTRY_RULE:-} ]]; then
        COUNTRY_RULE=${COUNTRY_RULE,,}
        require_choice COUNTRY_RULE off block allow
    fi
    local countries=${COUNTRIES:-}
    local -a codes
    read -ra codes <<<"${countries//,/ }"
    for item in "${codes[@]}"; do
        [[ $item =~ ^[A-Za-z]{2}$ ]] || die "COUNTRIES: '$item' is not a two-letter country code"
    done
    if [[ -n ${MAXMIND_ACCOUNT_ID:-} || -n ${MAXMIND_LICENSE_KEY:-} ]]; then
        [[ ${MAXMIND_ACCOUNT_ID:-} =~ ^[0-9]{1,12}$ ]] ||
            die "MAXMIND_ACCOUNT_ID must be a MaxMind account's number, set with MAXMIND_LICENSE_KEY"
        [[ ${MAXMIND_LICENSE_KEY:-} =~ ^[A-Za-z0-9_]{6,128}$ ]] ||
            die "MAXMIND_LICENSE_KEY must be a MaxMind license key of letters, digits and underscores, set with MAXMIND_ACCOUNT_ID"
    fi
    # The admin panel's CrowdSec bouncer: the LAPI's address and a bouncer
    # key, a machine login that reports the panel's automatic blocks, a CA
    # file under the config directory for a LAPI served over https with a
    # private CA, and the seconds between pulls. No message names the key or
    # the password.
    if [[ -n ${CROWDSEC_LAPI_URL:-} ]]; then
        local lapi='^https?://[^/[:space:]?#"\\][^[:space:]?#"\\]*$'
        [[ $CROWDSEC_LAPI_URL =~ $lapi ]] ||
            die "CROWDSEC_LAPI_URL must be http:// or https:// and a host, without spaces, quotes, a query or a fragment (got '$CROWDSEC_LAPI_URL')"
    fi
    [[ ${CROWDSEC_BOUNCER_KEY:-} != *[[:space:]]* ]] || die "CROWDSEC_BOUNCER_KEY must not contain spaces"
    if [[ -n ${CROWDSEC_MACHINE_ID:-} && -z ${CROWDSEC_MACHINE_PASSWORD:-} ]]; then
        die "CROWDSEC_MACHINE_ID is set without CROWDSEC_MACHINE_PASSWORD"
    fi
    if [[ -z ${CROWDSEC_MACHINE_ID:-} && -n ${CROWDSEC_MACHINE_PASSWORD:-} ]]; then
        die "CROWDSEC_MACHINE_PASSWORD is set without CROWDSEC_MACHINE_ID"
    fi
    if [[ -n ${CROWDSEC_POLL_SECONDS:-} ]]; then
        require_uint CROWDSEC_POLL_SECONDS
        ((CROWDSEC_POLL_SECONDS >= 1)) ||
            die "CROWDSEC_POLL_SECONDS must be at least 1 (got '$CROWDSEC_POLL_SECONDS')"
    fi
    if [[ -n ${CROWDSEC_CA_FILE:-} ]]; then
        local crowdsec_config=${CONFIG_DIR:-/config}
        [[ $CROWDSEC_CA_FILE == "$crowdsec_config"/?* && $CROWDSEC_CA_FILE != *..* ]] ||
            die "CROWDSEC_CA_FILE must be the path of a file under $crowdsec_config (got '$CROWDSEC_CA_FILE')"
        [[ -f $CROWDSEC_CA_FILE && -r $CROWDSEC_CA_FILE ]] ||
            die "CROWDSEC_CA_FILE: $CROWDSEC_CA_FILE is not a file this container can read"
        [[ $(<"$CROWDSEC_CA_FILE") == *"-----BEGIN CERTIFICATE-----"* ]] ||
            die "CROWDSEC_CA_FILE: $CROWDSEC_CA_FILE contains no PEM certificate"
    fi
    # Unset, the mail server for email alerts is the one the admin panel
    # saved. No message here names the password.
    if [[ -n ${PANEL_SMTP_HOST:-} ]]; then
        [[ $PANEL_SMTP_HOST =~ ^[A-Za-z0-9.:-]+$ ]] ||
            die "PANEL_SMTP_HOST: '$PANEL_SMTP_HOST' is not a host name or IP address"
        set_default PANEL_SMTP_SECURITY starttls
        PANEL_SMTP_SECURITY=${PANEL_SMTP_SECURITY,,}
        require_choice PANEL_SMTP_SECURITY tls starttls plain
        if [[ -n ${PANEL_SMTP_PORT:-} ]]; then
            require_port PANEL_SMTP_PORT
        fi
        [[ ${PANEL_SMTP_FROM:-} =~ ^[^[:space:]@]+@[^[:space:]@]+$ ]] ||
            die "PANEL_SMTP_FROM must be the address alerts come from, such as alerts@example.com, since PANEL_SMTP_HOST is set"
        if [[ -n ${PANEL_SMTP_USER:-} || -n ${PANEL_SMTP_PASSWORD:-} ]]; then
            [[ -n ${PANEL_SMTP_USER:-} && -n ${PANEL_SMTP_PASSWORD:-} ]] ||
                die "PANEL_SMTP_USER and PANEL_SMTP_PASSWORD go together: set both or neither"
            [[ $PANEL_SMTP_SECURITY != plain ]] ||
                die "PANEL_SMTP_SECURITY=plain would send PANEL_SMTP_PASSWORD unencrypted. Use tls or starttls, or leave PANEL_SMTP_USER and PANEL_SMTP_PASSWORD unset for a relay that needs no sign-in"
        fi
    else
        for var in PANEL_SMTP_PORT PANEL_SMTP_SECURITY PANEL_SMTP_USER PANEL_SMTP_PASSWORD PANEL_SMTP_FROM; do
            [[ -z ${!var:-} ]] || die "$var is set without PANEL_SMTP_HOST"
        done
    fi
    # Unset, the location checks follow the admin panel's setting. The
    # panel's helper runs them, so turning them on here needs the panel.
    if [[ -n ${LOCATION_CHECKS:-} ]]; then
        set_bool LOCATION_CHECKS false
        if [[ $LOCATION_CHECKS == true && $PANEL_ENABLED != true ]]; then
            die "LOCATION_CHECKS=true needs the admin panel, which runs the checks: set PANEL_ENABLED=true"
        fi
    fi
    if [[ -n ${LOCATION_REFRESH_HOURS:-} ]]; then
        if [[ ! $LOCATION_REFRESH_HOURS =~ ^[0-9]{1,3}$ ]] ||
            ((10#$LOCATION_REFRESH_HOURS < 1 || 10#$LOCATION_REFRESH_HOURS > 168)); then
            die "LOCATION_REFRESH_HOURS must be a whole number of hours from 1 to 168 (got '$LOCATION_REFRESH_HOURS')"
        fi
    fi
    # The admin panel's helper looks VPN users' devices up in Microsoft Entra
    # ID with these. No message here names the client secret.
    for var in DEVICE_CHECK_CLOUD DEVICE_CHECK_TENANT DEVICE_CHECK_CLIENT_ID \
        DEVICE_CHECK_CLIENT_SECRET DEVICE_CHECK_MINUTES; do
        if [[ -n ${ENV_SETTINGS[$var]:-} && $PANEL_ENABLED != true ]]; then
            die "$var needs PANEL_ENABLED=true, since the admin panel's helper checks the devices"
        fi
    done
    set_default DEVICE_CHECK_CLOUD worldwide
    DEVICE_CHECK_CLOUD=${DEVICE_CHECK_CLOUD,,}
    require_choice DEVICE_CHECK_CLOUD worldwide us-gov-high us-gov-dod china
    if [[ -n ${DEVICE_CHECK_TENANT:-}${DEVICE_CHECK_CLIENT_ID:-}${DEVICE_CHECK_CLIENT_SECRET:-} ]]; then
        for var in DEVICE_CHECK_TENANT DEVICE_CHECK_CLIENT_ID DEVICE_CHECK_CLIENT_SECRET; do
            [[ -n ${!var:-} ]] ||
                die "$var is not set: the device check needs DEVICE_CHECK_TENANT, DEVICE_CHECK_CLIENT_ID and DEVICE_CHECK_CLIENT_SECRET together"
        done
        for var in DEVICE_CHECK_TENANT DEVICE_CHECK_CLIENT_ID; do
            [[ ${!var} =~ ^[A-Za-z0-9._:-]+$ ]] ||
                die "$var must be letters, digits, dots, underscores, colons and hyphens (got '${!var}')"
        done
        [[ $DEVICE_CHECK_CLIENT_SECRET != *[[:cntrl:]]* ]] ||
            die "DEVICE_CHECK_CLIENT_SECRET must not contain control characters"
    fi
    set_default DEVICE_CHECK_MINUTES 5
    if [[ ! $DEVICE_CHECK_MINUTES =~ ^[0-9]{1,4}$ ]] ||
        ((10#$DEVICE_CHECK_MINUTES < 1 || 10#$DEVICE_CHECK_MINUTES > 1440)); then
        die "DEVICE_CHECK_MINUTES must be a whole number of minutes from 1 to 1440 (got '$DEVICE_CHECK_MINUTES')"
    fi
    # The admin panel's helper looks up the domain names in the firewall's
    # rules every so many minutes, and keeps at most so many addresses of
    # them.
    for var in DOMAIN_LOOKUP_MINUTES DOMAIN_MAX_ADDRESSES; do
        if [[ -n ${ENV_SETTINGS[$var]:-} && $PANEL_ENABLED != true ]]; then
            die "$var needs PANEL_ENABLED=true, since the admin panel's helper looks up the names"
        fi
    done
    set_default DOMAIN_LOOKUP_MINUTES 1
    if [[ ! $DOMAIN_LOOKUP_MINUTES =~ ^[0-9]{1,2}$ ]] ||
        ((10#$DOMAIN_LOOKUP_MINUTES < 1 || 10#$DOMAIN_LOOKUP_MINUTES > 30)); then
        die "DOMAIN_LOOKUP_MINUTES must be a whole number of minutes from 1 to 30 (got '$DOMAIN_LOOKUP_MINUTES')"
    fi
    set_default DOMAIN_MAX_ADDRESSES 250000
    if [[ ! $DOMAIN_MAX_ADDRESSES =~ ^[0-9]{1,7}$ ]] ||
        ((10#$DOMAIN_MAX_ADDRESSES < 1000 || 10#$DOMAIN_MAX_ADDRESSES > 1000000)); then
        die "DOMAIN_MAX_ADDRESSES must be a whole number from 1000 to 1000000 (got '$DOMAIN_MAX_ADDRESSES')"
    fi
    # The admin panel's helper keeps a dynamic DNS name on this server's
    # public addresses at Cloudflare or DuckDNS with these, and ocpanel
    # checks them together; DDNS_TOKEN_FILE, which only the environment
    # sets, names a file with the token. No message here names the token.
    if [[ -n ${ENV_SETTINGS[DDNS_PROVIDER]:-}${ENV_SETTINGS[DDNS_NAME]:-}${ENV_SETTINGS[DDNS_TOKEN]:-}${ENV_SETTINGS[DDNS_ZONE_ID]:-}${DDNS_TOKEN_FILE:-} &&
        $PANEL_ENABLED != true ]]; then
        die "the DDNS_ settings need PANEL_ENABLED=true, since the admin panel's helper updates the name"
    fi
    if [[ -n ${DDNS_PROVIDER:-}${DDNS_NAME:-}${DDNS_TOKEN:-}${DDNS_TOKEN_FILE:-}${DDNS_ZONE_ID:-} ]]; then
        [[ -n ${DDNS_PROVIDER:-} ]] ||
            die "DDNS_PROVIDER must be cloudflare or duckdns, since another DDNS_ setting is set"
        DDNS_PROVIDER=${DDNS_PROVIDER,,}
        require_choice DDNS_PROVIDER cloudflare duckdns
        if [[ ! ${DDNS_NAME:-} =~ ^[A-Za-z0-9.-]+$ ]] || is_ipv4 "$DDNS_NAME"; then
            die "DDNS_NAME must be the host name to keep current, such as vpn.example.com, since DDNS_PROVIDER is set"
        fi
        [[ -z ${DDNS_TOKEN:-} || -z ${DDNS_TOKEN_FILE:-} ]] ||
            die "DDNS_TOKEN and DDNS_TOKEN_FILE are both set; set one"
        [[ -n ${DDNS_TOKEN:-}${DDNS_TOKEN_FILE:-} ]] ||
            die "DDNS_TOKEN or DDNS_TOKEN_FILE must give the provider's token, since DDNS_PROVIDER is set"
        [[ ${DDNS_TOKEN:-} != *[[:space:]]* ]] || die "DDNS_TOKEN must not contain spaces"
        if [[ -n ${DDNS_TOKEN_FILE:-} ]]; then
            [[ -f $DDNS_TOKEN_FILE && -r $DDNS_TOKEN_FILE ]] ||
                die "DDNS_TOKEN_FILE: $DDNS_TOKEN_FILE is not a file this container can read"
        fi
        if [[ -n ${DDNS_ZONE_ID:-} ]]; then
            [[ $DDNS_PROVIDER == cloudflare ]] || die "DDNS_ZONE_ID is for Cloudflare, not DuckDNS"
            [[ $DDNS_ZONE_ID =~ ^[0-9A-Fa-f]{1,32}$ ]] ||
                die "DDNS_ZONE_ID must be a Cloudflare zone ID of up to 32 hex digits"
        fi
    fi
    # The admin panel's helper keeps the servers of a cluster in step, so a
    # server in one needs the panel. ocpanel checks the name, the address,
    # the join settings and that neither port is the panel's, the portal's
    # or the VPN's; here each is checked as a port number.
    set_bool FAILOVER_ENABLED false
    if [[ $FAILOVER_ENABLED == true ]]; then
        [[ $PANEL_ENABLED == true ]] ||
            die "FAILOVER_ENABLED=true needs the admin panel, whose helper keeps the servers in step: set PANEL_ENABLED=true"
        set_default FAILOVER_PORT 8445
        require_port FAILOVER_PORT
        set_default FAILOVER_STATUS_PORT 8446
        require_port FAILOVER_STATUS_PORT
    else
        for var in FAILOVER_NAME FAILOVER_ADDRESS FAILOVER_PORT FAILOVER_STATUS_PORT \
            FAILOVER_PRIMARY FAILOVER_JOIN_TOKEN FAILOVER_PROMOTE_SECONDS \
            FAILOVER_FAILBACK_MINUTES FAILOVER_TOKEN_MINUTES FAILOVER_MAX_CONNECTIONS; do
            [[ -z ${!var:-} ]] || die "$var is set without FAILOVER_ENABLED=true"
        done
    fi

    set_bool CISCO_COMPAT true
    set_bool PROXY_PROTOCOL false
    set_bool DYNAMIC_DNS false
    set_bool SAVE_SESSIONS true
    set_bool PACKET_BURSTS true
    set_bool METRICS_PER_USER false
    set_bool IDS_ENABLED true
    # The admin panel's alerts about Suricata's detections read these: the
    # least severe priority that goes to the admins' alert channels, the rule
    # families kept off them, and the minutes after an alert in which its
    # repeats are counted into one message, 0 to send each alone.
    for var in IDS_ALERT_PRIORITY IDS_SKIP_FAMILIES IDS_GROUP_MINUTES; do
        if [[ -n ${ENV_SETTINGS[$var]:-} && $PANEL_ENABLED != true ]]; then
            die "$var needs PANEL_ENABLED=true, since the admin panel sends the alerts it filters"
        fi
    done
    set_default IDS_ALERT_PRIORITY 1
    require_choice IDS_ALERT_PRIORITY 1 2 3 4
    local family
    local -a families=()
    [[ -z ${IDS_SKIP_FAMILIES:-} ]] || IFS=, read -ra families <<<"$IDS_SKIP_FAMILIES"
    for family in "${families[@]}"; do
        [[ $family =~ ^[[:space:]]*([A-Za-z0-9_]+[[:space:]]+[A-Za-z0-9_]+)?[[:space:]]*$ ]] ||
            die "IDS_SKIP_FAMILIES must be rule families separated by commas, each the first two words of its rules' messages, as ET INFO (got '$family')"
    done
    set_default IDS_GROUP_MINUTES 10
    # Two numbers of 20 digits are compared as text, because they are too
    # large for bash's arithmetic.
    # shellcheck disable=SC2071
    if [[ ! $IDS_GROUP_MINUTES =~ ^0*([0-9]{1,20})$ ]] ||
        { ((${#BASH_REMATCH[1]} == 20)) && [[ ${BASH_REMATCH[1]} > 18446744073709551615 ]]; }; then
        die "IDS_GROUP_MINUTES must be a whole number of minutes from 0 to 18446744073709551615 (got '$IDS_GROUP_MINUTES')"
    fi
    # The rule families that do more than alert: Suricata drops the packets
    # they match, and the admin panel can disconnect or lock the user who sent
    # one.
    families=()
    [[ -z ${IDS_ACTIONS:-} ]] || IFS=, read -ra families <<<"$IDS_ACTIONS"
    for family in "${families[@]}"; do
        [[ ${family,,} =~ ^[[:space:]]*([a-z0-9_]+[[:space:]]+[a-z0-9_]+[[:space:]]*=[[:space:]]*(block|disconnect|lock)[[:space:]]*)?$ ]] ||
            die "IDS_ACTIONS must be rule families separated by commas, each with block, disconnect or lock, as ET MALWARE=block (got '$family')"
        if [[ ${BASH_REMATCH[2]} == @(disconnect|lock) && -n ${ENV_SETTINGS[IDS_ACTIONS]:-} &&
            $PANEL_ENABLED != true ]]; then
            die "IDS_ACTIONS disconnects and locks users only with PANEL_ENABLED=true; without the admin panel a family can only block"
        fi
    done
    # What becomes of a packet Suricata cannot check while a family blocks.
    set_default IDS_UNCHECKED pass
    IDS_UNCHECKED=${IDS_UNCHECKED,,}
    [[ $IDS_UNCHECKED == @(pass|drop) ]] ||
        die "IDS_UNCHECKED must be pass or drop (got '$IDS_UNCHECKED')"
    # What becomes of one to or from the server itself while Suricata does not
    # run and the others are dropped.
    set_default IDS_UNCHECKED_SERVER pass
    IDS_UNCHECKED_SERVER=${IDS_UNCHECKED_SERVER,,}
    [[ $IDS_UNCHECKED_SERVER == @(pass|drop) ]] ||
        die "IDS_UNCHECKED_SERVER must be pass or drop (got '$IDS_UNCHECKED_SERVER')"
    # The admin panel's web process serves the plain metrics port, and ocpanel
    # checks the port and its networks when the panel starts. They are
    # exported so that ocpanel reads them, for the helper and for the
    # firewall's rules, also when the panel's settings file gave them.
    if [[ -n ${METRICS_PORT:-}${METRICS_NETWORKS:-} && $PANEL_ENABLED != true ]]; then
        die "METRICS_PORT and METRICS_NETWORKS need PANEL_ENABLED=true, since the admin panel serves the metrics"
    fi
    export METRICS_PORT METRICS_NETWORKS
    # The admin panel's backups and restores read these, and so do
    # `ocpanel backup` and `ocpanel restore`, from the record of what the
    # container runs with.
    set_default BACKUP_MAX_MB 256
    set_default BACKUP_UNPACKED_MAX_MB 1024
    set_default BACKUP_PASSPHRASE_MIN_LENGTH 16
    set_default BACKUP_WORK_FACTOR 18
    for var in BACKUP_MAX_MB BACKUP_UNPACKED_MAX_MB; do
        if [[ ! ${!var} =~ ^[0-9]{1,14}$ ]] || ((10#${!var} < 1 || 10#${!var} > 18446744073709)); then
            die "$var must be a whole number of MB from 1 to 18446744073709 (got '${!var}')"
        fi
    done
    if [[ ! $BACKUP_PASSPHRASE_MIN_LENGTH =~ ^[0-9]{1,3}$ ]] ||
        ((10#$BACKUP_PASSPHRASE_MIN_LENGTH < 8 || 10#$BACKUP_PASSPHRASE_MIN_LENGTH > 128)); then
        die "BACKUP_PASSPHRASE_MIN_LENGTH must be a whole number of characters from 8 to 128 (got '$BACKUP_PASSPHRASE_MIN_LENGTH')"
    fi
    require_choice BACKUP_WORK_FACTOR 15 16 17 18 19 20 21 22
    # The admin panel's attack protection reads these: what follows from many
    # failed sign-ins, on all accounts together and on one of them.
    set_default ATTACK_ACTION lockdown
    require_choice ATTACK_ACTION lockdown alert off
    set_default ATTACK_FAILED_SIGN_INS 50
    if [[ ! $ATTACK_FAILED_SIGN_INS =~ ^[0-9]{1,6}$ ]] ||
        ((10#$ATTACK_FAILED_SIGN_INS < 5 || 10#$ATTACK_FAILED_SIGN_INS > 100000)); then
        die "ATTACK_FAILED_SIGN_INS must be a whole number from 5 to 100000 (got '$ATTACK_FAILED_SIGN_INS')"
    fi
    set_default ATTACK_LOCKDOWN_MINUTES 15
    if [[ ! $ATTACK_LOCKDOWN_MINUTES =~ ^[0-9]{1,4}$ ]] || ((10#$ATTACK_LOCKDOWN_MINUTES > 1440)); then
        die "ATTACK_LOCKDOWN_MINUTES must be a whole number of minutes from 1 to 1440, or 0 for a lockdown that an admin ends (got '$ATTACK_LOCKDOWN_MINUTES')"
    fi
    set_default ATTACK_KNOWN_NETWORKS providers
    require_choice ATTACK_KNOWN_NETWORKS providers networks
    set_default ATTACK_ACCOUNT_FAILED_SIGN_INS 10
    if [[ ! $ATTACK_ACCOUNT_FAILED_SIGN_INS =~ ^[0-9]{1,4}$ ]] || ((10#$ATTACK_ACCOUNT_FAILED_SIGN_INS > 1000)); then
        die "ATTACK_ACCOUNT_FAILED_SIGN_INS must be a whole number from 1 to 1000, or 0 for no such lock (got '$ATTACK_ACCOUNT_FAILED_SIGN_INS')"
    fi
    set_default ATTACK_GUESSED_PASSWORD lock
    require_choice ATTACK_GUESSED_PASSWORD lock alert
    set_default ATTACK_RECORDING_DAYS 7
    set_default ATTACK_KNOWN_DAYS 180
    set_default ATTACK_LONGEST_LOCK_HOURS 24
    set_default ATTACK_LONGEST_BLOCK_DAYS 30
    for item in "ATTACK_RECORDING_DAYS days 3 90" "ATTACK_KNOWN_DAYS days 30 730" \
        "ATTACK_LONGEST_LOCK_HOURS hours 1 720" "ATTACK_LONGEST_BLOCK_DAYS days 1 365"; do
        read -r var unit least most <<<"$item"
        if [[ ! ${!var} =~ ^[0-9]{1,3}$ ]] || ((10#${!var} < least || 10#${!var} > most)); then
            die "$var must be a whole number of $unit from $least to $most (got '${!var}')"
        fi
    done
    set_bool ATTACK_LOCKS_DOUBLE true
    set_bool ATTACK_SIGNALS true
    # The admin panel counts users' traffic against their allowances by
    # these.
    set_default QUOTA_PERIODS calendar
    require_choice QUOTA_PERIODS calendar rolling
    set_default QUOTA_COUNTS both
    require_choice QUOTA_COUNTS both download upload
    set_default QUOTA_WARN_PERCENT 80
    if [[ ! $QUOTA_WARN_PERCENT =~ ^[0-9]{1,2}$ ]] ||
        ((10#$QUOTA_WARN_PERCENT < 50 || 10#$QUOTA_WARN_PERCENT > 99)); then
        die "QUOTA_WARN_PERCENT must be a whole number from 50 to 99 (got '$QUOTA_WARN_PERCENT')"
    fi
    # The admin panel's onboarding by email reads these: how long a setup
    # link works, and whether the onboarding kit may be emailed while the
    # user portal is off.
    set_default ONBOARDING_LINK_HOURS 72
    if [[ ! $ONBOARDING_LINK_HOURS =~ ^[0-9]{1,3}$ ]] ||
        ((10#$ONBOARDING_LINK_HOURS < 1 || 10#$ONBOARDING_LINK_HOURS > 168)); then
        die "ONBOARDING_LINK_HOURS must be a whole number of hours from 1 to 168 (got '$ONBOARDING_LINK_HOURS')"
    fi
    set_bool ONBOARDING_EMAIL_KIT false
    # The admin panel's Google Workspace pull reads this: the minutes
    # between pulls of each pulled identity provider's mapped groups.
    set_default GOOGLE_PULL_MINUTES 15
    if [[ ! $GOOGLE_PULL_MINUTES =~ ^[0-9]{1,18}$ ]] || ((10#$GOOGLE_PULL_MINUTES < 1)); then
        die "GOOGLE_PULL_MINUTES must be a whole number of minutes from 1 up (got '$GOOGLE_PULL_MINUTES')"
    fi
    # The user portal reads this: whether an open terminal, desktop or file
    # page keeps the portal session alive while the user gives no input.
    set_bool PORTAL_CONNECTIONS_KEEP_ALIVE false
    # The user portal's file pages read this: the megabytes of the largest
    # file a user can upload, 0 for no limit.
    set_default PORTAL_UPLOAD_MAX_MB 1024
    if [[ ! $PORTAL_UPLOAD_MAX_MB =~ ^[0-9]{1,18}$ ]]; then
        die "PORTAL_UPLOAD_MAX_MB must be a whole number of megabytes, or 0 for no limit (got '$PORTAL_UPLOAD_MAX_MB')"
    fi
    # The user portal's single sign-on reads this: how many days its
    # signing key signs before a new one replaces it.
    set_default OIDC_KEY_ROTATION_DAYS 90
    if [[ ! $OIDC_KEY_ROTATION_DAYS =~ ^[0-9]{1,3}$ ]] ||
        ((10#$OIDC_KEY_ROTATION_DAYS < 7 || 10#$OIDC_KEY_ROTATION_DAYS > 365)); then
        die "OIDC_KEY_ROTATION_DAYS must be a whole number of days from 7 to 365 (got '$OIDC_KEY_ROTATION_DAYS')"
    fi
    # The user portal's Apps page reads these: the view it opens in, and
    # whether each view is offered beside that one.
    set_default PORTAL_APPS_VIEW icons
    if [[ ! $PORTAL_APPS_VIEW =~ ^(icons|list|details|panels)$ ]]; then
        die "PORTAL_APPS_VIEW must be icons, list, details or panels (got '$PORTAL_APPS_VIEW')"
    fi
    set_bool PORTAL_APPS_ICONS true
    set_bool PORTAL_APPS_LIST true
    set_bool PORTAL_APPS_DETAILS true
    set_bool PORTAL_APPS_PANELS true
    # Web apps without a host name of their own open under this domain when it
    # is set, such as wiki.apps.example.com for the app wiki.
    local label='[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
    if [[ -n ${PORTAL_APPS_DOMAIN:-} ]] &&
        { ((${#PORTAL_APPS_DOMAIN} > 253)) || [[ ${PORTAL_APPS_DOMAIN##*.} =~ ^[0-9]+$ ]] ||
            [[ ! $PORTAL_APPS_DOMAIN =~ ^$label(\.$label)*$ ]]; }; then
        die "PORTAL_APPS_DOMAIN must be a domain, such as apps.example.com (got '$PORTAL_APPS_DOMAIN')"
    fi
    set_bool SECURITY_HEADERS true
    # FIPS_MODE puts the image's GnuTLS, in ocserv, occtl and certtool, in
    # strict FIPS mode with FIPS_TLS_PRIORITIES. Off, GnuTLS stays out of FIPS
    # mode even on a host whose kernel runs in FIPS mode. ocpanel gets it as
    # PANEL_FIPS_MODE, true or false, and uses only FIPS-approved algorithms
    # for TLS while it is true. FIPS_MODE itself is not exported: the panel's
    # helper reads a panel setting it finds in its environment as set by the
    # environment.
    set_bool FIPS_MODE false
    export PANEL_FIPS_MODE=$FIPS_MODE
    if [[ $FIPS_MODE == true ]]; then
        [[ -z ${TLS_PRIORITIES:-} ]] ||
            die "FIPS_MODE=true sets the TLS priorities itself; leave TLS_PRIORITIES unset"
        TLS_PRIORITIES=$FIPS_TLS_PRIORITIES
        export GNUTLS_FORCE_FIPS_MODE=1
    else
        export GNUTLS_FORCE_FIPS_MODE=0
    fi
    if [[ -z ${TLS_PRIORITIES:-} ]] && lacks_aes /proc/cpuinfo; then
        TLS_PRIORITIES=$DEFAULT_TLS_PRIORITIES$CHACHA20_FIRST
    fi
    set_default TLS_PRIORITIES "$DEFAULT_TLS_PRIORITIES"
    require_plain_text TLS_PRIORITIES

    if [[ -n ${CAMOUFLAGE_SECRET:-} && ! $CAMOUFLAGE_SECRET =~ ^[A-Za-z0-9._~-]+$ ]]; then
        die "CAMOUFLAGE_SECRET may only contain letters, digits and . _ ~ -"
    fi
    for var in CAMOUFLAGE_REALM BANNER PRE_LOGIN_BANNER; do
        if [[ -n ${!var:-} ]]; then
            require_plain_text "$var"
        fi
    done
    local pac_url='^https?://[^[:space:]"\\]+$'
    if [[ -n ${PROXY_PAC_URL:-} && ! $PROXY_PAC_URL =~ $pac_url ]]; then
        die "PROXY_PAC_URL must be an http:// or https:// address without spaces, double quotes or backslashes (got '$PROXY_PAC_URL')"
    fi

    while read -r var _ default; do
        [[ -n $var ]] || continue
        if [[ $default != - ]]; then
            set_default "$var" "$default"
        fi
        if [[ -n ${!var:-} ]]; then
            require_uint "$var"
        fi
    done <<<"$NUMERIC_OPTIONS"

    set_default CONFIG_DIR /config
    set_default RUNTIME_DIR /run/ocserv
    set_default EXTRA_CONFIG "$CONFIG_DIR/ocserv-extra.conf"
    set_default PASSWD_FILE "$CONFIG_DIR/ocpasswd"
    set_default OTP_FILE "$CONFIG_DIR/users.oath"
    set_default SERVER_CERT "$CONFIG_DIR/certs/server-cert.pem"
    set_default SERVER_KEY "$CONFIG_DIR/certs/server-key.pem"
    for var in CONFIG_DIR RUNTIME_DIR EXTRA_CONFIG PASSWD_FILE OTP_FILE SERVER_CERT SERVER_KEY; do
        [[ ${!var} == /* ]] || die "$var must be an absolute path (got '${!var}')"
        require_plain_text "$var"
    done
    load_camouflage

    set_default AUTH_MODE password
    AUTH_MODE=${AUTH_MODE,,}
    require_choice AUTH_MODE password certificate both either
    load_sign_in_groups
    set_bool GROUP_BY_URL false
    # A RADIUS server checks the passwords in place of the password file,
    # since ocserv combines no two password methods, and takes accounting
    # records. No message here names the secret.
    if [[ -n ${RADIUS_SERVER:-} ]]; then
        local radius_port=
        if [[ $RADIUS_SERVER =~ ^([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(:([0-9]{1,5}))?$ ]]; then
            radius_port=${BASH_REMATCH[3]}
        else
            die "RADIUS_SERVER: '$RADIUS_SERVER' is not a host name or address with an optional port, such as radius.example.com:1812"
        fi
        if [[ -n $radius_port ]] && ((10#$radius_port < 1 || 10#$radius_port > 65535)); then
            die "RADIUS_SERVER: the port in '$RADIUS_SERVER' must be from 1 to 65535"
        fi
        [[ -n ${RADIUS_SECRET:-} ]] ||
            die "RADIUS_SECRET must be the RADIUS server's shared secret, since RADIUS_SERVER is set"
        [[ $RADIUS_SECRET =~ ^[[:graph:]]+$ ]] ||
            die "RADIUS_SECRET must not contain spaces, tabs or line breaks"
        set_bool RADIUS_SIGN_IN true
        set_bool RADIUS_ACCOUNTING true
        if [[ $RADIUS_SIGN_IN == true && $AUTH_MODE == certificate ]]; then
            die "RADIUS_SIGN_IN=true checks passwords, which AUTH_MODE=certificate does not ask for: set AUTH_MODE to password, both or either, or RADIUS_SIGN_IN=false"
        fi
        if [[ -n ${RADIUS_NAS_IDENTIFIER:-} && ! $RADIUS_NAS_IDENTIFIER =~ ^[A-Za-z0-9._:-]+$ ]]; then
            die "RADIUS_NAS_IDENTIFIER: '$RADIUS_NAS_IDENTIFIER' must be letters, digits, dots, underscores, colons and hyphens"
        fi
        # radcli waits RADIUS_TIMEOUT seconds for each reply and sends a
        # request RADIUS_RETRIES more times before it stops.
        set_default RADIUS_TIMEOUT 10
        set_default RADIUS_RETRIES 3
        require_uint RADIUS_TIMEOUT
        require_uint RADIUS_RETRIES
        ((10#$RADIUS_TIMEOUT > 0)) || die "RADIUS_TIMEOUT must be at least 1 second"
    else
        for var in RADIUS_SECRET RADIUS_SIGN_IN RADIUS_ACCOUNTING RADIUS_NAS_IDENTIFIER \
            RADIUS_TIMEOUT RADIUS_RETRIES; do
            [[ -z ${!var:-} ]] || die "$var is set without RADIUS_SERVER"
        done
        # The defaults a server would take, which the Settings page shows;
        # nothing uses them without a server.
        set_bool RADIUS_SIGN_IN true
        set_bool RADIUS_ACCOUNTING true
        set_default RADIUS_TIMEOUT 10
        set_default RADIUS_RETRIES 3
    fi
    # OIDC_ISSUER adds a browser login beside the password: clients that
    # support single sign-on log in at the provider. ocpanel checks the values
    # as it writes ocserv's configuration for them.
    # OIDC_CA_FILE names a certificate file under the config directory with
    # the CA of a provider whose certificate no public CA signs, and
    # OIDC_UNREACHABLE what the start does when the provider does not respond:
    # passwords, wait or stop.
    if [[ -z ${OIDC_ISSUER:-} ]]; then
        for var in OIDC_CLIENT_ID OIDC_CLIENT_SECRET OIDC_REDIRECT_URI OIDC_USER_CLAIM \
            OIDC_GROUPS_CLAIM OIDC_CA_FILE OIDC_UNREACHABLE; do
            [[ -z ${!var:-} ]] || die "$var is set without OIDC_ISSUER"
        done
        # The default a provider would take, which the Settings page shows.
        set_default OIDC_UNREACHABLE passwords
    else
        set_default OIDC_UNREACHABLE passwords
        OIDC_UNREACHABLE=${OIDC_UNREACHABLE,,}
        require_choice OIDC_UNREACHABLE passwords wait stop
        if [[ -n ${OIDC_CA_FILE:-} ]]; then
            local config=${CONFIG_DIR:-/config}
            [[ $OIDC_CA_FILE == "$config"/?* && $OIDC_CA_FILE != *..* ]] ||
                die "OIDC_CA_FILE must be the path of a file under $config (got '$OIDC_CA_FILE')"
            [[ -f $OIDC_CA_FILE && -r $OIDC_CA_FILE ]] ||
                die "OIDC_CA_FILE: $OIDC_CA_FILE is not a file this container can read"
            [[ $(<"$OIDC_CA_FILE") == *"-----BEGIN CERTIFICATE-----"* ]] ||
                die "OIDC_CA_FILE: $OIDC_CA_FILE contains no PEM certificate"
        fi
    fi

    set_default CERT_KEY_TYPE p384
    CERT_KEY_TYPE=${CERT_KEY_TYPE,,}
    require_choice CERT_KEY_TYPE p384 p521 rsa3072 rsa4096 mldsa44 mldsa65 mldsa87 p256 ecdsa rsa
    if [[ $FIPS_MODE == true && ! $CERT_KEY_TYPE =~ ^(p384|p256|ecdsa)$ ]]; then
        die "FIPS_MODE=true needs CERT_KEY_TYPE p384 or p256 (got '$CERT_KEY_TYPE')"
    fi
    # Whoever connects sees the certificate's names, with camouflage on too,
    # so by default they are the server's name alone.
    set_default SRV_CN vpn.example.com
    set_default SRV_ORG ""
    set_default SRV_DAYS 397
    set_default CA_CN "$SRV_CN CA"
    set_default CA_ORG ""
    set_default CA_DAYS 3650
    for var in CA_CN CA_ORG SRV_CN SRV_ORG; do
        require_plain_text "$var"
    done
    require_uint CA_DAYS
    require_uint SRV_DAYS
    if [[ -n ${CLIENT_CA_CERT:-}${CLIENT_CA_KEY:-} ]]; then
        [[ -n ${CLIENT_CA_CERT:-} && -n ${CLIENT_CA_KEY:-} ]] ||
            die "set CLIENT_CA_CERT and CLIENT_CA_KEY together, or neither"
        [[ -f $CLIENT_CA_CERT && -r $CLIENT_CA_CERT && -f $CLIENT_CA_KEY && -r $CLIENT_CA_KEY ]] ||
            die "CLIENT_CA_CERT ($CLIENT_CA_CERT) and CLIENT_CA_KEY ($CLIENT_CA_KEY) must both be readable files"
    fi
    split_list SRV_SAN_LIST "${SRV_SAN:-}"
    for item in "${SRV_SAN_LIST[@]}"; do
        [[ $item =~ ^[A-Za-z0-9.:*-]+$ ]] || die "SRV_SAN: '$item' is not a host name or IP address"
    done

    if [[ -n ${PUID:-} || -n ${PGID:-} ]]; then
        set_default PUID 0
        set_default PGID 0
        require_uint PUID
        require_uint PGID
    fi
}
