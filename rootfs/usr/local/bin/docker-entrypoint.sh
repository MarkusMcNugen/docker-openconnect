#!/bin/bash
# Prepares the container and starts ocserv in the foreground. With arguments
# that do not start with "ocserv", runs them instead, for a debugging shell.
set -Eeuo pipefail

readonly LIB_DIR=/usr/local/lib/ocserv-docker
# shellcheck source=SCRIPTDIR/../lib/ocserv-docker/common.sh
source "$LIB_DIR/common.sh"
# shellcheck source=SCRIPTDIR/../lib/ocserv-docker/settings.sh
source "$LIB_DIR/settings.sh"
# shellcheck source=SCRIPTDIR/../lib/ocserv-docker/legacy.sh
source "$LIB_DIR/legacy.sh"
# shellcheck source=SCRIPTDIR/../lib/ocserv-docker/certs.sh
source "$LIB_DIR/certs.sh"
# shellcheck source=SCRIPTDIR/../lib/ocserv-docker/config.sh
source "$LIB_DIR/config.sh"
# shellcheck source=SCRIPTDIR/../lib/ocserv-docker/system.sh
source "$LIB_DIR/system.sh"
# shellcheck source=SCRIPTDIR/../lib/ocserv-docker/firewall.sh
source "$LIB_DIR/firewall.sh"
# shellcheck source=SCRIPTDIR/../lib/ocserv-docker/ids.sh
source "$LIB_DIR/ids.sh"

# Prints the server key's pin-sha256 value, which clients use to trust the
# server, or nothing when certtool reports none.
server_key_pin() {
    local line next=false
    while IFS= read -r line; do
        if $next; then
            line=${line//[[:space:]]/}
            [[ $line == pin-sha256:* ]] && printf '%s\n' "$line"
            return 0
        fi
        [[ $line == *"Public Key PIN:"* ]] && next=true
    done < <(certtool --certificate-info --infile "$SERVER_CERT" 2>/dev/null)
    return 0
}

log_summary() {
    local conf=$1 ipv6=off isolation="as the firewall policy says" camouflage=off udp="" version="" pin
    [[ $IPV6_ENABLED == true ]] && ipv6="on ($VPN_IPV6_NETWORK)"
    if [[ ${CLIENT_TO_CLIENT_SET:-false} == true ]]; then
        isolation=on
        [[ $CLIENT_TO_CLIENT == true ]] && isolation=off
    fi
    [[ -n ${CAMOUFLAGE_SECRET:-} ]] && camouflage=on
    [[ $DTLS == true ]] && udp=" and UDP $UDP_PORT"
    read -r version < <(ocserv --version 2>&1)
    info "$version"
    info "configuration: $conf"
    if [[ $POWER_USER == true || $LEGACY_CONFIG == true ]]; then
        info "the configuration file is used as it stands; only the firewall and certificate settings apply"
    else
        info "listening on TCP $LISTEN_PORT$udp"
        info "tunnel: $TUNNEL_MODE, IPv4 $CONF_V4_NET, IPv6 $ipv6, DNS ${DNS_SERVERS}"
        info "limits: $MAX_CLIENTS clients, $MAX_SAME_CLIENTS sessions per user; Cisco compatibility $CISCO_COMPAT; camouflage $camouflage"
    fi
    info "firewall: $FW_BACKEND, NAT $NAT, client isolation $isolation, route restriction $RESTRICT_ENABLED"
    pin=$(server_key_pin)
    if [[ -n $pin ]]; then
        info "server key pin for clients: $pin"
    fi
}

OCSERV_PID=""
PANEL_PID=""
RELAY_PID=""
DAILY_TIMER_PID=""
SURICATA_PID=""
IDS_RULES_PID=""
IDS_LOG_PID=""
IDS_DELAY=1
STOPPING=false

# Sends TERM to the supervised processes that are still running.
stop_children() {
    local pid
    for pid in "$OCSERV_PID" "$PANEL_PID" "$SURICATA_PID" "$IDS_RULES_PID" "$IDS_LOG_PID"; do
        if [[ -n $pid ]] && kill -0 "$pid" 2>/dev/null; then
            kill -TERM "$pid"
        fi
    done
}

# Starts Suricata as its own account, keeping only NET_ADMIN, which NFLOG
# needs, and records its process ID where `ocpanel ids-rules` reads it to have
# Suricata load new rules.
start_suricata() {
    setpriv --reuid="$IDS_ACCOUNT" --regid="$IDS_ACCOUNT" --clear-groups \
        --inh-caps=+net_admin --ambient-caps=+net_admin \
        suricata -c "$IDS_RUNTIME_DIR/suricata.yaml" --nflog &
    SURICATA_PID=$!
    printf '%s\n' "$SURICATA_PID" >"$IDS_RUNTIME_DIR/suricata.pid"
}

# Starts the IDS's processes when it is on: Suricata; `ocpanel ids-rules`,
# which downloads ET Open's rules now and every day, or every hour after a
# failure, and has Suricata load each new set; and, without the admin panel,
# `ocpanel ids-log`, which writes each of Suricata's alerts to the container
# log.
start_ids() {
    [[ $IDS_ENABLED == true ]] || return 0
    if [[ $PANEL_ENABLED != true ]]; then
        ocpanel ids-log &
        IDS_LOG_PID=$!
    fi
    start_suricata
    ocpanel ids-rules "$SURICATA_VERSION" &
    IDS_RULES_PID=$!
}

# Waits before the IDS process `name`, which ended with `status`, starts
# again: a delay that doubles up to a minute, as for the panel's helper.
# Fails when the container is stopping, before or after the delay, and then
# it does not start again.
ids_restart_wait() {
    local name=$1 status=$2
    [[ $STOPPING == false ]] || return 1
    warn "ids: $name exited with status $status; starting it again in ${IDS_DELAY} s"
    sleep "$IDS_DELAY"
    IDS_DELAY=$((IDS_DELAY < 32 ? IDS_DELAY * 2 : 60))
    [[ $STOPPING == false ]]
}

# Waits for the IDS's processes once stop_children has ended them. TERM ends
# the ocpanel ones with status 143, which is not reported.
wait_ids() {
    local pid status
    for pid in "$SURICATA_PID" "$IDS_RULES_PID" "$IDS_LOG_PID"; do
        [[ -n $pid ]] || continue
        status=0
        wait "$pid" || status=$?
        ((status == 0 || status == 143)) || warn "ids: process $pid stopped with status $status"
    done
}

# The container is stopping: ocserv and the helper get TERM, and the helper is
# not started again while ocserv finishes, which with SERVER_DRAIN_MS set
# takes that long with its ports closed.
stop_requested() {
    STOPPING=true
    stop_children
}

# Starts the day-long wait after which renew_daily runs, when the container
# keeps the client CA, whose revocation list GnuTLS refuses once its
# next-update date passes, or a server or panel certificate it issued itself
# and renews before it expires.
start_daily_timer() {
    DAILY_TIMER_PID=""
    [[ -f $CONFIG_DIR/certs/client-ca.pem || -f $CONFIG_DIR/certs/.generated ||
        -f $CONFIG_DIR/panel/tls/.generated ]] || return 0
    sleep 86400 &
    DAILY_TIMER_PID=$!
}

# Acts on each supervised process that ends. ocserv ending ends the container
# with its status, as it does unsupervised, and so does the panel's log relay
# ending, since ocserv must not run without its log. The panel's helper
# ending is started again after a delay that doubles up to a minute, and the
# VPN is not touched, unless the container is stopping. The day-long timer
# ending runs renew_daily, which reports each failure, while the revocation
# list and the certificates in place stay valid until their own dates. The
# IDS's processes are started again as the helper is, each on its own,
# with the VPN untouched.
supervise() {
    local status delay=1
    local -a pids
    trap stop_requested TERM INT
    while true; do
        pids=("$OCSERV_PID")
        [[ -n $RELAY_PID ]] && pids+=("$RELAY_PID")
        [[ -n $PANEL_PID ]] && pids+=("$PANEL_PID")
        [[ -n $DAILY_TIMER_PID ]] && pids+=("$DAILY_TIMER_PID")
        [[ -n $SURICATA_PID ]] && pids+=("$SURICATA_PID")
        [[ -n $IDS_RULES_PID ]] && pids+=("$IDS_RULES_PID")
        [[ -n $IDS_LOG_PID ]] && pids+=("$IDS_LOG_PID")
        status=0
        wait -n "${pids[@]}" || status=$?
        if ! kill -0 "$OCSERV_PID" 2>/dev/null; then
            status=0
            wait "$OCSERV_PID" || status=$?
            stop_children
            if [[ -n $PANEL_PID ]]; then
                wait "$PANEL_PID" || warn "the admin panel's helper stopped with status $?"
            fi
            if [[ -n $RELAY_PID ]]; then
                wait "$RELAY_PID" || warn "the admin panel's log relay stopped with status $?"
            fi
            wait_ids
            exit "$status"
        fi
        if [[ -n $RELAY_PID ]] && ! kill -0 "$RELAY_PID" 2>/dev/null; then
            warn "the admin panel's log relay exited with status $status; stopping ocserv, which must not run without its log"
            stop_children
            wait "$OCSERV_PID" || warn "ocserv stopped with status $?"
            if [[ -n $PANEL_PID ]]; then
                wait "$PANEL_PID" || warn "the admin panel's helper stopped with status $?"
            fi
            wait_ids
            exit 1
        fi
        if [[ -n $SURICATA_PID ]] && ! kill -0 "$SURICATA_PID" 2>/dev/null; then
            rm -f "$IDS_RUNTIME_DIR/suricata.pid"
            SURICATA_PID=""
            if ids_restart_wait Suricata "$status"; then
                start_suricata
            fi
        fi
        if [[ -n $IDS_RULES_PID ]] && ! kill -0 "$IDS_RULES_PID" 2>/dev/null; then
            IDS_RULES_PID=""
            if ids_restart_wait "ocpanel ids-rules" "$status"; then
                ocpanel ids-rules "$SURICATA_VERSION" &
                IDS_RULES_PID=$!
            fi
        fi
        if [[ -n $IDS_LOG_PID ]] && ! kill -0 "$IDS_LOG_PID" 2>/dev/null; then
            IDS_LOG_PID=""
            if ids_restart_wait "ocpanel ids-log" "$status"; then
                ocpanel ids-log &
                IDS_LOG_PID=$!
            fi
        fi
        if [[ -n $DAILY_TIMER_PID ]] && ! kill -0 "$DAILY_TIMER_PID" 2>/dev/null; then
            DAILY_TIMER_PID=""
            if [[ $STOPPING == false ]]; then
                renew_daily
                start_daily_timer
            fi
        fi
        if [[ -n $PANEL_PID ]] && ! kill -0 "$PANEL_PID" 2>/dev/null; then
            if [[ $STOPPING == false ]]; then
                warn "the admin panel's helper exited with status $status; starting it again in ${delay} s"
                sleep "$delay"
                delay=$((delay < 32 ? delay * 2 : 60))
            fi
            # A stop requested during the delay is handled once it ends.
            if [[ $STOPPING == true ]]; then
                PANEL_PID=""
                continue
            fi
            ocpanel helper &
            PANEL_PID=$!
        fi
    done
}

# Without the admin panel, the entrypoint stays as ocserv's supervisor to
# write the client CA's revocation list every day, with certificates, to
# renew the server certificate it issued itself, and to run the IDS, when it
# is on.
run_supervised() {
    local conf=$1
    shift
    ocserv --foreground --log-stderr --config "$conf" "$@" &
    OCSERV_PID=$!
    start_daily_timer
    start_ids
    supervise
}

# With the admin panel on, the entrypoint stays as the supervisor of ocserv,
# the panel's log relay and the panel's helper, and of the IDS's processes
# when it is on; the helper reads Suricata's alerts. ocserv's log passes
# through the relay, which copies every line to the container log and records
# failed sign-ins and bans; the session script records connects and
# disconnects.
run_with_panel() {
    local conf=$1 relay
    shift
    ocpanel check-config || die "the admin panel's settings are invalid"
    ensure_panel_certificate
    # The helper reads and changes the VPN users' files the entrypoint chose,
    # reads the configuration ocserv runs with, picks up the events the relay
    # and the session script leave in PANEL_EVENTS_DIR, and changes the
    # blocklist of the firewall PANEL_FIREWALL names.
    export PASSWD_FILE OTP_FILE OCSERV_CONFIG=$conf PANEL_EVENTS_DIR=$RUNTIME_DIR/panel-events \
        PANEL_FIREWALL=$FW_BACKEND
    install -d -m 0700 "$PANEL_EVENTS_DIR"
    exec {relay}> >(ocpanel log-relay)
    RELAY_PID=$!
    ocserv --foreground --log-stderr --config "$conf" "$@" 2>&"$relay" &
    OCSERV_PID=$!
    exec {relay}>&-
    ocpanel helper &
    PANEL_PID=$!
    start_daily_timer
    start_ids
    supervise
}

# A container started with FAILOVER_ROLE=witness is a cluster's witness and
# nothing else: no VPN, firewall or panel, only ocpanel witness.
run_witness_role() {
    case ${FAILOVER_ROLE:-server} in
        server) ;;
        witness) exec ocpanel witness ;;
        *) die "FAILOVER_ROLE must be server or witness (got '$FAILOVER_ROLE')" ;;
    esac
}

# Moves a restore staged in the panel or with `ocpanel restore` into
# /config, before anything reads it. One that cannot be applied stops the
# start and stays staged, so the next start tries it again.
apply_staged_restore() {
    ocpanel restore-staged ||
        die "the restore waiting in ${CONFIG_DIR:-/config}/panel/backup could not be applied"
}

# With failover on, joins the cluster FAILOVER_PRIMARY names once, and on a
# replica takes the primary's shared files, before the settings are read,
# so the server starts with the settings and certificates its primary
# has. ocpanel checks the failover settings; the others are checked as
# they load.
start_failover() {
    [[ ${FAILOVER_ENABLED:-false} == true && ${PANEL_ENABLED:-false} == true ]] || return 0
    ocpanel failover-start || die "this server could not join its cluster"
}

main() {
    local conf

    if (($# > 0)) && [[ $1 != ocserv ]]; then
        exec "$@"
    fi
    (($# > 0)) && shift

    apply_staged_restore
    run_witness_role
    start_failover
    load_panel_settings
    load_settings
    check_oidc_build "$(ocserv --version 2>&1)"
    prepare_dirs
    handle_legacy_files
    detect_ipv6
    select_firewall_backend
    resolve_route_restriction
    ensure_certificates
    ensure_client_ca
    ensure_passwd_file
    write_ca_bundle /usr/local/share/ocserv-docker/ca-certificates.crt /run/ocserv/ca-certificates.crt
    check_oidc_provider

    if [[ $POWER_USER == true || $LEGACY_CONFIG == true ]]; then
        conf=$CONFIG_DIR/ocserv.conf
        if [[ ! -f $conf ]]; then
            conf_build
            conf_write "$conf" "Written from the environment because POWER_USER=true and this file did not exist. The container uses it as it stands."
            info "wrote $conf from the environment; edit it to change the server"
        fi
    else
        conf=$RUNTIME_DIR/ocserv.conf
        # The admin panel writes per-user and per-group settings, which
        # ocserv reads only from directories that exist when it starts.
        if [[ $PANEL_ENABLED == true ]]; then
            mkdir -p "$CONFIG_DIR/config-per-user" "$CONFIG_DIR/config-per-group"
        fi
        conf_build
        conf_write "$conf" "Generated from environment variables at container start and replaced at every start."
        # The admin panel's Settings page reads where each setting came from,
        # and its helper builds the configuration again with the decisions
        # made at this start when an owner changes a setting.
        write_settings_state "$RUNTIME_DIR/panel-settings"
        printf 'IPV6_ENABLED=%s\nRESTRICT_ENABLED=%s\nOIDC_STARTED=%s\n' "$IPV6_ENABLED" \
            "$RESTRICT_ENABLED" "$OIDC_STARTED" >"$RUNTIME_DIR/start-decisions"
        warn_if_no_users
    fi

    secure_config_dir
    clear_otp_leftovers
    read_tunnel_networks "$conf"
    [[ -n $CONF_V4_NET ]] || die "$conf sets no ipv4-network"
    # The panel admits the VPN pools unless PANEL_ALLOW_VPN=false; its
    # firewall rules and its helper both read them from here.
    # The groups' own pools are translated and admitted like the server's.
    read_group_pools "$CONFIG_DIR/config-per-group"
    local pool
    export PANEL_VPN_NETWORKS=$CONF_V4_NET${CONF_V6_NET:+,$CONF_V6_NET}
    for pool in "${GROUP_POOLS[@]}"; do
        PANEL_VPN_NETWORKS+=,$pool
    done

    ensure_tun_device
    ensure_ip_forwarding
    # The firewall's site-to-site part reads the pools and the per-user and
    # per-group directories from the configuration ocserv runs with.
    export OCSERV_CONFIG=$conf
    apply_firewall
    prepare_ids

    write_profile
    write_radius_config
    write_oidc_config
    run_quiet ocserv --test-config --config "$conf"
    log_summary "$conf"
    if [[ $PANEL_ENABLED == true ]]; then
        run_with_panel "$conf" "$@"
    fi
    if [[ $AUTH_MODE != password || $IDS_ENABLED == true || -f $CONFIG_DIR/certs/.generated ]]; then
        run_supervised "$conf" "$@"
    fi
    exec ocserv --foreground --log-stderr --config "$conf" "$@"
}

main "$@"
