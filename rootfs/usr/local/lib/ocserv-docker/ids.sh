# shellcheck shell=bash
# Suricata, the optional intrusion detection on the tunnels' traffic, which
# IDS_ENABLED turns on. The firewall copies each packet into or out of a
# tunnel to NFLOG group IDS_LOG_GROUP, and Suricata reads that group with ET
# Open's rules as its own account, keeping only NET_ADMIN, which NFLOG needs.
# While IDS_ACTIONS has a rule family block, Suricata reads the packets
# themselves instead: each waits in one of the firewall's queues until
# Suricata lets it pass or drops it. IDS_UNCHECKED is what becomes of a packet
# Suricata cannot check, because its queue is full or because Suricata does
# not run: it passes, or it is dropped. IDS_UNCHECKED_SERVER is what becomes
# of one to or from the server itself, where the others are dropped, while
# Suricata does not run.
# Its alerts go over a datagram socket to the admin panel's helper, or,
# without the panel, to `ocpanel ids-log`, which writes one line per alert to
# the container log. ocpanel downloads and checks the rules, keeps the
# archive in CONFIG_DIR/ids and unpacks it into IDS_RUNTIME_DIR on the tmpfs,
# where Suricata's account can read it. Requires common.sh and settings.sh.

# The NFLOG group the firewall copies tunnel packets to; the panel's firewall
# log reads group 7.
readonly IDS_LOG_GROUP=8

# The first of the netfilter queues tunnel packets wait in, and how many
# there are: one for each processor, at most 256. The kernel puts both
# directions of a connection in the same queue. ocpanel reads the DNS replies
# to VPN clients from queue 53.
readonly IDS_FIRST_QUEUE=800
IDS_QUEUES=$(nproc)
((IDS_QUEUES <= 256)) || IDS_QUEUES=256
readonly IDS_QUEUES

# The account Suricata runs as, which the image creates.
readonly IDS_ACCOUNT=suricata

# Suricata's version, which names the ET Open rules made for it; set by
# prepare_ids.
SURICATA_VERSION=""

# The packet mark bit the legacy iptables firewall gives each packet from a
# tunnel, so its copy of the packets into tunnels leaves out those between
# two clients.
readonly IDS_TUNNEL_MARK=0x8000000

# Prints the queues as a range with `$1` between its ends: 800-823 as nft
# reads one, or 800:823 as iptables and Suricata do; a single queue as its
# number alone.
ids_queue_range() {
    if ((IDS_QUEUES == 1)); then
        printf '%s\n' "$IDS_FIRST_QUEUE"
    else
        printf '%s%s%s\n' "$IDS_FIRST_QUEUE" "$1" "$((IDS_FIRST_QUEUE + IDS_QUEUES - 1))"
    fi
}

# Prints how Suricata has to get its packets for the rules in place: "copies"
# while they only alert, else "pass", "drop" or "drop_all", after what becomes
# of a packet it cannot check. With "drop", one to or from the server itself
# passes while Suricata does not run. ocpanel keeps a file in IDS_RUNTIME_DIR
# with that word while the rules block anything.
ids_mode() {
    local unchecked
    if { read -r unchecked <"$IDS_RUNTIME_DIR/inline"; } 2>/dev/null; then
        printf '%s\n' "$unchecked"
    else
        printf 'copies\n'
    fi
}

# Sets SURICATA_SOURCE to the options with which Suricata gets its packets as
# `$1`, a word ids_mode prints, has it. The kernel finishes the checksum of a
# packet it queues, but not of a copy, so Suricata checks the queued ones only.
# With drop and drop_all, Suricata has checked every packet that passes while
# it runs: the kernel drops what does not fit into a queue; Suricata drops a
# packet it has no memory for and one that does not fit into its TCP
# connection; and it follows the connections that were open before it started
# from then on.
suricata_source() {
    local part
    if [[ $1 == copies ]]; then
        SURICATA_SOURCE=(--nflog --set stream.checksum-validation=no)
        return
    fi
    SURICATA_SOURCE=(-q "$(ids_queue_range :)" --runmode workers)
    [[ $1 != pass ]] || return 0
    SURICATA_SOURCE+=(--set nfq.fail-open=no --set stream.midstream=yes --set stream.drop-invalid=yes)
    for part in flow defrag stream stream.reassembly; do
        SURICATA_SOURCE+=(--set "$part.memcap-policy=drop-packet")
    done
}

# Writes what Suricata prints to the container log, each line with the level
# its first letter stands for: E is an error, W a warning, and i anything
# else. Two warnings need nothing done and become INFO lines: that it has
# loaded no rules, at a start without any, when `$1` is "info"; and that it
# cannot send its alerts yet, since the panel opens their socket a moment
# after Suricata starts.
suricata_log() {
    local without_rules=$1 line level
    while IFS= read -r line; do
        case $line in
            "E: "*) level=error ;;
            "W: "*"no rules were loaded!") level=$without_rules ;;
            "W: "*"(will keep trying)") level=info ;;
            "W: "*) level=warn ;;
            *) level=info ;;
        esac
        line=${line#?: }
        line="Suricata: ${line#suricata: }"
        if [[ $level == info ]]; then
            log_from ids info "$line"
        else
            log_from ids "$level" "$line" >&2
        fi
    done
}

# Prints the VPN pools as a Suricata address group: HOME_NET, the side of an
# alert that is a VPN client.
ids_home_net() {
    local -a nets=("$CONF_V4_NET")
    [[ -n ${CONF_V6_NET:-} ]] && nets+=("$CONF_V6_NET")
    nets+=("${GROUP_POOLS[@]}")
    local IFS=,
    printf '[%s]\n' "${nets[*]}"
}

# Prints Suricata's configuration: the VPN pools as HOME_NET, ET Open's rules
# unpacked in IDS_RUNTIME_DIR, NFLOG group IDS_LOG_GROUP, and each alert as
# one eve record to the datagram socket in IDS_RUNTIME_DIR/alerts. Each
# connection and HTTP body is inspected whole, within the stream memory caps
# of Suricata's own sample configuration, whose parser settings it also
# takes; settings it leaves out take Suricata's defaults.
# Copied packets wait in a receive buffer of 16 MiB, which Suricata doubles up
# to 128 MiB when it overflows. The checksum of a copy is unfinished when the
# kernel or the network card joined the packet, or another container sent it,
# so suricata_source turns their check off for copies.
# From the queues, only a rule drops packets. A full queue lets packets pass
# (fail-open), and so do a connection that was open before Suricata started
# (exception-policy) and one of which packets passed unseen (drop-invalid).
# suricata_source changes that where IDS_UNCHECKED is drop.
# Decisions go to the kernel 64 at a time while packets wait, else at once.
# A queue has room for four times max-pending-packets, which ocpanel reads as
# 4096.
suricata_config() {
    cat <<EOF
%YAML 1.1
---
vars:
  address-groups:
    HOME_NET: "$(ids_home_net)"
    EXTERNAL_NET: "!\$HOME_NET"
    HTTP_SERVERS: "\$HOME_NET"
    SMTP_SERVERS: "\$HOME_NET"
    SQL_SERVERS: "\$HOME_NET"
    DNS_SERVERS: "\$HOME_NET"
    TELNET_SERVERS: "\$HOME_NET"
    AIM_SERVERS: "\$EXTERNAL_NET"
    DC_SERVERS: "\$HOME_NET"
    DNP3_SERVER: "\$HOME_NET"
    DNP3_CLIENT: "\$HOME_NET"
    MODBUS_CLIENT: "\$HOME_NET"
    MODBUS_SERVER: "\$HOME_NET"
    ENIP_CLIENT: "\$HOME_NET"
    ENIP_SERVER: "\$HOME_NET"
  port-groups:
    HTTP_PORTS: "80"
    SHELLCODE_PORTS: "!80"
    ORACLE_PORTS: 1521
    SSH_PORTS: 22
    DNP3_PORTS: 20000
    MODBUS_PORTS: 502
    FILE_DATA_PORTS: "[\$HTTP_PORTS,110,143]"
    FTP_PORTS: 21
    GENEVE_PORTS: 6081
    VXLAN_PORTS: 4789
    TEREDO_PORTS: 3544
    SIP_PORTS: "[5060, 5061]"

default-log-dir: $IDS_RUNTIME_DIR/log
default-rule-path: $IDS_RUNTIME_DIR/rules
rule-files:
  - emerging-all.rules
classification-file: /etc/suricata/classification.config
reference-config-file: /etc/suricata/reference.config
threshold-file: /etc/suricata/threshold.config

nflog:
  - group: $IDS_LOG_GROUP
    buffer-size: 16777216
    max-size: 134217728
  - group: default
    qthreshold: 1
    qtimeout: 100

max-pending-packets: 1024
nfq:
  mode: accept
  fail-open: yes
  batchcount: 64
exception-policy: ignore

outputs:
  - eve-log:
      enabled: yes
      filetype: unix_dgram
      filename: $IDS_RUNTIME_DIR/alerts/alerts.sock
      types:
        - alert:
            payload: no
            packet: no
            http-body: no
            tagged-packets: no
            metadata: no

logging:
  default-log-level: notice
  outputs:
    - console:
        enabled: yes

stats:
  enabled: no

unix-command:
  enabled: no

detect:
  sgh-mpm-caching: no

stream:
  drop-invalid: no
  memcap: 64 MiB
  checksum-validation: yes
  reassembly:
    memcap: 256 MiB
    depth: 0
    toserver-chunk-size: 2560
    toclient-chunk-size: 2560
    randomize-chunk-size: yes

app-layer:
  protocols:
    http:
      enabled: yes
      libhtp:
        default-config:
          personality: IDS
          request-body-limit: 0
          response-body-limit: 0
    pgsql:
      enabled: no
    imap:
      enabled: detection-only
    modbus:
      enabled: no
    dnp3:
      enabled: no
    enip:
      enabled: no
EOF
}

# With the IDS on: finds Suricata's version, makes IDS_RUNTIME_DIR with its
# configuration, a directory for its log and one for the alert socket, which
# only root and Suricata's account can enter, and unpacks the rules kept in
# CONFIG_DIR/ids, to block what IDS_ACTIONS says, or leaves an empty rules
# file until the first download. ocpanel blocks nothing while IDS_CAN_BLOCK,
# which apply_firewall sets, is false. When Suricata has to check every
# packet, none from a tunnel passes from here until it does, or only those to
# the server itself, after IDS_UNCHECKED_SERVER.
prepare_ids() {
    [[ $IDS_ENABLED == true ]] || return 0
    local version
    read -r version < <(suricata -V)
    [[ $version =~ version\ ([0-9]+(\.[0-9]+)+) ]] || die "suricata -V printed no version: '$version'"
    SURICATA_VERSION=${BASH_REMATCH[1]}
    export IDS_RUNTIME_DIR=$RUNTIME_DIR/suricata IDS_CAN_BLOCK
    if [[ -n ${IDS_ACTIONS:-} && $IDS_CAN_BLOCK != true ]]; then
        warn "this kernel has no packet queues for $FW_BACKEND, so Suricata cannot block and only sends its alerts; IDS_ACTIONS has no effect"
    fi
    install -d -m 0755 "$IDS_RUNTIME_DIR" "$IDS_RUNTIME_DIR/rules"
    install -d -m 0700 -o "$IDS_ACCOUNT" -g "$IDS_ACCOUNT" "$IDS_RUNTIME_DIR/log"
    install -d -m 0750 -g "$IDS_ACCOUNT" "$IDS_RUNTIME_DIR/alerts"
    suricata_config >"$IDS_RUNTIME_DIR/suricata.yaml"
    chmod 0644 "$IDS_RUNTIME_DIR/suricata.yaml"
    local status=0 mode passes
    IDS_ACTIONS=${IDS_ACTIONS:-} IDS_UNCHECKED=$IDS_UNCHECKED \
        IDS_UNCHECKED_SERVER=$IDS_UNCHECKED_SERVER logged ocpanel ids-unpack || status=$?
    case $status in
        0) ;;
        3)
            : >"$IDS_RUNTIME_DIR/rules/emerging-all.rules"
            chmod 0644 "$IDS_RUNTIME_DIR/rules/emerging-all.rules"
            info "ids: no ET Open rules are kept yet; Suricata starts without rules until the first download"
            ;;
        *) die "the ET Open rules kept in $CONFIG_DIR/ids could not be unpacked" ;;
    esac
    mode=$(ids_mode)
    if [[ $mode == copies ]]; then
        info "ids: Suricata $SURICATA_VERSION watches the tunnels' traffic, NFLOG group $IDS_LOG_GROUP"
        return
    fi
    info "ids: Suricata $SURICATA_VERSION checks the tunnels' packets before they pass, netfilter queue $(ids_queue_range -)"
    case $mode in
        pass) return ;;
        drop) passes="only VPN traffic to and from this server passes" ;;
        *) passes="no VPN traffic passes" ;;
    esac
    queue_unchecked "$mode" || die "the firewall could not be set to drop the packets Suricata cannot check"
    info "ids: IDS_UNCHECKED is drop, so $passes until Suricata has loaded its rules, and whenever it does not run"
}
