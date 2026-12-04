# shellcheck shell=bash
# Suricata, the optional intrusion detection on the tunnels' traffic, which
# IDS_ENABLED turns on. The firewall copies each packet into or out of a
# tunnel to NFLOG group IDS_LOG_GROUP, and Suricata reads that group with ET
# Open's rules as its own account, keeping only NET_ADMIN, which NFLOG needs.
# Its alerts go over a datagram socket to the admin panel's helper, or,
# without the panel, to `ocpanel ids-log`, which writes one line per alert to
# the container log. ocpanel downloads and checks the rules, keeps the
# archive in CONFIG_DIR/ids and unpacks it into IDS_RUNTIME_DIR on the tmpfs,
# where Suricata's account can read it. Requires common.sh and settings.sh.

# The NFLOG group the firewall copies tunnel packets to; the panel's firewall
# log reads group 7.
readonly IDS_LOG_GROUP=8

# The account Suricata runs as, which the image creates.
readonly IDS_ACCOUNT=suricata

# Suricata's version, which names the ET Open rules made for it; set by
# prepare_ids.
SURICATA_VERSION=""

# The packet mark bit the legacy iptables firewall gives each packet from a
# tunnel, so its copy of the packets into tunnels leaves out those between
# two clients.
readonly IDS_TUNNEL_MARK=0x8000000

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
    buffer-size: 18432
  - group: default
    qthreshold: 1
    qtimeout: 100
    max-size: 20000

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
# CONFIG_DIR/ids, or leaves an empty rules file until the first download.
prepare_ids() {
    [[ $IDS_ENABLED == true ]] || return 0
    local version
    read -r version < <(suricata -V)
    [[ $version =~ version\ ([0-9]+(\.[0-9]+)+) ]] || die "suricata -V printed no version: '$version'"
    SURICATA_VERSION=${BASH_REMATCH[1]}
    export IDS_RUNTIME_DIR=$RUNTIME_DIR/suricata
    install -d -m 0755 "$IDS_RUNTIME_DIR" "$IDS_RUNTIME_DIR/rules"
    install -d -m 0700 -o "$IDS_ACCOUNT" -g "$IDS_ACCOUNT" "$IDS_RUNTIME_DIR/log"
    install -d -m 0750 -g "$IDS_ACCOUNT" "$IDS_RUNTIME_DIR/alerts"
    suricata_config >"$IDS_RUNTIME_DIR/suricata.yaml"
    chmod 0644 "$IDS_RUNTIME_DIR/suricata.yaml"
    local status=0
    ocpanel ids-unpack || status=$?
    case $status in
        0) ;;
        3)
            : >"$IDS_RUNTIME_DIR/rules/emerging-all.rules"
            chmod 0644 "$IDS_RUNTIME_DIR/rules/emerging-all.rules"
            info "ids: no ET Open rules are kept yet; Suricata starts without rules until the first download"
            ;;
        *) die "the ET Open rules kept in $CONFIG_DIR/ids could not be unpacked" ;;
    esac
    info "ids: Suricata $SURICATA_VERSION watches the tunnels' traffic, NFLOG group $IDS_LOG_GROUP"
}
