# shellcheck shell=bash
# Creates a private CA and a server certificate when the default certificate
# files are missing, and reissues a server certificate this module created
# when it is within CERT_RENEW_DAYS of expiry or SRV_CN / SRV_SAN changed.
# A reissue keeps server-key.pem, so a client that pinned the key still
# connects. Requires common.sh and settings.sh.

readonly CERT_RENEW_DAYS=30

# Runs a command and prints its combined output only when it fails.
run_quiet() {
    local output
    if ! output=$("$@" 2>&1); then
        warn "$output"
        die "command failed: $*"
    fi
}

file_sha256() {
    local hash _
    read -r hash _ < <(sha256sum "$1")
    printf '%s\n' "$hash"
}

# Writes a new private key to $1 of the kind $2 names, CERT_KEY_TYPE's when
# not given: ecdsa is P-384 and rsa is RSA 3072, as in ocpanel.
generate_key() {
    local out=$1 type=${2:-$CERT_KEY_TYPE}
    local -a kind
    case $type in
        p256) kind=(--key-type=ecdsa --curve=secp256r1) ;;
        p384 | ecdsa) kind=(--key-type=ecdsa --curve=secp384r1) ;;
        p521) kind=(--key-type=ecdsa --curve=secp521r1) ;;
        rsa3072 | rsa) kind=(--key-type=rsa --bits=3072) ;;
        rsa4096) kind=(--key-type=rsa --bits=4096) ;;
        mldsa44 | mldsa65 | mldsa87) kind=(--key-type="$type") ;;
        *) die "the key kind '$type' is none certtool makes here" ;;
    esac
    run_quiet certtool --generate-privkey "${kind[@]}" --outfile "$out"
    chmod 0600 "$out"
}

# The kind of key the image's CA and the admin panel's certificate take:
# CERT_KEY_TYPE's, or P-384 when it names ML-DSA, which not every browser
# that opens the panel accepts.
classical_type() {
    case $CERT_KEY_TYPE in
        mldsa*) echo p384 ;;
        *) echo "$CERT_KEY_TYPE" ;;
    esac
}

key_is_rsa() {
    local info
    info=$(certtool --key-info --infile "$1" 2>&1) || die "cannot read the private key $1"
    [[ $info == *"Algorithm: RSA"* ]]
}

# Stops the start when FIPS_MODE is on and the first certificate in
# SERVER_CERT is not for a P-384 or P-256 key, the kinds FIPS_TLS_PRIORITIES
# signs with.
check_fips_certificate() {
    local info found=unknown
    [[ $FIPS_MODE == true ]] || return 0
    info=$(awk '/-----BEGIN CERTIFICATE-----/ { n++ } n == 1' "$SERVER_CERT" |
        certtool --certificate-info 2>&1) || die "cannot read the server certificate $SERVER_CERT"
    if [[ $info == *"Subject Public Key Algorithm: EC/ECDSA"* &&
        $info =~ Curve:[[:space:]]+SECP(384|256)R1 ]]; then
        return 0
    fi
    if [[ $info =~ Subject\ Public\ Key\ Algorithm:\ ([^[:cntrl:]]+) ]]; then
        found=${BASH_REMATCH[1]}
    fi
    if [[ $info =~ Curve:[[:space:]]+([A-Za-z0-9]+) ]]; then
        found+=" ${BASH_REMATCH[1]}"
    fi
    die "FIPS_MODE=true needs a P-384 or P-256 server key, but the key in $SERVER_CERT is $found; with FIPS_MODE off, give the server a new key on the admin panel's Keys and certificates page, or set SERVER_CERT and SERVER_KEY to a P-384 or P-256 pair"
}

# The certificate subject this configuration sets, as stored in the marker.
cert_subject() {
    local IFS=,
    printf '%s\n' "$SRV_CN${SRV_SAN_LIST[*]:+,${SRV_SAN_LIST[*]}}"
}

san_lines() {
    local name
    local -A seen=()
    for name in "$SRV_CN" "${SRV_SAN_LIST[@]}"; do
        [[ -v seen[$name] ]] && continue
        seen[$name]=1
        if is_ipv4 "$name" || is_ipv6 "$name"; then
            printf 'ip_address = "%s"\n' "$name"
        else
            printf 'dns_name = "%s"\n' "$name"
        fi
    done
}

# The template's line for the organization $1; none when it is empty.
organization_line() {
    [[ -z $1 ]] || printf 'organization = "%s"\n' "$1"
}

create_ca() {
    local dir=$1 tmpl=$RUNTIME_DIR/ca.tmpl
    generate_key "$dir/ca-key.pem" "$(classical_type)"
    {
        printf 'cn = "%s"\n' "$CA_CN"
        organization_line "$CA_ORG"
        printf 'expiration_days = %s\n' "$CA_DAYS"
        printf 'ca\npath_len = 0\ncert_signing_key\ncrl_signing_key\n'
    } >"$tmpl"
    run_quiet certtool --generate-self-signed --load-privkey "$dir/ca-key.pem" \
        --template "$tmpl" --outfile "$dir/ca.pem"
    chmod 0644 "$dir/ca.pem"
}

# Issues server-cert.pem for server-key.pem and records it in the marker.
issue_server_cert() {
    local dir=$1 tmpl=$RUNTIME_DIR/server.tmpl expires
    {
        printf 'cn = "%s"\n' "$SRV_CN"
        organization_line "$SRV_ORG"
        printf 'expiration_days = %s\n' "$SRV_DAYS"
        san_lines
        printf 'signing_key\n'
        if key_is_rsa "$dir/server-key.pem"; then
            printf 'encryption_key\n'
        fi
        printf 'tls_www_server\n'
    } >"$tmpl"
    run_quiet certtool --generate-certificate --load-privkey "$dir/server-key.pem" \
        --load-ca-certificate "$dir/ca.pem" --load-ca-privkey "$dir/ca-key.pem" \
        --template "$tmpl" --outfile "$dir/server-cert.pem"
    chmod 0644 "$dir/server-cert.pem"

    expires=$(($(date +%s) + SRV_DAYS * 86400))
    {
        printf 'cert_sha256=%s\n' "$(file_sha256 "$dir/server-cert.pem")"
        printf 'expires=%s\n' "$expires"
        printf 'subject=%s\n' "$(cert_subject)"
    } >"$dir/.generated"
}

# Reissues a certificate this module created when it nears expiry or the
# requested names changed. Leaves any other certificate untouched.
renew_generated_cert() {
    local dir=$1 marker=$1/.generated key value
    local cert_sha256="" expires=0 subject="" reason=""
    [[ -f $marker && -f $dir/ca.pem && -f $dir/ca-key.pem ]] || return 0
    while IFS='=' read -r key value; do
        case $key in
            cert_sha256) cert_sha256=$value ;;
            expires) expires=$value ;;
            subject) subject=$value ;;
        esac
    done <"$marker"
    [[ $cert_sha256 == "$(file_sha256 "$dir/server-cert.pem")" ]] || return 0
    [[ $expires =~ ^[0-9]+$ ]] || expires=0

    if ((expires - $(date +%s) < CERT_RENEW_DAYS * 86400)); then
        reason="it expires within $CERT_RENEW_DAYS days"
    elif [[ $subject != "$(cert_subject)" ]]; then
        reason="SRV_CN or SRV_SAN changed"
    fi
    [[ -n $reason ]] || return 0

    issue_server_cert "$dir"
    info "reissued the self-signed server certificate because $reason; the server key is unchanged"
}

# The name browsers use for the admin panel: PANEL_HOSTNAME, else SRV_CN.
# ocpanel check-config validates it before any certificate is issued for it.
panel_hostname() {
    printf '%s\n' "${PANEL_HOSTNAME:-$SRV_CN}"
}

# Issues the admin panel's certificate, cert.pem for key.pem in $1, from the
# image's CA in $2, and records it in the directory's marker.
issue_panel_cert() {
    local dir=$1 ca_dir=$2 tmpl=$RUNTIME_DIR/panel.tmpl name expires
    name=$(panel_hostname)
    {
        printf 'cn = "%s"\n' "$name"
        organization_line "$SRV_ORG"
        printf 'expiration_days = %s\n' "$SRV_DAYS"
        if is_ipv4 "$name" || is_ipv6 "$name"; then
            printf 'ip_address = "%s"\n' "$name"
        else
            printf 'dns_name = "%s"\n' "$name"
        fi
        printf 'signing_key\ntls_www_server\n'
    } >"$tmpl"
    run_quiet certtool --generate-certificate --load-privkey "$dir/key.pem" \
        --load-ca-certificate "$ca_dir/ca.pem" --load-ca-privkey "$ca_dir/ca-key.pem" \
        --template "$tmpl" --outfile "$dir/cert.pem"
    chmod 0600 "$dir/cert.pem"
    expires=$(($(date +%s) + SRV_DAYS * 86400))
    {
        printf 'cert_sha256=%s\n' "$(file_sha256 "$dir/cert.pem")"
        printf 'expires=%s\n' "$expires"
        printf 'subject=%s\n' "$name"
    } >"$dir/.generated"
}

# Makes sure the admin panel has its own key and a certificate from the
# image's CA in $CONFIG_DIR/panel/tls. A certificate this module issued is
# reissued, with the same key, when it nears expiry, the panel's name
# changed, or the CA in $CONFIG_DIR/certs did not issue it, as after a
# cluster's primary gave this server its CA; a certificate placed there by
# hand is left as it is.
ensure_panel_certificate() {
    local ca_dir=$CONFIG_DIR/certs dir=$CONFIG_DIR/panel/tls
    local marker=$CONFIG_DIR/panel/tls/.generated key value
    local cert_sha256="" expires=0 subject="" reason=""
    [[ -f $ca_dir/ca.pem && -f $ca_dir/ca-key.pem ]] ||
        die "the admin panel's certificate is issued by the image's CA, and $ca_dir has none (a custom SERVER_CERT and SERVER_KEY do not create one)"
    mkdir -p "$dir"
    chmod 0700 "$CONFIG_DIR/panel" "$dir"
    if [[ -f $dir/cert-next.pem ]] && {
        [[ ! -f $dir/key-next.pem ]] ||
            { [[ -f $marker ]] && grep -qx "cert_sha256=$(file_sha256 "$dir/cert-next.pem")" "$marker"; }
    }; then
        # A move of the panel to a new key cut short: the waiting key, when
        # it has not moved yet, and then its certificate take their places.
        if [[ -f $dir/key-next.pem ]]; then
            mv -f -- "$dir/key-next.pem" "$dir/key.pem"
        fi
        mv -f -- "$dir/cert-next.pem" "$dir/cert.pem"
        info "finished moving the admin panel to its new key"
    fi
    if [[ ! -f $dir/key.pem ]]; then
        generate_key "$dir/key.pem" "$(classical_type)"
    fi
    chmod 0600 "$dir/key.pem"
    if [[ -f $dir/cert.pem ]]; then
        [[ -f $marker ]] || return 0
        while IFS='=' read -r key value; do
            case $key in
                cert_sha256) cert_sha256=$value ;;
                expires) expires=$value ;;
                subject) subject=$value ;;
            esac
        done <"$marker"
        [[ $cert_sha256 == "$(file_sha256 "$dir/cert.pem")" ]] || return 0
        [[ $expires =~ ^[0-9]+$ ]] || expires=0
        if ((expires - $(date +%s) < CERT_RENEW_DAYS * 86400)); then
            reason="it expires within $CERT_RENEW_DAYS days"
        elif [[ $subject != "$(panel_hostname)" ]]; then
            reason="the panel's name changed"
        elif ! certtool --verify --load-ca-certificate "$ca_dir/ca.pem" \
            --infile "$dir/cert.pem" >/dev/null 2>&1; then
            reason="the CA in $ca_dir, as a cluster's primary gave it, did not issue it"
        fi
        [[ -n $reason ]] || return 0
    fi
    issue_panel_cert "$dir" "$ca_dir"
    info "issued the admin panel's certificate for $(panel_hostname) from $ca_dir/ca.pem${reason:+ because $reason}; the panel's key is its own"
}

# Whether a CA that replaces the panel's own client CA in $1 waits beside it:
# client-ca-next.pem and its key, which the admin panel makes.
replacing_client_ca() {
    [[ -z ${CLIENT_CA_CERT:-} && -f $1/client-ca-next.pem && -f $1/client-ca-next-key.pem ]]
}

# Writes to $4 the revocation list that the CA whose certificate is $1 and
# key $2 signs with the template $3, of the certificates in the files after
# them.
write_one_client_crl() {
    local certificate=$1 key=$2 template=$3 out=$4 output
    shift 4
    local -a revoked=()
    if (($# > 0)); then
        cat -- "$@" >"$out.revoked"
        revoked=(--load-certificate "$out.revoked")
    fi
    if ! output=$(certtool --generate-crl --load-ca-privkey "$key" \
        --load-ca-certificate "$certificate" "${revoked[@]}" \
        --template "$template" --outfile "$out" 2>&1); then
        warn "$output"
        return 1
    fi
}

# Writes the revocation list of the VPN users' client CA in $1: every
# certificate in $1/client-revoked, valid for a year. While a CA that
# replaces it waits, the file has a list from each CA: a revoked
# certificate the replacing CA verifies goes on its list, every other on the
# first CA's. GnuTLS refuses every certificate once the list's next-update
# date passes, so the list is written again at every start, every
# revocation and once a day. It replaces the old list in one rename, so
# ocserv, which loads the list again when it changes, never reads half of
# one.
write_client_crl() {
    local dir=$1 work file
    local -a first=() second=()
    work=$(mktemp -d)
    printf 'crl_next_update = 365\ncrl_number = %s\n' "$(date +%s)" >"$work/crl.tmpl"
    for file in "$dir"/client-revoked/*.pem; do
        [[ -f $file ]] || continue
        if replacing_client_ca "$dir" &&
            certtool --verify --load-ca-certificate "$dir/client-ca-next.pem" \
                --infile "$file" >/dev/null 2>&1; then
            second+=("$file")
        else
            first+=("$file")
        fi
    done
    if ! write_one_client_crl "$(client_ca_cert "$dir")" "$(client_ca_key "$dir")" \
        "$work/crl.tmpl" "$work/crl.pem" "${first[@]}"; then
        rm -rf -- "$work"
        return 1
    fi
    if replacing_client_ca "$dir"; then
        if ! write_one_client_crl "$dir/client-ca-next.pem" "$dir/client-ca-next-key.pem" \
            "$work/crl.tmpl" "$work/next-crl.pem" "${second[@]}"; then
            rm -rf -- "$work"
            return 1
        fi
        cat -- "$work/next-crl.pem" >>"$work/crl.pem"
    fi
    chmod 0644 "$work/crl.pem"
    mv -f -- "$work/crl.pem" "$dir/client-crl.pem.new"
    mv -f -- "$dir/client-crl.pem.new" "$dir/client-crl.pem"
    rm -rf -- "$work"
}

# The certificate work the running container repeats every day: the client
# CA's revocation list written again, and the server's and the admin panel's
# certificates reissued with their own keys when this module issued them and
# they near expiry, with ocserv reloaded after its own. Each runs in a
# subshell, so a failure is reported and stops nothing else.
renew_daily() {
    local dir=$CONFIG_DIR/certs before
    if [[ -f $(client_ca_cert "$dir") ]]; then
        (write_client_crl "$dir") ||
            warn "the revocation list of $(client_ca_cert "$dir") could not be written again; certificate sign-in stops when the list in place expires"
    fi
    if [[ -f $dir/.generated && -f $dir/server-cert.pem ]]; then
        before=$(file_sha256 "$dir/server-cert.pem")
        if (renew_generated_cert "$dir"); then
            if [[ $before != "$(file_sha256 "$dir/server-cert.pem")" ]]; then
                occtl reload >/dev/null 2>&1 ||
                    warn "ocserv did not reload the reissued server certificate; it loads it when it next checks the file"
            fi
        else
            warn "the self-signed server certificate in $dir could not be reissued"
        fi
    fi
    if [[ ${PANEL_ENABLED:-false} == true && -f $CONFIG_DIR/panel/tls/.generated ]]; then
        (ensure_panel_certificate) || warn "the admin panel's certificate could not be reissued"
    fi
}

# Makes sure the CA that signs VPN users' client certificates, and nothing
# else, exists with a fresh revocation list whenever certificates sign users
# in or the admin panel is on to issue them.
ensure_client_ca() {
    local dir=$CONFIG_DIR/certs tmpl=$RUNTIME_DIR/client-ca.tmpl
    [[ $AUTH_MODE != password || $PANEL_ENABLED == true ]] || return 0
    mkdir -p "$dir/client-revoked"
    chmod 0700 "$dir" "$dir/client-revoked"
    if [[ -n ${CLIENT_CA_CERT:-} ]]; then
        info "VPN users' client certificates come from the CA in $CLIENT_CA_CERT"
    elif [[ -f $dir/client-ca-next.pem && ! -f $dir/client-ca-next-key.pem ]]; then
        # A retirement cut short between the moves of the replacing CA's key
        # and its certificate into the first CA's names: the certificate
        # follows the key.
        mv -f -- "$dir/client-ca-next.pem" "$dir/client-ca.pem"
        info "finished retiring the old CA for VPN users' client certificates"
    elif [[ ! -f $dir/client-ca.pem || ! -f $dir/client-ca-key.pem ]]; then
        generate_key "$dir/client-ca-key.pem"
        chmod 0600 "$dir/client-ca-key.pem"
        {
            # ocserv names this CA to whoever connects while certificates
            # sign users in.
            printf 'cn = "%s client CA"\n' "$SRV_CN"
            organization_line "$CA_ORG"
            printf 'expiration_days = %s\n' "$CA_DAYS"
            printf 'ca\npath_len = 0\ncert_signing_key\ncrl_signing_key\n'
        } >"$tmpl"
        run_quiet certtool --generate-self-signed --load-privkey "$dir/client-ca-key.pem" \
            --template "$tmpl" --outfile "$dir/client-ca.pem"
        chmod 0644 "$dir/client-ca.pem"
        info "created the CA for VPN users' client certificates in $dir/client-ca.pem"
    fi
    write_client_crl "$dir" || die "the revocation list of $(client_ca_cert "$dir") could not be written"
    if [[ -z ${CLIENT_CA_CERT:-} ]]; then
        write_client_bundle "$dir"
    fi
}

# Writes the bundle of the panel's own client CAs in $1, which ocserv.conf's
# ca-cert names: client-ca.pem, then client-ca-next.pem while a replacement
# waits, each ending in one line break, as the admin panel writes it. A
# bundle that contains them already is left alone, so its modification time is
# when the CAs ocserv trusts last changed, which the panel compares with
# ocserv's start.
write_client_bundle() {
    local dir=$1 file bundle=""
    for file in "$dir/client-ca.pem" "$dir/client-ca-next.pem"; do
        if [[ -f $file ]]; then
            bundle+="$(<"$file")"$'\n'
        fi
    done
    if [[ -f $dir/client-ca-bundle.pem && "$(<"$dir/client-ca-bundle.pem")"$'\n' == "$bundle" ]]; then
        return 0
    fi
    printf '%s' "$bundle" >"$dir/client-ca-bundle.pem.new"
    chmod 0644 "$dir/client-ca-bundle.pem.new"
    mv -f -- "$dir/client-ca-bundle.pem.new" "$dir/client-ca-bundle.pem"
}

ensure_certificates() {
    local dir=$CONFIG_DIR/certs
    if [[ -f $dir/ca-next.pem && ! -f $dir/ca-next-key.pem ]]; then
        # A retirement of the image's CA cut short between the moves of the
        # new CA's key and its certificate: the certificate follows the key.
        mv -f -- "$dir/ca-next.pem" "$dir/ca.pem"
        info "finished retiring the image's old CA"
    fi
    if [[ -f $dir/server-cert-next.pem && ! -f $dir/server-key-next.pem ]]; then
        # A switch to a new server key cut short between the moves of the
        # new key and its certificate: the certificate follows the key.
        mv -f -- "$dir/server-cert-next.pem" "$dir/server-cert.pem"
        info "finished moving the VPN server to its new key"
    fi
    if [[ -f $SERVER_CERT && -f $SERVER_KEY ]]; then
        if [[ $SERVER_CERT == "$dir/server-cert.pem" && $SERVER_KEY == "$dir/server-key.pem" ]]; then
            renew_generated_cert "$dir"
        fi
        return 0
    fi
    if [[ $SERVER_CERT != "$dir/server-cert.pem" || $SERVER_KEY != "$dir/server-key.pem" ]]; then
        die "SERVER_CERT ($SERVER_CERT) and SERVER_KEY ($SERVER_KEY) must both exist"
    fi

    mkdir -p "$dir"
    chmod 0700 "$dir"
    if [[ ! -f $dir/ca.pem || ! -f $dir/ca-key.pem ]]; then
        create_ca "$dir"
        info "created a private CA in $dir/ca.pem"
    fi
    if [[ ! -f $dir/server-key.pem ]]; then
        generate_key "$dir/server-key.pem"
    fi
    issue_server_cert "$dir"
    info "created a server certificate for $(cert_subject), valid $SRV_DAYS days; clients must trust $dir/ca.pem or pin the server key"
}
