---
title: Environment Variables
weight: 1
---

Every setting the container reads. All are optional. Values are read at each container start, so changing one and recreating the container applies it. The variables are validated before anything starts: an invalid value stops the container with a message naming the variable.

Read by `rootfs/usr/local/lib/ocserv-docker/settings.sh`, which applies every default, and turned into `ocserv.conf` by `rootfs/usr/local/lib/ocserv-docker/config.sh`.

**Booleans** accept `true`/`false`, `yes`/`no`, `on`/`off` and `1`/`0`, in any case. **Lists** are comma-separated; spaces around items are ignored.

## Listening

| Variable | Default | What it sets |
|---|---|---|
| `LISTEN_PORT` | `4443` | TCP port ocserv listens on inside the container (`tcp-port`). Publish the same port with `-p`. |
| `UDP_PORT` | value of `LISTEN_PORT` | UDP port for the DTLS data channel (`udp-port`). |
| `DTLS` | `true` | `false` serves TCP only; clients then send all traffic over TLS, which is slower. |
| `LISTEN_HOST` | unset | Address or host name to listen on (`listen-host`). Unset listens on every address. |
| `PROXY_PROTOCOL` | `false` | `true` expects the PROXY protocol header from a reverse proxy or load balancer on the TCP port (`listen-proxy-proto`). See [Run Behind A Reverse Proxy](../../how-to/run-behind-a-reverse-proxy/) and [Run Several Servers Behind A Load Balancer](../../how-to/run-several-servers-behind-a-load-balancer/). |
| `DYNAMIC_DNS` | `false` | `true` tells each client that the server's name is a dynamic DNS name, so the OpenConnect client looks it up again on every reconnect instead of returning to the address it found first (`listen-host-is-dyndns`). See [Use A Dynamic DNS Name](../../how-to/use-a-dynamic-dns-name/). |
| `BACKUP_SERVERS` | unset | Servers Cisco AnyConnect and Secure Client try when one does not respond, separated by commas, each an address with an optional port, followed straight away by the name users see in brackets when it should differ: `vpn2.example.com[Second office]`. The image writes an AnyConnect profile that lists them, each with the others as its backups, and adds this server at its own address (`VPN_ADDRESS`, else `SRV_CN` and `LISTEN_PORT`) when the list leaves it out (`user-profile`). Other clients do not read the profile. See [Give Clients Backup Servers](../../how-to/give-clients-backup-servers/). |

## Tunnel

| Variable | Default | What it sets |
|---|---|---|
| `TUNNEL_MODE` | `all` | `all` sends every client packet through the VPN (`route = default`). `split-include` sends only `TUNNEL_ROUTES`. |
| `TUNNEL_ROUTES` | unset | Networks sent through the VPN in `split-include` mode, as CIDR (`192.168.1.0/24`) or address/netmask (`192.168.1.0/255.255.255.0`). Required in that mode. |
| `NO_ROUTES` | unset | Networks kept outside the VPN in either mode (`no-route`). |
| `VPN_NETWORK` | `192.168.255.0/24` | IPv4 pool client addresses come from (`ipv4-network`). The server takes the first address. |
| `IPV6` | `auto` | `auto` gives clients an IPv6 address and route whenever the container can carry IPv6, `true` requires it and stops the container when it cannot, `false` turns it off. See [Leak protection](../../explanation/security-model/#leak-protection). |
| `VPN_IPV6_NETWORK` | `fd3e:7a0c:5b19::/48` | IPv6 pool (`ipv6-network`). Each client gets one address from it (`ipv6-subnet-prefix = 128`). |
| `DNS_SERVERS` | `9.9.9.9,1.1.1.1` | DNS servers pushed to clients (`dns`). |
| `SPLIT_DNS_DOMAINS` | unset | Domains resolved with `DNS_SERVERS` while other names use the client's own resolver (`split-dns`). |
| `DEFAULT_DOMAIN` | unset | Search domain, or several separated by spaces (`default-domain`). |
| `TUNNEL_ALL_DNS` | `true` | Sends every DNS query through the VPN, in split-include mode too (`tunnel-all-dns`). |
| `PROXY_PAC_URL` | unset | An `http://` or `https://` address of a proxy auto-config (PAC) file sent to each client (`proxy-url`); ocserv puts the user's name in place of `%{U}` and the group's in place of `%{G}`. See [Hand Clients A Proxy Auto-config File](../../how-to/hand-clients-a-proxy-auto-config-file/). |

## Firewall

The container's own firewall, loaded into its network namespace at start. See [The firewall](../../explanation/security-model/#the-firewall).

| Variable | Default | What it sets |
|---|---|---|
| `FIREWALL_BACKEND` | `auto` | `auto` uses nftables and falls back to legacy iptables on kernels without nf_tables. `nftables` or `iptables` forces one and stops the container when it is unavailable. |
| `NAT` | `true` | Translates client addresses to the container's address on the way out. `false` leaves them as they are, for a network that routes the VPN pool to the container. |
| `CLIENT_TO_CLIENT` | unset | `false` turns on the [firewall policy](../../how-to/control-what-vpn-clients-reach/)'s rule keeping VPN clients and the networks behind sites from each other, and `true` turns it off; while it is set, only the rule's place can change. Unset, the rule is on at first and an ordinary rule admins can change. |
| `RESTRICT_TO_ROUTES` | `auto` | Blocks clients from every network outside their routes (`restrict-user-to-routes`). `auto` turns it on in split-include mode, with nftables or legacy iptables. |
| `COUNTRY_RULE` | unset | `block` drops new connections from the countries in `COUNTRIES` to the VPN's ports, the panel's and the portal's. `allow` drops them from every other country, and from addresses that belong to no country. `off` turns the rule off. Private ranges and `PANEL_LAN_NETWORKS` always pass. Unset, the rule chosen on the panel's Bans page applies, off until one is chosen. Works with nftables and legacy iptables. |
| `COUNTRIES` | unset | Two-letter country codes, separated by commas or spaces, such as `CN, RU`. Unset, the countries listed on the panel's Bans page apply. An allow rule needs at least one. |
| `MAXMIND_ACCOUNT_ID` | unset | With `MAXMIND_LICENSE_KEY`, the key of a free MaxMind account: countries then come from MaxMind GeoLite2 Country, fetched at start when missing or three days old and every three days while the panel runs, instead of the image's DB-IP Lite. Unset, a key saved on the panel's Bans page is used. |
| `MAXMIND_LICENSE_KEY` | unset | The license key for `MAXMIND_ACCOUNT_ID`. |

## Security

| Variable | Default | What it sets |
|---|---|---|
| `CISCO_COMPAT` | `true` | Lets Cisco Secure Client and AnyConnect connect (`cisco-client-compat`, `dtls-legacy`). `false` admits only OpenConnect-protocol clients (OpenConnect 7.08 or later) and requires the data channel to use the same cipher as the TLS channel. |
| `TLS_PRIORITIES` | see below | GnuTLS priority string for TLS and DTLS (`tls-priorities`). |
| `CAMOUFLAGE_SECRET` | unset | Hides the VPN: without this string in the URL, the server replies like an ordinary web server with nothing on it (`camouflage`). Letters, digits and `. _ ~ -`. See [Hide The Server With Camouflage](../../how-to/hide-the-server-with-camouflage/). |
| `CAMOUFLAGE_REALM` | unset | When set, unauthorized requests get a `401` with this realm instead of a `404` (`camouflage_realm`). |
| `SECURITY_HEADERS` | `true` | Adds HSTS, `X-Frame-Options`, `X-Content-Type-Options`, a `default-src 'none'` CSP that also forbids framing, form posts and base URLs, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, a `Permissions-Policy` that turns off device features, same-origin opener and resource policies, `Cross-Origin-Embedder-Policy: require-corp` and `X-Permitted-Cross-Domain-Policies: none` to every HTTP response (`included-http-headers`). |
| `BANNER` | unset | Text shown to clients after login (`banner`). |
| `PRE_LOGIN_BANNER` | unset | Text shown to clients before login (`pre-login-banner`). |

The default `TLS_PRIORITIES` is:

```text
NORMAL:%SERVER_PRECEDENCE:%COMPAT:-VERS-ALL:+VERS-TLS1.3:+VERS-TLS1.2:-RSA:-DHE-RSA:-AES-128-CBC:-AES-256-CBC:-CAMELLIA-128-CBC:-CAMELLIA-256-CBC:-3DES-CBC:-ARCFOUR-128:-SHA1:-SIGN-RSA-SHA1:-SIGN-ECDSA-SHA1:-SIGN-DSA-SHA1
```

It allows TLS 1.3 and 1.2 only, with ECDHE key exchange (forward secrecy), AEAD ciphers (AES-GCM, ChaCha20-Poly1305) and no SHA-1 signatures. ocserv derives the DTLS data channel's ciphers from the same string. Cisco's legacy DTLS mode, used when `CISCO_COMPAT=true`, has its own fixed cipher list inside ocserv.

Compression is off (`compression = false`). `OCSERV_CONF_COMPRESSION=true` turns it on; [Security Model](../../explanation/security-model/#the-tls-channel) explains what that costs.

## Limits and timers

Each variable sets the ocserv option of the same name in lowercase with hyphens. An unset variable with no default leaves the option out, which ocserv treats as no limit.

| Variable | Default | Meaning |
|---|---|---|
| `MAX_CLIENTS` | `128` | Connected clients in total. `0` means ocserv's own ceiling of about 8,000. |
| `MAX_SAME_CLIENTS` | `4` | Sessions one user may have at once. `0` is unlimited. |
| `IDLE_TIMEOUT` | unset | Seconds without traffic before a client is disconnected. |
| `MOBILE_IDLE_TIMEOUT` | unset | The same for mobile clients. |
| `SESSION_TIMEOUT` | unset | Seconds a client may stay connected before it must log in again. |
| `RX_DATA_PER_SEC` | unset | Bytes per second a client may send. |
| `TX_DATA_PER_SEC` | unset | Bytes per second sent to a client. |
| `AUTH_TIMEOUT` | `240` | Seconds a connection may take to log in. |
| `COOKIE_TIMEOUT` | `300` | Seconds a session cookie stays valid after a client disconnects, for roaming. |
| `MAX_BAN_SCORE` | `80` | Score at which a client address is banned. `0` turns banning off. |
| `BAN_TIME` | `300` | Seconds a ban lasts. |
| `BAN_RESET_TIME` | `1200` | Seconds after which an address's score is reset. |
| `BAN_POINTS_WRONG_PASSWORD` | `10` | Points a wrong password adds to the address's score. Each connection adds 1 more. |
| `RATE_LIMIT_MS` | `100` | Minimum milliseconds between new connections when the server is busy. |
| `KEEPALIVE` | `32400` | Seconds between keepalive packets. |
| `DPD` | `90` | Seconds between dead-peer checks. |
| `MOBILE_DPD` | `1800` | Seconds between dead-peer checks for mobile clients. |
| `SWITCH_TO_TCP_TIMEOUT` | `25` | Seconds without UDP traffic before the data moves to the TCP channel. |
| `MTU` | unset | Tunnel MTU offered to clients. Unset lets ocserv negotiate it. |
| `SERVER_DRAIN_MS` | unset | Milliseconds ocserv waits after a stop signal before it ends the sessions, with its ports already closed, so a load balancer's health check fails and new connections go elsewhere. Set it above the balancer's check interval. Unset stops at once. |
| `LOG_LEVEL` | `2` | `0` or `2` info, `1` basic, `3` debug, `4` HTTP, `8` sensitive, `9` TLS. |

## Users

| Variable | Default | What it sets |
|---|---|---|
| `PASSWD_FILE` | `/config/ocpasswd` | Password file, written with `ocpasswd`. Created empty when it is under `/config` and missing; a missing file elsewhere stops the container. |
| `OTP_FILE` | `/config/users.oath` | One-time-password file. When it exists, every login needs the password and the current code. See [Add Two-Factor Login](../../how-to/add-two-factor-login/). |
| `AUTH_MODE` | `password` | How users sign in: `password`, `certificate` (a client certificate alone), `both` (the certificate and the password) or `either` (one of the two). Certificates must come from the client CA in `/config/certs/client-ca.pem`, which signs nothing else. See [Sign In With Certificates](../../how-to/sign-in-with-certificates/). |
| `RADIUS_SERVER` | unset | A RADIUS server, as a host name or address with an optional port, `1812` when left out, such as `radius.example.com:1812`; an IPv6 address goes in brackets. Accounting records go to the same host on port `1813`. |
| `RADIUS_SECRET` | unset | The secret the RADIUS server shares with this server, without spaces; required with `RADIUS_SERVER`. It is written to a file only root reads and appears in no message. |
| `RADIUS_SIGN_IN` | `true` with `RADIUS_SERVER` | `true` has the RADIUS server check VPN users' passwords in place of `PASSWD_FILE`, since ocserv combines no two password methods (`auth = "radius[...]"`). The one-time-password file is then not used: a second factor is the RADIUS server's. Each user's groups come from the Class attributes it sends, and their per-user and per-group settings still from `/config`. Needs `AUTH_MODE` `password`, `both` or `either`; `false` keeps the password file. |
| `RADIUS_ACCOUNTING` | `true` with `RADIUS_SERVER` | `true` sends the RADIUS server accounting records of every session (`acct`), whichever way it signed in. |
| `RADIUS_NAS_IDENTIFIER` | unset | The NAS-Identifier this server sends with each sign-in: letters, digits, dots, underscores, colons and hyphens. |
| `RADIUS_TIMEOUT` | `10` | Seconds to wait for each reply from the RADIUS server, at least 1. A server that waits to reply until users approve the sign-in on their phone needs longer. ocserv's sign-in process waits for each reply, so other sign-ins wait behind it. |
| `RADIUS_RETRIES` | `3` | How many more times a request is sent when no reply comes; each one waits `RADIUS_TIMEOUT` again. |
| `OIDC_ISSUER` | unset | An OpenID Connect provider's issuer, an `https://` address such as `https://id.example.com/realms/vpn`, for a browser login beside the password (`enable-auth = "oidc[...,mode=browser]"`): clients that ask for single sign-on, Cisco Secure Client and the OpenConnect client with its external browser, log in at the provider, and other clients keep the password. ocserv reads the provider's endpoints from the issuer's `/.well-known/openid-configuration`. Needs the image built with single sign-on, published with the `-oidc` tags; the default image refuses it at start. |
| `OIDC_CLIENT_ID` | unset | The client registered with the provider for this server; required with `OIDC_ISSUER`. |
| `OIDC_CLIENT_SECRET` | unset | The client's secret, for a confidential client; without it the code exchange is protected by PKCE alone. It is written to a file only root reads. |
| `OIDC_REDIRECT_URI` | `https://`, the VPN's address and `/sso/callback` | Where the provider sends the user back, to register with the provider. The VPN's address is `VPN_ADDRESS`, else `SRV_CN` with `LISTEN_PORT`; with `CAMOUFLAGE_SECRET` set, the default includes the secret as its query. |
| `OIDC_USER_CLAIM` | `preferred_username` | The claim that names the user. |
| `OIDC_GROUPS_CLAIM` | unset | The claim that lists the user's groups, whose settings files then apply. A user chooses a group by its address, the server's plus the group's name, with `GROUP_BY_URL`. |
| `OIDC_CA_FILE` | unset | A PEM file under `/config` with the CA of a provider whose certificate no public CA signs, such as `/config/certs/oidc-ca.pem`. The image adds it to the CAs ocserv trusts at each start. |
| `OIDC_UNREACHABLE` | `passwords` | What the start does when the provider does not respond, which ocserv needs at start to fetch its keys: `passwords` starts without the browser login until the next start, saying why in the log and on the Settings page; `wait` checks the provider every 10 seconds and starts once it responds; `stop` starts ocserv anyway, which then exits and leaves the container to its restart policy. |
| `SIGN_IN_GROUPS` | unset | Groups the sign-in form offers, separated by commas, each followed straight away by the name users see in brackets when it differs, such as `staff[Staff network], guests` (`select-group`). A user in several picks one. A group's name and the name users see may take 100 bytes together, and a group shown by its own name counts it twice. See [Offer Groups At Sign-in](../../how-to/offer-groups-at-sign-in/). |
| `GROUP_BY_URL` | `false` | `true` lets a client reach a group at the server's address plus the group's name, such as `https://vpn.example.com:4443/staff` (`select-group-by-url`). While `CISCO_COMPAT` is on, ocserv keeps this on whatever the variable says. |

## Certificates

When `SERVER_CERT` and `SERVER_KEY` are left at their defaults and the files do not exist, the container creates a private CA and a server certificate signed by it. See [Use Your Own Certificate](../../how-to/use-your-own-certificate/) to use a public one instead.

| Variable | Default | What it sets |
|---|---|---|
| `SERVER_CERT` | `/config/certs/server-cert.pem` | Server certificate, or chain, in PEM. ocserv reloads it when the file changes. |
| `SERVER_KEY` | `/config/certs/server-key.pem` | Its private key. |
| `CERT_KEY_TYPE` | `ecdsa` | Key type for created keys, the admin panel's key files included: `ecdsa` (P-256) or `rsa` (3072 bits). |
| `SRV_CN` | `vpn.example.com` | Host name clients connect to; written into the certificate's common name and subject alternative names. |
| `SRV_SAN` | unset | More host names or IP addresses the certificate covers. |
| `SRV_ORG` | `OCSERV` | Organization in the server certificate. |
| `SRV_DAYS` | `397` | Days the server certificate and the admin panel's are valid. The container renews each with the same key 30 days before expiry, checking at every start and every day while it runs, and when `SRV_CN` or `SRV_SAN` change. |
| `CA_CN` | `VPN CA` | Common name of the private CA. |
| `CA_ORG` | `OCSERV` | Organization of the private CA. |
| `CA_DAYS` | `3650` | Days the CA is valid. |
| `CLIENT_CA_CERT`, `CLIENT_CA_KEY` | unset | Your own CA certificate and key for VPN users' certificates, as paths inside the container: ocserv trusts it for certificate sign-in, and the panel issues certificates and signs their revocation list with it, in place of the CA the container makes in `/config/certs`. Set both or neither. |

## Admin panel

The panel is off unless `PANEL_ENABLED=true`. Every other variable here applies only when it is on.

| Variable | Default | What it sets |
|---|---|---|
| `PANEL_ENABLED` | `false` | `true` runs the web admin panel beside ocserv. |
| `PANEL_HOSTNAME` | value of `SRV_CN` | Host name or address browsers use for the panel; requests for any other host are refused. |
| `PANEL_PORT` | `8443` | HTTPS port of the panel inside the container. |
| `PANEL_LAN_NETWORKS` | unset | Networks from which an admin's password alone signs in; from anywhere else a second factor is required. |
| `PANEL_ALLOWED_NETWORKS` | unset | More networks that may reach the panel, beyond loopback, the Docker host and the VPN pools. |
| `PANEL_ALLOW_VPN` | `true` | `false` keeps connected VPN clients out of the panel. |
| `PANEL_REQUIRE_CLIENT_CERT` | `false` | `true` requires a browser certificate from the image's CA. |
| `PANEL_CERT`, `PANEL_KEY` | unset | Your own certificate and key for the panel, instead of the one issued from the image's CA. Set both or neither. |
| `PANEL_ADMIN_USER` | `admin` | Name of the first admin, created with a one-time password printed to the log. |
| `PANEL_ADMIN_PASSWORD_FILE` | unset | Absolute path to a file containing the first admin's password, instead of the one-time password. |
| `PANEL_MIN_PASSWORD_LENGTH` | `12` | Shortest password, from 8 to 128 characters, for admins and for VPN passwords set through the panel or the user portal. |
| `PANEL_LOGIN_MAX_FAILURES` | `5` | Wrong passwords in a row that lock an account or block an address from signing in. |
| `PANEL_LOCKOUT_MINUTES` | `15` | How long that lock lasts. |
| `PANEL_SESSION_IDLE_MINUTES` | `30` | Minutes without use that end a panel or portal session. |
| `PANEL_SESSION_MAX_HOURS` | `12` | Hours after which any session ends. |
| `PANEL_REAUTH_MINUTES` | `10` | How recent a sign-in must be for sensitive changes, such as an admin removing a passkey or a VPN user changing their password in the portal. |
| `PANEL_SECOND_FACTOR_MINUTES` | `5` | How long a sign-in waits for its second factor, a new authenticator key for its first code, and a passkey prompt for the browser's reply. |
| `PANEL_HISTORY_HOURS` | `24` | Hours of dashboard history and live events kept, from 1 to 168. A stop saves them for the next start. |
| `PANEL_SAMPLE_SECONDS` | `10` | How often the dashboard samples the VPN server. |
| `PANEL_BLOCK_AFTER_BANS` | `3` | Bans of one address within `PANEL_BLOCK_WINDOW_HOURS` that block it at the firewall on every port. `0` blocks only by hand. |
| `PANEL_BLOCK_WINDOW_HOURS` | `24` | The window those bans are counted in. |
| `PANEL_BLOCK_HOURS` | `24` | How long an automatic block lasts. |
| `CROWDSEC_LAPI_URL` | unset | With `CROWDSEC_BOUNCER_KEY`, the `http://` or `https://` address of a CrowdSec LAPI, such as `http://crowdsec:8080`, whose bans the panel pulls into the firewall, nftables or legacy iptables. See [Block attackers with CrowdSec](../../how-to/block-attackers-with-crowdsec/). |
| `CROWDSEC_BOUNCER_KEY` | unset | A key from `cscli bouncers add`; each server of a cluster needs its own. |
| `CROWDSEC_MACHINE_ID` | unset | With `CROWDSEC_MACHINE_PASSWORD`, a machine login from `cscli machines add` that reports the panel's automatic blocks to the LAPI. |
| `CROWDSEC_MACHINE_PASSWORD` | unset | The password of `CROWDSEC_MACHINE_ID`. |
| `CROWDSEC_CA_FILE` | unset | A PEM file under `/config` with the CA of a LAPI served over https whose certificate no public CA signs. |
| `CROWDSEC_POLL_SECONDS` | `10` | Seconds between pulls of the LAPI's decisions. |
| `PANEL_CLIENT_CERT_DAYS` | `365` | Days a VPN user's certificate from the Certificates page is valid, from 1 to 3650. |
| `PANEL_SMTP_HOST` | unset | The mail server every admin's email alerts go through, instead of the one an owner saves on the **Alerts** page; needs `PANEL_SMTP_FROM`. See [Get Alerts](../../how-to/get-alerts/#3-set-the-mail-server-for-email). |
| `PANEL_SMTP_SECURITY` | `starttls` | How the mail server is reached: `tls`, usually on port 465; `starttls`, usually on 587; or `plain`, usually on 25, only to a relay that takes no password. |
| `PANEL_SMTP_PORT` | the usual port of `PANEL_SMTP_SECURITY` | The mail server's port. |
| `PANEL_SMTP_USER`, `PANEL_SMTP_PASSWORD` | unset | The sign-in to the mail server. Set both or neither; `plain` takes neither. |
| `PANEL_SMTP_FROM` | unset | The address email alerts come from. |
| `VPN_ADDRESS` | `SRV_CN` with `LISTEN_PORT` | Address VPN clients connect to, as the onboarding kit and the user portal give it: a host or address and an optional port, `443` when left out, an IPv6 address in brackets (`[2001:db8::5]:443`). Set it when you publish another port than the container's. |

### User portal

| Variable | Default | What it sets |
|---|---|---|
| `PANEL_PORTAL_ENABLED` | `false` | `true` serves a portal where VPN users sign in with their VPN password to see how to connect, change their password, set up or replace their authenticator key and end their own sessions. |
| `PANEL_PORTAL_PORT` | `8444` | HTTPS port of the portal inside the container; it may not be the panel's or the VPN's. The portal accepts requests at the host of `VPN_ADDRESS` and at `PANEL_HOSTNAME`. |
| `PANEL_PORTAL_NETWORKS` | unset | Networks that may reach the portal. Unset admits every address. |
| `PANEL_PORTAL_CERT`, `PANEL_PORTAL_KEY` | unset | A certificate and key for the portal, such as a public one for the VPN's name; unset uses the panel's. Set both or neither. |

### Metrics

The panel serves Prometheus metrics at `/metrics` on its own port once an owner makes a token on the **Metrics** tab of **Settings**; see [Read The Metrics With Prometheus](../../how-to/read-the-metrics-with-prometheus/).

| Variable | Default | What it sets |
|---|---|---|
| `METRICS_PORT` | unset | A port, such as `8447`, on which the panel also serves the metrics in plain HTTP without a token, to `METRICS_NETWORKS` alone. It may not be the panel's port, the VPN's, the portal's or failover's. |
| `METRICS_NETWORKS` | unset | The networks that may reach `METRICS_PORT`, separated by commas, each an address or `address/prefix`; the firewall drops every other address. Needed with `METRICS_PORT`. A network that holds every address, such as `0.0.0.0/0` or `::/0`, is refused, since the port has neither TLS nor a token. |
| `METRICS_PER_USER` | `false` | `true` adds each connected user's sessions and bytes, labeled with the user's name, to the server-wide figures. |

An owner can also set the three on the **Metrics** tab; the port and its networks take effect at the next start.

### Location checks

| Variable | Default | What it sets |
|---|---|---|
| `LOCATION_CHECKS` | unset | `true` scores every sign-in to the VPN and the panel by where it comes from, alerts on an unusual one and refuses an implausible one once the account has enough history; `false` turns the checks off. Unset, the setting on the panel's Bans page applies, off until an owner turns it on. Needs `PANEL_ENABLED=true`. See [Check Where Sign-ins Come From](../../how-to/check-where-sign-ins-come-from/). |
| `LOCATION_REFRESH_HOURS` | `6` | How often, from 1 to 168 hours, the panel looks for newer city and network data while the checks are on. Unset, the panel's setting applies. |

### Failover

See [Set Up Failover With A Second Server](../../how-to/set-up-failover/). Each variable but `FAILOVER_ROLE` needs `FAILOVER_ENABLED=true`; the witness reads them without it.

| Variable | Default | What it sets |
|---|---|---|
| `FAILOVER_ENABLED` | `false` | `true` makes the server a member of a failover cluster: it founds one when an owner makes its first join token on the panel's **Failover** page, or joins the one `FAILOVER_PRIMARY` names. Needs `PANEL_ENABLED=true`. |
| `FAILOVER_NAME` | the container's host name, in lower case | The name the member goes by in its cluster: 1 to 63 lower-case letters, digits, dots and hyphens, starting with a letter or a digit, and no other member's. |
| `FAILOVER_ADDRESS` | unset | The host name or address the other members reach this one at. Set it on the server that founds the cluster; a member that joins without it is reached at the address its join came from. |
| `FAILOVER_PORT` | `8445` | The TCP port inside the container on which the members reach each other, over mutual TLS. It may not be the panel's, the portal's or the VPN's. |
| `FAILOVER_STATUS_PORT` | `8446` | A port on 127.0.0.1 that replies with one line, for keepalived's check: `primary` while the server is the primary and accepts changes, `paused` while it is the primary and accepts none, `replica`, or `none` in no cluster. It may not be any of the ports above. |
| `FAILOVER_PRIMARY` | unset | The primary's address and failover port, as `host:port`, for a member that joins at its first start. Set it with `FAILOVER_JOIN_TOKEN`. |
| `FAILOVER_JOIN_TOKEN` | unset | The join token an owner made on the primary's **Failover** page. It works once, within `FAILOVER_TOKEN_MINUTES`. |
| `FAILOVER_ROLE` | `server` | `witness` runs the container as the cluster's witness and nothing else, with no capability: no VPN, firewall or panel. |
| `FAILOVER_PROMOTE_SECONDS` | `30` | How long, from 10 to 3600 seconds, the replica and the witness both go without hearing from the primary before the witness makes the replica the primary. The members exchange news every tenth of it, and a primary that hears from neither the witness nor a replica for half of it takes no changes. Give every member, the witness included, the same value. |
| `FAILOVER_FAILBACK_MINUTES` | `5` | How long, from 0 to 1440 minutes, a server that an automatic promotion replaced must be back and in step before it takes the primary's role back. `0` takes it back as soon as it is in step. |
| `FAILOVER_TOKEN_MINUTES` | `60` | How long, from 5 to 1440 minutes, a join token works unused. |
| `FAILOVER_MAX_CONNECTIONS` | `32` | The most connections, from 4 to 1024, the failover port serves at once; it closes the ones past it unanswered. |

## Intrusion detection

Suricata watches the traffic into and out of the tunnels with the ET Open rules and raises alerts; it never blocks. See [Detect Intrusions With Suricata](../../how-to/detect-intrusions-with-suricata/).

| Variable | Default | What it sets |
|---|---|---|
| `IDS_ENABLED` | `false` | `true` runs Suricata on the tunnels' traffic, with nftables or legacy iptables. Needs about 0.5 GB of memory. Without the panel, each alert is a line in the container log. |
| `IDS_ALERT_PRIORITY` | `1` | The least severe priority, from `1` to `4`, whose alerts reach the admins' alert channels; Live events shows every alert. Needs `PANEL_ENABLED=true`. |
| `IDS_SKIP_FAMILIES` | unset | Rule families kept off the alert channels, separated by commas, each the first two words of its rules' messages, such as `ET INFO,ET HUNTING`. Needs `PANEL_ENABLED=true`. |
| `IDS_GROUP_MINUTES` | `10` | Minutes after an alert in which repeats of its signature from the same source are counted into one message; `0` sends each alert alone. Needs `PANEL_ENABLED=true`. |

An owner can also set the four on the **Intrusion detection** tab of **Settings**: turning Suricata on or off takes effect at the next start, the filters at once.

## Backups

The panel's **Backups** tab of **Settings**, `ocpanel backup` and `ocpanel restore` follow these, with the panel on or off; see [Back Up And Restore The Server](../../how-to/back-up-and-restore-the-server/).

| Variable | Default | What it sets |
|---|---|---|
| `BACKUP_MAX_MB` | `256` | The largest backup, in MB: one that would be larger is not made, and a larger one is not taken for a restore. |
| `BACKUP_UNPACKED_MAX_MB` | `1024` | The most a backup may unpack to, in MB; a restore that would unpack to more is refused before it fills the disk. |
| `BACKUP_PASSPHRASE_MIN_LENGTH` | `16` | The shortest passphrase, from 8 to 128 characters, that an encrypted backup takes. |
| `BACKUP_WORK_FACTOR` | `18` | How costly scrypt makes each guess at a passphrase, from 15 to 22. Making or opening a backup uses 2 to this power KB of memory: 256 MB at 18, 4 GB at 22. A restore opens no backup sealed with more. |

An owner can also set the four on the **Backups** tab, where a change reaches the next backup and restore.

## Quotas

These set how the data allowances on users' and groups' settings pages are counted.

| Variable | Default | What it sets |
|---|---|---|
| `QUOTA_PERIODS` | `calendar` | `calendar`: a day's allowance starts over at midnight and a month's on the 1st, in the server's time zone. `rolling`: they count the last 24 hours and the last 30 days. |
| `QUOTA_COUNTS` | `both` | What counts against an allowance, from the user's side: `both`, `download`, what the server sends the user, or `upload`, what the user sends. |
| `QUOTA_WARN_PERCENT` | `80` | The share of an allowance, from 50 to 99 percent, whose passing alerts admins, once a period. |
| `TZ` | UTC | The container's time zone, as a zone name such as `America/New_York` or a POSIX TZ string; without it, a mounted `/etc/localtime` sets it. Calendar days and months begin at its midnight. The admin panel stops at start with a message naming `TZ` when it names no zone. |

An owner can also set the three `QUOTA_` settings on the **Quotas** tab of **Settings**, where a change reaches the next count of each user's traffic. While any user or group has an allowance, ocserv reports each session's traffic every 60 seconds (`stats-report-time`), which `OCSERV_CONF_STATS_REPORT_TIME` overrides.

## Onboarding

These set how the admin panel onboards VPN users by email, through the mail server on its **Alerts** page.

| Variable | Default | What it sets |
|---|---|---|
| `ONBOARDING_LINK_HOURS` | `72` | How long, from 1 to 168 hours, an emailed setup link works. A link works once, and sending a user a new one cancels the old. |
| `ONBOARDING_EMAIL_KIT` | `false` | `true` offers to email a user's onboarding kit while the user portal is off, with the password and the authenticator key each included only when checked. `false` leaves the printed kit alone. |

An owner can also set both on the **Onboarding** tab of **Settings**, where a change reaches the next setup link or kit sent.

## Files and ownership

| Variable | Default | What it sets |
|---|---|---|
| `POWER_USER` | `false` | `true` uses `/config/ocserv.conf` as the whole configuration and applies none of the variables that shape it; the firewall and certificate variables still apply. When the file does not exist, it is written once from the current variables. |
| `EXTRA_CONFIG` | `/config/ocserv-extra.conf` | An ocserv.conf fragment applied over the variables. Each option it names replaces that option; `[vhost:...]` sections are added at the end. |
| `PUID`, `PGID` | unset | When set, `/config` is given to this user and group at each start, so the host account can edit it. |
| `CONFIG_DIR` | `/config` | Where the container keeps its state. |
| `RUNTIME_DIR` | `/run/ocserv` | Where the generated `ocserv.conf`, sockets and pid file go. |

## Any other ocserv option

`OCSERV_CONF_<OPTION>` sets any ocserv option, including those with no variable above. The option name is the variable's suffix in lowercase with `_` turned into `-`: `OCSERV_CONF_SERVER_STATS_RESET_TIME=86400` writes `server-stats-reset-time = 86400`, and `OCSERV_CONF_CAMOUFLAGE_SECRET` writes `camouflage_secret`, the one option family whose name keeps underscores.

- The value is written as given, so string options that ocserv quotes need the quotes: `OCSERV_CONF_DEFAULT_DOMAIN='"example.com"'`.
- An empty value removes the option, even one the container sets by default: `OCSERV_CONF_TRY_MTU_DISCOVERY=` drops `try-mtu-discovery`.
- Repeatable options take several values: on separate lines for any option, or comma-separated for `route`, `no-route`, `iroute`, `dns`, `ipv4-dns`, `ipv6-dns`, `nbns`, `split-dns` and `select-group`.

The options and their meanings are in ocserv's [manual](https://ocserv.openconnect-vpn.net/ocserv.8.html).

## Precedence

Later layers win, one option at a time:

1. The built-in defaults and the variables on this page.
2. `EXTRA_CONFIG`.
3. `OCSERV_CONF_*` variables.

[How The Configuration Is Built](../../explanation/how-the-configuration-is-built/) shows the layers with an example.
