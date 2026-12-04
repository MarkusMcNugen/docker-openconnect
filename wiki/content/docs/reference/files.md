---
title: Files Under /config
weight: 3
---

Everything the container keeps lives in the `/config` volume. Mount it from the host to keep users and certificates across container updates.

| Path | Created | Contents |
|---|---|---|
| `ocpasswd` | empty, at first start | Users and their password hashes, written with `ocpasswd`. Mode `0600`. |
| `users.oath` | by you | One-time-password secrets. When it exists, logins need a code. Mode `0600`. |
| `certs/ca.pem` | at first start, when no certificate is configured | The private CA's certificate. Clients that do not pin the server key must trust it. |
| `certs/ca-key.pem` | the same | The CA's private key. Mode `0600`. |
| `certs/server-cert.pem` | the same | The server certificate, signed by the CA. |
| `certs/server-key.pem` | the same | The server's private key. Kept when the certificate is renewed, so a pinned key keeps working. Mode `0600`. |
| `certs/client-ca.pem`, `certs/client-ca-key.pem` | at the first start that uses certificates or the admin panel | The client CA, which signs VPN users' certificates and nothing else, and its private key, mode `0600`. See [Sign In With Certificates](../../how-to/sign-in-with-certificates/). |
| `certs/client-crl.pem` | the same, written again at every start, every revocation and once a day | The client CA's revocation list, valid for a year. |
| `certs/client-revoked/` | the same | The revoked certificates the revocation list is written from. |
| `certs/.generated` | with the server certificate | The certificate's SHA-256, expiry and names, which tell the container the certificate is its own and when to renew it. A certificate that does not match is never touched. |
| `ocserv-extra.conf` | by you | ocserv options applied over the environment variables. See [Environment Variables](../environment-variables/#precedence). |
| `ocserv.conf` | by you, or once when `POWER_USER=true` | The whole configuration, used only when `POWER_USER=true` or when it is a hand-edited file from the 1.x image. |
| `config-per-user/` | by you | ocserv per-user settings, one file per user name. Used when the directory exists. In split-tunnel mode the routes the site-to-site rules give go at the end, under a comment saying the panel rewrites them; a file made for them alone goes with them. |
| `config-per-group/` | by you | The same per group. |
| `hooks/connect.sh` | by you | Runs after each client connects, as root, with ocserv's connection variables in its environment. A non-zero exit refuses the session. |
| `hooks/disconnect.sh` | by you | Runs after each client disconnects. |
| `*.legacy` | at upgrade | Untouched files from the 1.x image, renamed. See [Upgrade From 1.x](../../how-to/upgrade-from-1x/). |
| `users.oath.lock`, `users.oath.new` | while a code is checked or a key changes | The lock and the half-written copy liboath and the admin panel use when they rewrite `users.oath`. The container removes any left at start, and the panel removes a lock no running process holds. |
| `panel/admins.json` | when the panel first starts | The panel's admins, their Argon2 password hashes and second factors: authenticator keys, and the public keys of their passkeys. Owned by root, mode `0600`. |
| `panel/audit.log` | the same | One JSON line per sign-in and change made in the panel or the user portal. Passwords and keys are never written to it. |
| `panel/tls/cert.pem`, `panel/tls/key.pem` | the same, unless `PANEL_CERT` is set | The panel's own certificate, issued from the image's CA, and its own key, apart from the VPN server's. The key is root's, mode `0600`. |
| `panel/client-certificates.json` | at the first certificate the panel issues | Each VPN user's certificate the panel issued: the certificate, its user and groups, who issued it, when it expires and whether it is revoked. Never a key or passphrase. Mode `0600`. |
| `panel/country-rules.json` | when an owner first saves the country rules | The country rule and the listed countries chosen on the Bans page, beneath `COUNTRY_RULE` and `COUNTRIES`. Owned by root, mode `0600`. |
| `panel/site-rules.json` | at the first egress choice | Each site's egress choice. Site-to-site rules it held move into the firewall policy at the first start with one. Owned by root, mode `0600`. |
| `panel/firewall-policy.json` | at the first start | The firewall policy: the rules the firewall enforces, the networks, devices, services and groups they name, who applied them and when, and the admins' draft. Owned by root, mode `0600`. |
| `panel/alerts.json` | when an admin first saves alerts or a channel | What each admin chose on the Alerts page and where it goes, with the channels' tokens and webhook URLs, and the mail server an owner saved with its password. Owned by root, mode `0600`. |
| `panel/country-drops.json` | at the first hourly reading of the country rules' counter | The packets and bytes the country rules dropped so far today, for the daily summary, read from the firewall every hour and as the container stops, so only a crash loses up to an hour of them. |
| `panel/scan-settings.json` | when an owner or operator first saves the scan settings | How the Firewall page's scans run: the probes a second, the TCP ports tried and how long each probe waits. Owned by root, mode `0600`. Each server keeps its own. |
| `panel/history.json` | at the panel's first stop | The dashboard's samples, the Live events and the refused sign-ins cleared from the VPN users page, as the panel saved them when the container last stopped. The next start reads them back, keeping the last `PANEL_HISTORY_HOURS`. Each server keeps its own, and it is never in a backup. Owned by root, mode `0600`. |
| `geoip/GeoLite2-Country.mmdb` | at the first download with a MaxMind key | MaxMind GeoLite2 Country, which the country rules read instead of the image's DB-IP Lite; fetched again once three days old. Mode `0600`. |
| `geoip/maxmind.conf` | when MaxMind accepts a key an owner saves on the Bans page | That MaxMind account ID and license key. Mode `0600`. |
| `geoip/dbip-city-lite-YYYY-MM.mmdb`, `geoip/dbip-asn-lite-YYYY-MM.mmdb` | while the location checks are on, at their first look for data | DB-IP City Lite and ASN Lite, named by their month, which place the addresses the location checks judge and name their networks; a newer month replaces the older. Mode `0600`. |
| `geoip/GeoLite2-City.mmdb`, `geoip/GeoLite2-ASN.mmdb` | the same, while a MaxMind key is set | MaxMind GeoLite2 City and ASN, which the location checks read instead of DB-IP's; fetched again once three days old. Mode `0600`. |
| `panel/location-checks.json` | when an owner first saves the location checks | Whether the checks are on and how often they look for newer data, as chosen on the Bans page, beneath `LOCATION_CHECKS` and `LOCATION_REFRESH_HOURS`. Owned by root, mode `0600`. |
| `panel/locations.json` | at the first sign-in the location checks learn | What each VPN user's and admin's sign-ins showed: the areas they sign in from, their networks, countries and hours, the devices each VPN user signed in from with when each was first and last seen, their last place, and any vacation. An area is forgotten 180 days after it was last seen, and each account keeps its 50 most recent. Owned by root, mode `0600`. |
| `panel/blocklist.json` | at the first block | The firewall blocklist: each blocked address or network, when its block lifts, who made it and why. The firewall loads it at every start. |
| `panel/crowdsec.json` | when an owner saves the CrowdSec card | This server's CrowdSec bouncer settings from the Bans page: the LAPI's address, the bouncer key, the machine login, the CA file and the seconds between pulls. A failover cluster does not copy it, since each server needs its own key. Owned by root, mode `0600`. The bans it pulls are kept in memory and in the firewall, and come back with the first pull after a start. |
| `ids/emerging-all.rules.tar.gz` | at the first download of ET Open with `IDS_ENABLED` | The ET Open rules for the image's Suricata, as published and checked against their MD5 sum, which every start unpacks for Suricata. Fetched again when ET Open has a newer version. Mode `0600`, and never in a backup. |
| `ids/rules.json` | at the first check of ET Open | The version of the rules kept, when it was downloaded and last checked, why the last check failed, if it did, and how many rules each family has. Never in a backup. |
| `panel/ids-mutes.json` | when an owner first mutes a signature on Live events | Each muted signature with its message, who muted it and when. Owned by root, mode `0600`. The servers of a failover cluster share it. |
| `panel/settings.env` | when an owner saves the Settings page | The server settings changed in the panel, one variable and value per line. The container reads it at every start beneath the environment: a variable the environment sets overrides the file's value, and a line naming a variable the panel does not manage stops the start. |
| `panel/metrics-tokens.json` | when an owner first makes a metrics token | Each [metrics](../../how-to/read-the-metrics-with-prometheus/) token's name, who made it and when, and a digest of the token, never the token itself. Owned by root, mode `0600`. The servers of a failover cluster share it. |
| `panel/quotas.json` | when an owner first sets a data allowance or last day | Each VPN user's and group's data allowance, its period and last day. Owned by root, mode `0600`. The servers of a failover cluster share it. |
| `panel/usage.json` | at the first count while any data allowance is set | What each VPN user used, by the hour over the last day and by the day over the last 31 days, when an admin last reset it, and the alerts sent. Owned by root, mode `0600`. The servers of a failover cluster share it: the primary counts every server's sessions, and a replica's copy is the primary's. |
| `panel/vpn-users.json` | at the first email given to a VPN user, onboarding emailed or portal passkey added | What the panel keeps about each VPN user beside the password file: their email and the other emails their onboarding went to, and their [user portal](../../how-to/use-the-admin-panel/#let-vpn-users-help-themselves) passkeys, each with its name, when it was added and last used, and its public key, never a secret. Owned by root, mode `0600`. The servers of a failover cluster share it. |
| `panel/setup-links.json` | at the first [setup link](../../how-to/onboard-users-by-email/) sent | Each setup link sent and not yet used: its user, who sent it, when, and when it stops working, with a digest of the link, never the link itself. Owned by root, mode `0600`. The servers of a failover cluster share it. |
| `panel/failover/state.json` | when the server founds or joins a failover cluster | Its name in the cluster and the latest term it knows: the term's number, its primary, and how that primary came to be one. Owned by root, mode `0600`. |
| `panel/failover/member.pem`, `panel/failover/member-key.pem` | the same | The member certificate the cluster's CA issued it, which the other members know it by, and its key. Mode `0600`. |
| `panel/failover/ca.pem`, `panel/failover/ca-key.pem` | when the first server founds the cluster | The cluster's own CA, which issues member certificates and nothing else, and its key. The servers share them; mode `0600`. |
| `panel/failover/members.json` | the same | The cluster's members, each with its name, kind, address and certificate's fingerprint. The servers share it. |
| `panel/failover/tokens.json` | at the first join token | The join tokens an owner made that still work, each by a digest of its secret, never the secret. Mode `0600`. |
| `panel/failover/outbox.jsonl` | at a replica's first sign-in | What the replica's sign-ins changed, numbered for the primary to take once: audit lines, admins' sign-ins and mistakes, the portal passkeys VPN users signed in with, the places the location checks recorded, ocserv's bans and the data its sessions used. |
| `panel/failover/taken.json` | when the primary first takes from an outbox | The highest outbox number the primary took from each server. The servers share it. |
| `panel/failover/kept/term-N-at-T/` | when a server that accepted changes rejoins as a replica | Its own copies of the files its new primary replaced, by the term it rejoined in and the time, in case a change it made never reached the others. |
| `panel/backup/` | at the first [backup](../../how-to/back-up-and-restore-the-server/) made or restore checked | The panel's working directory for backups: a backup made for download until the download ends, a backup on its way in for a restore, and in `staged/` a checked restore waiting for the next start, which moves it into place. Owned by root, mode `0700`, and never in a backup itself. |
| `panel/restore-kept/TIME/` | at the start that applies a restore with **Keep copies of replaced files** | The files the restore replaced or removed, by their paths under `/config`, to undo it by hand. Never in a backup. |

## The generated configuration

Without `POWER_USER`, the configuration is written to `/run/ocserv/ocserv.conf` at every start. Read it to see what the variables produced:

```bash
docker exec openconnect cat /run/ocserv/ocserv.conf
```

With `BACKUP_SERVERS` set, the AnyConnect profile that lists them is written beside it at every start and every change, as `/run/ocserv/` followed by `SRV_CN` and `.xml`, readable by ocserv's workers, which hand it to signed-in clients.

## Ownership and modes

At each start the container sets `certs/` to `0700` and the key, password and one-time-password files to `0600`. With `PUID` and `PGID` set, it also gives the whole of `/config` to that user and group. Hooks run as root, so anyone who can write to `/config/hooks` can run commands in the container.
