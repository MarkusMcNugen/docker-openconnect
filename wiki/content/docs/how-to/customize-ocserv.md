---
title: Customize ocserv
weight: 8
---

Four ways to change ocserv beyond the named variables, from the lightest to the heaviest: the admin panel's Settings page, one `OCSERV_CONF_*` variable, `/config/ocserv-extra.conf`, and a configuration file of your own. [How The Configuration Is Built](../../explanation/how-the-configuration-is-built/) explains how they combine.

## The Settings page

With the [admin panel](../use-the-admin-panel/) on, owners change the server settings the container's environment leaves unset on **Settings**. Each group of settings is a tab, shown as an icon in the bar at the top of the page; an icon's tooltip names its tab, and the tab opens headed by the same name. The tabs cover DNS, the [web proxy](../hand-clients-a-proxy-auto-config-file/), messages, connection limits and timeouts, bans, the PROXY protocol and drain time for a [load balancer](../run-several-servers-behind-a-load-balancer/), [backup servers](../give-clients-backup-servers/) for Cisco clients, how VPN users [sign in](../sign-in-with-certificates/) and the [groups offered](../offer-groups-at-sign-in/) there, the [tunnel](../tunnel-only-some-networks/) and firewall, [RADIUS and single sign-on](../sign-in-with-radius-or-oidc/), the [metrics](../read-the-metrics-with-prometheus/), [backups](../back-up-and-restore-the-server/), and how [data allowances](../set-data-allowances-and-last-days/) count. A tab chosen while the open one has changes not yet saved asks whether to save them first. A setting that the environment, an `OCSERV_CONF_*` variable or `/config/ocserv-extra.conf` gives is grayed out and names where it comes from, as **Most clients at once** and **Disconnect after idle** are here on the **Connections** tab:

![The Connections tab of the Settings page: limits, timeouts and dynamic DNS, two of them grayed out because the container's environment and ocserv-extra.conf set them](/images/panel/settings-connections.png)

Saving applies what ocserv can take with a reload while users stay connected; the tunnel and firewall settings and how users sign in wait for the next container start, marked as waiting until then. The panel keeps the values in `/config/panel/settings.env`, which fills what the environment leaves unset at every start. Each field's caption names its variable, so the same value can go into the environment instead.

## One option: OCSERV_CONF_*

Any ocserv option can be set with `OCSERV_CONF_` and the option's name in capitals with `_` for `-`:

```yaml
    environment:
      OCSERV_CONF_SERVER_STATS_RESET_TIME: "86400"
      OCSERV_CONF_DENY_ROAMING: "true"
      OCSERV_CONF_ROUTE: "10.0.0.0/8, 172.16.0.0/12"
```

An empty value removes an option the container sets. [Environment Variables](../../reference/environment-variables/#any-other-ocserv-option) has the rules for quoting and repeated options.

## Several options: /config/ocserv-extra.conf

Write ocserv options in ocserv's own format:

```text
# /config/ocserv-extra.conf
deny-roaming = true
custom-header = "X-Branch: east"
custom-header = "X-Support: help.example.com"

[vhost:vpn2.example.com]
server-cert = /config/certs/vpn2-cert.pem
server-key = /config/certs/vpn2-key.pem
```

Each option in the file replaces that option's values from the variables. Virtual host sections are added at the end of the configuration.

## Everything: POWER_USER

`POWER_USER=true` makes the container use `/config/ocserv.conf` as it stands. When the file does not exist, the container writes it once from the current variables, so you start from your current configuration and edit it. The firewall, certificate and ownership variables still apply. Changes take effect at the next restart; most can also be loaded with `docker exec openconnect occtl reload`. The panel's Settings page then offers nothing, since it does not change a file of your own.

## Per-user and per-group settings

Settings for a group win over the server's. ocserv reads a user's group file and then their own: routes, DNS servers, NetBIOS name servers, split DNS domains, networks kept out of the tunnel and the networks behind a site router add up across the two, and every other setting in the user's file overrides the group's. The server's routes, DNS servers and other lists apply only when neither file sets any.

### In the admin panel

On **Groups**, **Change settings** opens a group's settings, and on **VPN users** a user's name opens theirs, in four tabs. **Addresses and routes** has routes, whether traffic is restricted to them, networks kept out of the tunnel and the ports a user may reach, with a user's fixed VPN addresses and the networks behind a user that is a site router, or a group's own address pool. **DNS** has DNS servers, split DNS, sending every query through the tunnel and a NetBIOS name server. **Speed and traffic** has the bandwidth limits, packet priority, MTU and TCP only. **Sessions** has session limits, timeouts, keepalive, dead peer detection, traffic reports and keeping a session on one address. Each tab saves its own fields and keeps the others, and each empty field shows the value it inherits. ocserv reads the settings when a user next connects.

A user's page has a fifth tab, **What sessions get**. For each group the user signs in with, it lists the routes, networks kept out, DNS servers, split DNS domains and NetBIOS name servers a session gets, and where each comes from: the group, the user's own settings, the site rules or the server. With `append-routes = true` the server's routes follow a session's own, and with `expose-iroutes = true` the networks behind every other site router join them; the tab shows both.

![The Addresses and routes tab of a group's settings after saving: two routes of its own, and empty fields whose hints show the server's values](/images/panel/group-routes.png)

A group's own address pool must be a private network that overlaps the server's pool and every other group's pool nowhere; the container translates it, and admits it to the panel and the user portal, from the next start.

### From the command line

Create `/config/config-per-user/` or `/config/config-per-group/` and the container turns on ocserv's per-user or per-group settings; with the panel on, the container creates both. Each file is named after a user or group and contains options such as:

```text
# /config/config-per-user/alice
route = 10.10.0.0/16
max-same-clients = 1
explicit-ipv4 = 192.168.255.50
```

The options allowed there are listed in ocserv's [manual](https://ocserv.openconnect-vpn.net/ocserv.8.html) under `config-per-user`.

## Connection hooks

`/config/hooks/connect.sh` runs after each client connects and `/config/hooks/disconnect.sh` after each disconnects, as root, with ocserv's variables in the environment: `USERNAME`, `GROUPNAME`, `IP_REAL` (the client's address), `IP_REMOTE` and `IPV6_REMOTE` (its VPN addresses), `DEVICE`, `AUTH_METHOD` (how the session signed in: `plain` for a password, `radius`, `oidc`, `certificate`, or `certificate+plain` or `certificate+radius` when a certificate and a password were both required), and on disconnect `STATS_BYTES_IN`, `STATS_BYTES_OUT` and `STATS_DURATION`. A connect hook that exits non-zero refuses the session. A hook without the executable bit runs with `/bin/sh`.

```sh
#!/bin/sh
# /config/hooks/connect.sh
logger -t vpn "$USERNAME connected from $IP_REAL"
```
