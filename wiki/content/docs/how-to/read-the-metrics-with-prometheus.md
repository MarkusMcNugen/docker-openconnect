---
title: Read The Metrics With Prometheus
weight: 4
---

With the [admin panel](../use-the-admin-panel/) on, the panel serves the VPN server's figures in Prometheus's text format at `/metrics` on its own port: the sessions connected and closed, failed sign-ins, bans, the current statistics period, the panel's firewall blocklist and the country rules' drops. It serves nothing there until an owner makes a token, and a scraper must present one of the tokens as its bearer token.

## Make a token

On the **Metrics** tab of **Settings**, choose **Make a token** and name it after what presents it, such as the Prometheus server. The page shows the token once: the panel keeps only its digest, so copy it now. Each token is listed with the owner who made it and when a scraper last presented it since the panel started, and **Revoke** refuses it from then on. Only owners make and revoke tokens, and the audit log records both. In a [failover cluster](../set-up-failover/) the members share the tokens, so one token reads every server.

![The Metrics tab of the Settings page, with a plain port and its network waiting for the next start, each user's figures off, and two tokens, one presented by a scraper since the panel started](/images/panel/settings-metrics.png)

## Scrape it

Give Prometheus the token in a file, the container's CA, which issued the panel's certificate, and the panel's host name, since the panel accepts requests only at `PANEL_HOSTNAME`:

```yaml
scrape_configs:
  - job_name: openconnect
    scheme: https
    authorization:
      credentials_file: /etc/prometheus/openconnect-token
    tls_config:
      ca_file: /etc/prometheus/openconnect-ca.pem
    static_configs:
      - targets: ["vpn.example.com:8443"]
```

The CA is `/config/certs/ca.pem`; with your own certificate in `PANEL_CERT`, give the CA that issued it instead. The panel's network limits apply to a scraper as to a browser: `PANEL_ALLOWED_NETWORKS` must admit it, and with `PANEL_REQUIRE_CLIENT_CERT=true` it presents a certificate from the image's CA in `tls_config`. While no token exists, `/metrics` returns 404, as an address with nothing there does; a scrape without one of the tokens gets 401 with a bearer challenge.

## Or a plain port for your monitoring network

Where Prometheus runs on a network of your own, the panel can serve the same metrics in plain HTTP without a token on a port of their own, to the networks you list alone. Set both on the **Metrics** tab, or in the environment, and restart the container:

```yaml
    environment:
      METRICS_PORT: "8447"
      METRICS_NETWORKS: 10.0.20.0/24
```

The firewall admits the listed networks to the port and drops every other address, and the panel refuses any connection from elsewhere before it reads a byte. Prometheus may name the server by its address or by `PANEL_HOSTNAME`; a request naming another host is refused, so a web page elsewhere cannot have a browser inside your network read the metrics for it. Publish the port only to that network.

```yaml
scrape_configs:
  - job_name: openconnect
    static_configs:
      - targets: ["10.0.20.5:8447"]
```

## What it reports

| Series | Type | What it counts |
|---|---|---|
| `ocserv_up` | gauge | 1 when occtl reached the VPN server. At 0 only the panel's series follow. |
| `ocserv_start_time_seconds` | gauge | When the VPN server started, in Unix seconds. |
| `ocserv_sessions` | gauge | Sessions connected now. |
| `ocserv_sessions_closed_total` | counter | Sessions closed since the VPN server started. |
| `ocserv_authentication_failures_total` | counter | Failed VPN sign-ins since the VPN server started. |
| `ocserv_banned_addresses` | gauge | Addresses ocserv bans now. |
| `ocserv_sessions_received_bytes`, `ocserv_sessions_sent_bytes` | gauge | Bytes through the tunnels of the sessions connected now. |
| `ocserv_period_*` | gauge | The current statistics period, which ocserv begins again at every `stats-reset-time`: when it began, the sessions it closed and how many of those timed out, sat idle too long or ended with an error, its failed sign-ins, the average and longest sign-in and session in seconds, the smallest and largest MTU the sessions settled on, and the bytes received and sent, which ocserv counts in thousands. |
| `ocpanel_blocked_networks` | gauge | Addresses and networks the panel's firewall blocklist drops. |
| `ocpanel_country_dropped_packets_total`, `ocpanel_country_dropped_bytes_total` | counter | What the [country rules](../block-countries/) dropped since the panel's helper started, while they are on or have dropped something. |

With **Each user's sessions and bytes** on, or `METRICS_PER_USER=true`, the metrics add `ocserv_user_sessions`, `ocserv_user_received_bytes` and `ocserv_user_sent_bytes` for each connected user, labeled `user` with the user's name. The names then live in Prometheus's storage too, so leave it off where they should stay on the VPN server. The change reaches the next scrape.
