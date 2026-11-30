---
title: Use A Dynamic DNS Name
weight: 6
---

A server on a home connection usually has a public address that changes now and then, and a dynamic DNS name that follows it. The OpenConnect client looks the name up when it first connects and reconnects to that address afterwards, so once the address has changed, a client that lost its connection keeps trying the old one. With `DYNAMIC_DNS` on, each session tells the client that the name is dynamic, and the client looks it up again on every reconnect. The same helps when DNS moves the name to another server.

The container does not update the name itself: keep it current with your router's dynamic DNS feature or your DNS provider's updater. Give clients the name, not an address, and set `SRV_CN` to it so the server's certificate contains it.

## From the admin panel

On the **Connections** tab of **Settings**, set **Look up the server's name on every reconnect (dynamic DNS)** to **On** and save. ocserv applies it with a reload, so connected users stay connected; each client gets it at its next connection.

![The Connections tab of the Settings page with Look up the server's name on every reconnect set to On](/images/panel/settings-connections.png)

## From the command line

```yaml
    environment:
      DYNAMIC_DNS: "true"
      SRV_CN: vpn.example.com
```

Set in the environment, it overrides the panel, which shows the setting grayed out. ocserv receives it as `listen-host-is-dyndns`.

## Check it

Connect with `openconnect -v`: among the headers the server sends at the start of the session, the client prints

```text
X-CSTP-DynDNS: true
```

The OpenConnect client acts on it, and when the new lookup fails it falls back to the address it had. A client that does not read the header behaves as it would without the setting.
