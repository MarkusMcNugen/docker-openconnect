---
title: Hand Clients A Proxy Auto-config File
weight: 3
---

A proxy auto-config (PAC) file tells a client which web requests go through a proxy and which go straight out, which suits a [split tunnel](../tunnel-only-some-networks/) that sends only some networks through the VPN. Set `PROXY_PAC_URL` to the file's address and ocserv sends it to each client as it connects. The address can differ per user or group: ocserv puts the user's name in place of `%{U}` and the group's in place of `%{G}`, so `https://proxy.example.com/%{U}.pac` gives alice `https://proxy.example.com/alice.pac`.

## From the admin panel

On the **Web proxy** tab of **Settings**, enter the address as **Proxy auto-config (PAC) URL** and save. ocserv applies it with a reload, so connected users stay connected; each client gets it at its next connection. An empty field sends none.

![The Web proxy tab of the Settings page with a proxy auto-config URL that contains the user's name](/images/panel/settings-web-proxy.png)

## From the command line

```yaml
    environment:
      PROXY_PAC_URL: https://proxy.example.com/%{U}.pac
```

The address must start with `http://` or `https://` and contain no spaces, double quotes or backslashes. Set in the environment, it overrides the panel, which shows the setting grayed out. ocserv receives it as `proxy-url`.

## Which clients use it

ocserv sends the address in the `X-CSTP-MSIE-Proxy-Pac-URL` header, which is meant for Cisco Secure Client and AnyConnect. The OpenConnect client receives it and passes it to its connection script as `CISCO_PROXY_PAC`, but neither the standard vpnc-script nor its Windows counterpart does anything with it, so with OpenConnect set the proxy in the system or the browser. To see that a client gets the address, connect with `openconnect -v` and look for the header among the ones the server sends at the start of the session:

```text
X-CSTP-MSIE-Proxy-Pac-URL: https://proxy.example.com/alice.pac
```
