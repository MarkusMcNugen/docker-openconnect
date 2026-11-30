---
title: Sign In With RADIUS Or OIDC
weight: 5
---

The server can check VPN users' passwords with a RADIUS server instead of its password file, which is the usual way to Duo, Authentik, FreeIPA or Active Directory with multi-factor, and send it an accounting record of every session. It can also offer a browser login at an OpenID Connect provider beside the password, for clients that ask for single sign-on.

## RADIUS

### From the admin panel

On the **RADIUS** tab of **Settings**, set **RADIUS server** and **Shared secret**, and save. These settings wait for the next container start, so restart the container once they are saved. **Check VPN users' passwords with it** and **Send it each session's accounting** are on with a server; turn the first off to keep the password file and send accounting only.

![The RADIUS tab of the Settings page with a server and its shared secret saved, both waiting for the next start, and the password check and accounting on](/images/panel/settings-radius.png)

### From the command line

```yaml
    environment:
      RADIUS_SERVER: radius.example.com
      RADIUS_SECRET: the secret the RADIUS server shares with this server
```

### Either way

- ocserv combines no two password methods, so while the RADIUS server checks passwords, the password file and its one-time passwords are not used. A second factor is the RADIUS server's: when it replies with a challenge, as Duo can, ocserv asks the user for the code it wants.
- The server waits 10 seconds for each reply and sends a request 3 more times when none comes. A RADIUS server that waits to reply until the user approves the sign-in on their phone needs a longer **Wait for each reply**, `RADIUS_TIMEOUT`: past it, the request goes out again, which can send a second push. Other sign-ins wait while a reply is outstanding.
- `AUTH_MODE` still sets whether a certificate is needed too (`both`) or is enough alone (`either`). `certificate` asks for no password, so it does not go with the RADIUS password check.
- Each user's groups come from the Class attributes the server sends, as `OU=staff` or a bare `staff`, and their per-user and per-group settings, from the panel or `/config`, still apply.
- Accounting records go to the same host on port 1813. ocserv sends no NAS-Port, so a FreeRADIUS server must leave NAS-Port out of its `acct_unique` policy.
- The secret is written to a file only root reads, and the panel never shows it: its field stays empty, and an empty field keeps it.

## Single sign-on with OIDC

Single sign-on needs the image built with it: run `markusmcnugen/openconnect:latest-oidc`, or another `-oidc` tag, in place of `latest`. Its OIDC module brings OpenSSL's libraries, which the default image leaves out. The default image refuses the OIDC settings at start, and its Settings page shows the **Single sign-on (OIDC)** tab without taking values.

### Register the server with the provider

At the provider, create a client for the VPN that uses the authorization code flow, and give it the redirect URI `https://`, the address VPN clients connect to, and `/sso/callback`, such as `https://vpn.example.com/sso/callback`. A confidential client also gets a secret; a public one is protected by PKCE alone. The provider must respond at the address it names as its issuer.

### From the admin panel

On the **Single sign-on (OIDC)** tab of **Settings**, set **Provider's issuer**, **Client ID** and, for a confidential client, **Client secret**, and save; restart the container.

### From the command line

```yaml
    environment:
      OIDC_ISSUER: https://id.example.com/realms/vpn
      OIDC_CLIENT_ID: openconnect
      OIDC_CLIENT_SECRET: the client's secret
```

### Either way

- Clients that ask for single sign-on, Cisco Secure Client and the OpenConnect client with an external browser, log in at the provider; other clients keep the password, or the certificate `AUTH_MODE` requires.
- ocserv reads the provider's endpoints from the issuer's `/.well-known/openid-configuration`, and names the user by the `preferred_username` claim unless **Claim that names the user**, `OIDC_USER_CLAIM`, names another.
- With **Claim that lists the groups**, `OIDC_GROUPS_CLAIM`, the user's groups come from that claim and their settings files apply. No group menu is offered: a user picks a group by its address, the server's plus the group's name, which `GROUP_BY_URL` turns on.
- The redirect URI defaults to the VPN's own address, `VPN_ADDRESS` or `SRV_CN` with `LISTEN_PORT`; with camouflage on, it includes the camouflage secret as its query. Set **Redirect URI**, `OIDC_REDIRECT_URI`, to register another.
- The client's secret is written to a file only root reads, and the panel never shows it.
- ocserv fetches the provider's keys when it starts, and stops when it cannot reach the provider. So the container checks the provider first: by default it starts without the browser login when the provider cannot be reached, and passwords keep working until the next start. **When the provider cannot be reached at start**, `OIDC_UNREACHABLE`, can make it wait for the provider or start ocserv anyway.
- A provider whose certificate comes from a private CA, as a self-hosted one often does, needs that CA: put it in a file under `/config` and name the file in **Provider's CA certificate file**, `OIDC_CA_FILE`.
