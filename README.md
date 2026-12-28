<div align="center">

<img src="https://raw.githubusercontent.com/MarkusMcNugen/docker-openconnect/main/wiki/static/logo.svg" alt="OpenConnect logo" width="128"/>

# OpenConnect VPN Server

**A VPN server for Docker with an admin panel in the browser and safe default settings.**

[![Docker Pulls](https://img.shields.io/docker/pulls/markusmcnugen/openconnect?style=flat-square)](https://hub.docker.com/r/markusmcnugen/openconnect)
[![Publish](https://img.shields.io/github/actions/workflow/status/MarkusMcNugen/docker-openconnect/publish.yml?branch=main&label=publish&style=flat-square)](https://github.com/MarkusMcNugen/docker-openconnect/actions/workflows/publish.yml)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue.svg?style=flat-square)](https://github.com/MarkusMcNugen/docker-openconnect/blob/main/LICENSE)

**[Manual](https://docs.ocpanel.app/)** | [Install](https://docs.ocpanel.app/docs/get-started/install-with-docker/) | [Environment variables](https://docs.ocpanel.app/docs/reference/environment-variables/) | [About this image](https://wiki.variablyconstant.com/docker-openconnect/) | [Docker Hub](https://hub.docker.com/r/markusmcnugen/openconnect) | [Changelog](https://github.com/MarkusMcNugen/docker-openconnect/blob/main/CHANGELOG.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/MarkusMcNugen/docker-openconnect/main/wiki/static/images/readme/dashboard-dark.png">
  <img src="https://raw.githubusercontent.com/MarkusMcNugen/docker-openconnect/main/wiki/static/images/readme/dashboard.png" alt="The dashboard of the admin panel with the state of the VPN server, the connected sessions, the traffic of the last day, and the menu with all pages" width="900">
</picture>

This image runs [ocserv](https://ocserv.openconnect-vpn.net/), the VPN server of the OpenConnect project. Your users connect with OpenConnect or with Cisco Secure Client (AnyConnect) from Windows, macOS, Linux, Android, iPhone and iPad. You manage the server in the browser with [ocpanel](https://ocpanel.app), or with variables in your compose file.

</div>

---

<details>
<summary><b>Table of contents</b></summary>

- [Features](#features)
- [Quick start](#quick-start)
- [Settings](#settings)
- [Security](#security)
- [Upgrade from version 1](#upgrade-from-version-1)
- [Documentation](#documentation)
- [Build and test the image](#build-and-test-the-image)
- [Files in this repository](#files-in-this-repository)
- [Credits](#credits)
- [Use of AI tools](#use-of-ai-tools)
- [License](#license)
- [Contributing](#contributing)

</details>

---

## Features

<details open>
<summary><b>What you get</b></summary>

- Always the newest version of ocserv. A new version is [published within a day](https://wiki.variablyconstant.com/docker-openconnect/guide/how-the-image-stays-current/), after it has passed [more than 2,000 checks](https://wiki.variablyconstant.com/docker-openconnect/guide/tests/).
- Send all IPv4 and IPv6 traffic and all DNS queries of your users through the VPN, or only the traffic for [some networks](https://docs.ocpanel.app/docs/network-and-firewall/tunnel-only-some-networks/).
- Use only modern encryption. With VPN clients that support it, not even [a quantum computer](https://docs.ocpanel.app/docs/protection/move-to-post-quantum-keys/) can read the recorded traffic later. If you need it, turn on [FIPS mode](https://docs.ocpanel.app/docs/server/turn-on-fips-mode/).
- Let users sign in with a password, [a code from an authenticator app](https://docs.ocpanel.app/docs/sign-in/add-two-factor-login/), [a certificate](https://docs.ocpanel.app/docs/sign-in/sign-in-with-certificates/), or [their company account](https://docs.ocpanel.app/docs/sign-in/sign-in-with-radius-or-oidc/).
- Manage users, [firewall rules](https://docs.ocpanel.app/docs/network-and-firewall/control-what-vpn-clients-reach/), certificates, [backups](https://docs.ocpanel.app/docs/server/back-up-and-restore-the-server/) and settings in the [admin panel](https://docs.ocpanel.app/docs/server/use-the-admin-panel/). You do not have to turn the panel on.
- Let users open [web apps, terminals, remote desktops and files](https://docs.ocpanel.app/docs/apps/) of your network in the browser, without a VPN client.
- Stop [password attacks](https://docs.ocpanel.app/docs/protection/stop-password-attacks/), block [countries](https://docs.ocpanel.app/docs/protection/block-countries/), and find attacks in the traffic with [Suricata](https://docs.ocpanel.app/docs/protection/detect-intrusions-with-suricata/). The server sends you [alerts](https://docs.ocpanel.app/docs/monitoring/get-alerts/) by email or chat.
- Connect other networks [with IPsec](https://docs.ocpanel.app/docs/network-and-firewall/connect-a-gateway-with-ipsec/), for example through a FortiGate or a UniFi gateway.
- Let [a second server](https://docs.ocpanel.app/docs/several-servers/set-up-failover/) take over when the first one fails.
- Run the image on computers with Intel, AMD and ARM processors, such as a Raspberry Pi.

</details>

## Quick start

You need a Linux computer with [Docker](https://docs.docker.com/engine/install/) and a DNS name for the server.

1. Save this text as `docker-compose.yml`. Replace `vpn.example.com` with the name of your server:

   ```yaml
   services:
     openconnect:
       image: markusmcnugen/openconnect:latest
       container_name: openconnect
       restart: unless-stopped
       ports:
         - "4443:4443/tcp"
         - "4443:4443/udp"
       environment:
         SRV_CN: vpn.example.com
       volumes:
         - ./config:/config
       devices:
         - /dev/net/tun:/dev/net/tun
       cap_drop: [ALL]
       cap_add: [CHOWN, DAC_OVERRIDE, FOWNER, KILL, NET_ADMIN, NET_BIND_SERVICE, NET_RAW, SETGID, SETUID]
       security_opt: ["no-new-privileges:true"]
       read_only: true
       tmpfs: [/run, /tmp]
       sysctls:
         net.ipv4.ip_forward: 1
         net.ipv6.conf.all.forwarding: 1
         net.ipv6.conf.all.disable_ipv6: 0
         net.ipv6.conf.default.disable_ipv6: 0
   ```

2. Start the server, and add a user with the name `alice`. The second command asks for a password:

   ```bash
   docker compose up -d
   docker exec -it openconnect ocpasswd -c /config/ocpasswd alice
   ```

3. If the server is behind a router, forward port 4443 in the router to the server, for both TCP and UDP.
4. Show the key pin and the secret of the server. The key pin is in the line with `server key pin for clients`:

   ```bash
   docker logs openconnect
   docker exec openconnect cat /config/camouflage-secret
   ```

5. Connect from another Linux computer. Enter your own key pin and your own secret in the command. The client recognizes your server by the key pin. Without the secret, the server looks like an empty website, so that attackers do not find it:

   ```bash
   sudo openconnect --user=alice --servercert=pin-sha256:... 'https://vpn.example.com:4443/?<secret>'
   ```

[Install With Docker](https://docs.ocpanel.app/docs/get-started/install-with-docker/) explains these steps in more detail, and how to start the server with the admin panel. [Connect Devices](https://docs.ocpanel.app/docs/connect-devices/) describes the VPN clients for all systems.

If you use Unraid, follow [Run The Image On Unraid](https://wiki.variablyconstant.com/docker-openconnect/guide/run-on-unraid/) instead.

## Settings

You can change most settings in the admin panel. Each setting also has a variable for the compose file. Most people change only these:

| Variable | Default | What it does |
|---|---|---|
| `SRV_CN` | `vpn.example.com` | The name at which your users connect. The server writes this name into its certificate. |
| `PANEL_ENABLED` | `false` | Set it to `true` to turn on the [admin panel](https://docs.ocpanel.app/docs/server/use-the-admin-panel/). |
| `LISTEN_PORT` | `4443` | The port of the VPN, for TCP and UDP. |
| `TUNNEL_MODE` | `all` | With `all`, all traffic goes through the VPN. With `split-include`, only the traffic for the networks in `TUNNEL_ROUTES` goes through the VPN. |
| `DNS_SERVERS` | `9.9.9.9,1.1.1.1` | The DNS servers that the VPN clients use. |
| `MAX_SAME_CLIENTS` | `4` | The number of devices that a user can connect at the same time. |
| `IDS_ENABLED` | `true` | Set it to `false` to turn off Suricata. It needs about 0.5 GB of memory. |

[Environment Variables](https://docs.ocpanel.app/docs/reference/environment-variables/) describes all variables. For an option of ocserv that has no variable of its own, write `OCSERV_CONF_` and the name of the option, as described in [Customize ocserv](https://docs.ocpanel.app/docs/server/customize-ocserv/).

## Security

- We compile ocserv from its source code. If the signature of the source code is not from the developer of ocserv, the build stops.
- The container does not need `--privileged`. It is read-only, and it has only the rights that are in the compose file.
- The processes that talk to VPN clients run without root rights and can use only a few functions of the Linux kernel.
- The firewall in the container blocks every connection that you have not allowed. VPN clients cannot connect to each other.
- Each image is [checked for known vulnerabilities](https://wiki.variablyconstant.com/docker-openconnect/guide/security-checks/) with Trivy, ZAP and testssl.sh before it is published.

The [security model](https://docs.ocpanel.app/docs/background/security-model/) explains how the server is protected.

## Upgrade from version 1

You can use your data folder from version 1 with the current version. Your users, certificates and keys stay the same. [Upgrade From Version 1](https://wiki.variablyconstant.com/docker-openconnect/guide/upgrade-from-1x/) explains what happens to your old configuration, and what you should change.

## Documentation

- The [manual of ocpanel](https://docs.ocpanel.app/) describes how to install, use and maintain the server. The steps for this image are on the tab **Docker** of each page.
- The [wiki of this image](https://wiki.variablyconstant.com/docker-openconnect/) describes only the image itself: Unraid, the upgrade from version 1, the updates and the tests. Its pages are in the folder [`wiki/`](https://github.com/MarkusMcNugen/docker-openconnect/tree/main/wiki).

## Build and test the image

Run these commands in the folder of the repository:

```bash
docker build -t openconnect .
bash tests/run.sh unit
bash tests/run.sh smoke openconnect
```

The first command builds the image with the newest versions of all programs. The second one checks the scripts of the image. The third one starts the image, connects VPN clients to it, and checks all functions, which takes a few hours. [How The Image Is Tested](https://wiki.variablyconstant.com/docker-openconnect/guide/tests/) describes all tests, and [How The Image Stays Current](https://wiki.variablyconstant.com/docker-openconnect/guide/how-the-image-stays-current/#build-the-image-yourself) describes the options for the build.

The admin panel comes from the project [ocpanel](https://github.com/Variably-Constant/ocpanel). The `Dockerfile` contains the version of ocpanel and the checksum of its source code. To build the image with your own copy of ocpanel, add `--build-context ocpanel=<folder>`.

## Files in this repository

| Path | What it contains |
|---|---|
| `Dockerfile` | The steps that build the image. |
| `VERSION` | The version of the image. The admin panel shows this number. |
| `docker-compose.yml` | An example of a compose file with all settings for a safe container. |
| `scripts/` | The scripts that look for new versions of ocserv, GnuTLS, leancrypto, strongSwan and Suricata. |
| `keys/` | The public keys with which the build checks the signatures. |
| `patches/` | [Our changes](https://wiki.variablyconstant.com/docker-openconnect/guide/how-the-image-stays-current/#what-we-change-in-ocserv) to the source code of ocserv. |
| `rootfs/` | The scripts that start the server, create its configuration and its certificates, and load the firewall. |
| `tests/` | The tests of the image. |
| `tools/security/` | The security check before each release, and the list of findings that are not a problem. |
| `.github/workflows/` | The automatic steps on GitHub that build, test and publish the image. |
| `wiki/` | The pages of the wiki. |
| `CHANGELOG.md` | The changes in each version. |

## Credits

- [ocserv](https://gitlab.com/openconnect/ocserv), by Nikos Mavrogiannopoulos and its contributors, is the VPN server in this image.
- [ocpanel](https://github.com/Variably-Constant/ocpanel) is the admin panel and the user portal. Its README names the [icons, typefaces and other works](https://github.com/Variably-Constant/ocpanel#credits) that ocpanel uses.
- [GnuTLS](https://www.gnutls.org/) and [leancrypto](https://leancrypto.org/) encrypt the connections to ocserv.
- [strongSwan](https://www.strongswan.org/) connects other networks with IPsec, and [Suricata](https://suricata.io/) looks for attacks in the traffic of the VPN clients.
- [IP Geolocation by DB-IP](https://db-ip.com): The image contains the database IP to Country Lite from DB-IP for the country rules, under the license [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
- The tests connect to the server with [OpenConnect](https://www.infradead.org/openconnect/), the VPN client.
- This image began as a fork of TommyLau's ocserv image.

The license texts of the country database and of the icons, flags and typefaces in ocpanel are in the image, in the folder `/usr/share/licenses/`.

## Use of AI tools

The author used Claude (Anthropic) via the Claude Code CLI for code development, documentation drafting and test scripting. All design decisions were made by the author. The image, its entrypoint and its tests were verified by building the image and running the unit and smoke suites against it.

## License

GPL-3.0, see [LICENSE](https://github.com/MarkusMcNugen/docker-openconnect/blob/main/LICENSE). ocserv itself is GPL-2.0-or-later.

## Contributing

Issues and pull requests are welcome at [github.com/MarkusMcNugen/docker-openconnect](https://github.com/MarkusMcNugen/docker-openconnect). Before you send a change of the scripts, run `bash tests/run.sh unit` and the smoke test.
