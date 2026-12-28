---
title: How The Image Stays Current
weight: 4
aliases: [/docs/explanation/how-the-image-stays-current/]
---

GitHub builds, tests and publishes the image automatically. If a program in the image has a new version, a new image is published within a day. To use it, download the image again and restart the container, as described in [Update And Remove](https://docs.ocpanel.app/docs/get-started/update-and-remove/).

## When a new image is published

| When | Why |
|---|---|
| **Every day, if there is a new version** | GitHub looks for new versions of ocserv, GnuTLS, leancrypto, strongSwan and Suricata once a day. If one of them has a new version, for example with a security fix, GitHub builds a new image. |
| **Every week** | The new image gets the latest security fixes for the other packages of Alpine Linux, on which the image is based. |
| **After each change of ours** | We have changed something in the image itself. [The changelog](https://github.com/MarkusMcNugen/docker-openconnect/blob/main/CHANGELOG.md) describes these changes. |

Each image is tested before it is published. If a test fails, nothing is published, and the last good image stays available. [How The Image Is Tested](../tests/) describes the tests.

## What is in the image

| Program | What it does | Where it comes from |
|---|---|---|
| **ocserv** | The VPN server. | We compile the newest release. Its signature must come from the developer of ocserv. |
| **GnuTLS** | Encrypts the connections of the VPN. | We compile the newest release, with leancrypto. Its signature must come from the developers of GnuTLS. |
| **leancrypto** | Adds encryption to GnuTLS that quantum computers cannot break. | We compile the newest release. Its signature must come from the developer of leancrypto. |
| **strongSwan** | Creates the IPsec tunnels to other gateways. | We compile the newest release, because Alpine Linux can get its security fixes months later. Its signature must come from the developers of strongSwan. |
| **Suricata** | Looks for attacks in the traffic of the VPN clients. | We use the newest package of Alpine Linux and check its signature. |
| **ocpanel** | The admin panel, the user portal and the firewall rules. | We compile the version that is named in the `Dockerfile`, and compare the source code with a stored checksum. |

If a signature or a checksum is not correct, the build stops.

The images of Alpine Linux and Rust that the build uses are also fixed with a checksum. If there is a new version of them, the service Dependabot suggests the change to us.

## Which tag to use

The part of the image name after the colon is called the tag. With the tag, you choose which updates you get:

| Tag | What you get |
|---|---|
| `latest` | Always the newest image. |
| `1.6` | The newest image that contains ocserv 1.6. |
| `1.6.1` | The newest image that contains exactly this version of ocserv. |
| `sha-<commit>` | Always the same image, built from one commit of the repository. You do not get updates, and no security updates either. |

Each tag also exists with `-oidc` at the end, such as `latest-oidc`. In these images, VPN users can also [sign in at an identity provider](https://docs.ocpanel.app/docs/sign-in/sign-in-with-radius-or-oidc/) in their VPN client. For this, they contain more programs, such as cURL and OpenSSL. If you do not need this function, use an image without `-oidc`.

You can get the image from two places, with the same tags:

- Docker Hub: `markusmcnugen/openconnect`
- GitHub: `ghcr.io/markusmcnugen/docker-openconnect`

The image exists for computers with 64-bit Intel and AMD processors, and for computers with 64-bit and 32-bit ARM processors, such as a Raspberry Pi.

## What we change in ocserv

Before we compile ocserv, we change its source code with the files in the folder [`patches`](https://github.com/MarkusMcNugen/docker-openconnect/tree/main/patches). If a new version of ocserv has changed one of these places itself, the build stops, and we check the change. Afterwards, ocserv's own tests run with the changed source code.

| File | What it changes |
|---|---|
| `ocserv-session-store.patch` | ocserv saves the open sessions. After a restart, VPN clients connect again without a new sign-in, in a failover cluster also at another server. The saved files contain only checksums of the sign-in cookies, and not the cookies themselves. |
| `ocserv-unknown-udp-session.patch` | If a server fails and another server takes over its address, ocserv tells the VPN clients that their old connection has ended. They then connect again within a few seconds. Without this change, clients that use UDP notice the failure only after about a minute. |
| `ocserv-worker-tun-bursts.patch` | ocserv processes many packets in one step. This makes the VPN [faster](https://docs.ocpanel.app/docs/server/make-the-vpn-faster/). |
| `ocserv-camouflage-check.patch` | A server with [camouflage](https://docs.ocpanel.app/docs/protection/hide-the-server-with-camouflage/) replies like an empty web server to everyone who does not know its secret. Without this change, an attacker could find out with an invented cookie that the server is a VPN. Users who sign in with a certificate and a password could not connect. |
| `ocserv-session-device-certificate.patch` | ocserv asks each device for a certificate, whichever way the user signs in. With this certificate, the admin panel can [check whether the device is compliant](https://docs.ocpanel.app/docs/sign-in/require-a-compliant-device/). |
| `ocserv-session-auth-method.patch` | ocserv tells the admin panel how each user has signed in, for example with a password or a certificate. The panel shows this at the session. |
| `ocserv-oidc-browser-login-beside.patch` | Users can choose between their password and the sign-in at an identity provider. Without this change, ocserv offers only the first of the two. |
| `ocserv-sso-form-action.patch` | A user who connects to the address of a group, such as `vpn.example.com/staff`, keeps this group after the sign-in at an identity provider. |
| `ocserv-error-page-headers.patch` | Error pages contain the same security headers as all other pages. |
| `ocserv-log-one-line.patch` | Each message takes only one line in the log. Without this change, an attacker could write false lines into the log with a user name that contains a line break. |
| `ocserv-dtls-legacy-off.patch` | [FIPS mode](https://docs.ocpanel.app/docs/server/turn-on-fips-mode/) can turn off the older UDP connection of Cisco clients. Without this change, ocserv turns it on again, and some clients then use encryption that FIPS mode does not allow. |
| `ocserv-dtls-priority-buffer.patch` | ocserv accepts a longer list of encryption methods for the UDP connection. The list of this image is longer than the original limit. |
| `ocserv-sha2-crypt-on-musl.patch` | The command `ocpasswd` stores passwords as SHA-256 hashes. Without this change, it uses the weaker MD5 on Alpine Linux. |
| `ocserv-worker-sigaltstack-size.patch` | ocserv gives its processes enough memory for signals. Without this change, no client can connect if the computer has certain newer processors. |

## Build the image yourself

Download the repository, and run this command in its folder. It uses the newest version of each program:

```bash
docker build -t openconnect .
```

With these options, you can change what the image contains:

| Option | What it does |
|---|---|
| `--build-arg OCSERV_VERSION=1.6.1` | Uses exactly this version of ocserv. `GNUTLS_VERSION`, `LEANCRYPTO_VERSION` and `STRONGSWAN_VERSION` do the same for the other programs. |
| `--build-arg OIDC=true` | Builds the image in which users can sign in at an identity provider. |
