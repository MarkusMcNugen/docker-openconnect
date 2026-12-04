---
title: How The Image Stays Current
weight: 3
---

## The ocserv version

The `Dockerfile` builds whichever ocserv version `OCSERV_VERSION` names, and its default, `latest`, is resolved at build time by `scripts/latest-ocserv-version.sh`. The script reads the upstream download server's file list and picks the highest `X.Y.Z` tarball, so release candidates and other pre-releases are never chosen. The build then downloads that tarball and its signature and stops unless the signature was made by the key whose fingerprint the `Dockerfile` pins.

To build a specific version:

```bash
docker build --build-arg OCSERV_VERSION=1.6.0 -t openconnect .
```

## Patches

The build applies every file in `patches/` to the ocserv source before compiling it, and stops when one no longer applies, so a new ocserv release that changes the patched code cannot ship without the patch being checked against it.

`ocserv-worker-sigaltstack-size.patch` sizes the signal stack each worker process sets up. ocserv allocates it with the C library's `SIGSTKSZ`, a constant that musl fixes when the program is compiled, while the signal frame the kernel needs grows with the CPU's register state. On some x86-64 hosts the kernel refuses that stack, and every worker exits with `sigaltstack: Out of memory` before the TLS handshake, so no client can connect. The patch uses at least 64 KiB, and four times the minimum the kernel reports in `AT_MINSIGSTKSZ` where that is larger. The smoke test checks the server log for the error.

`ocserv-session-auth-method.patch` tells the connect and disconnect scripts how each session signed in, in `AUTH_METHOD`: `plain`, `radius`, `oidc` or `certificate`, or `certificate+` and the password method when both were required. ocserv keeps the method in its security module only, where neither the scripts nor `occtl` see it; the admin panel shows it on its Sessions, VPN users and Live events pages. The patch changes ocserv's messages between its processes, so the build installs protobuf-c's compiler to generate their code again rather than use the code the tarball ships.

`ocserv-oidc-browser-login-beside.patch` lets the single sign-on browser login sit beside the password. ocserv starts every sign-in on its first method and switches only for a certificate or Kerberos, so a browser login in `enable-auth` was never offered. With the patch, a client that announces single sign-on, or returns the token of a finished browser login, without a bearer token or a certificate, is switched to the browser login; other clients keep the password.

`ocserv-sso-form-action.patch` keeps the group a user picks by address, such as the server's address plus `/staff`, through a browser login. ocserv settles the group when the client returns the login's token, and its form names no address to return it to, so a client such as openconnect returns it to `/` and the group is lost. With the patch, the form names the address the client came to, and the token goes back there.

`ocserv-error-page-headers.patch` sends the headers `SECURITY_HEADERS` sets with every answer. ocserv adds its `included-http-headers` to its sign-in pages and a few other answers only, so its not-found page, its refusals of a sign-in or a cookie, its service-unavailable answers and the single sign-on redirect and final page went out without HSTS, the content security policy and the rest, and the not-found and unauthorized pages named no content type. With the patch every answer carries the headers, and those two pages name `text/html`. The smoke test checks a not-found answer for them.

`ocserv-dtls-priority-buffer.patch` gives room to the priority string of the UDP channel a client like GnuTLS's openconnect negotiates with a pre-shared key. ocserv builds it from `TLS_PRIORITIES` in a 256-byte buffer and cut a longer one short, so the channel's setup failed and the server ended the session; the image's own default became long enough to hit it. With the patch the buffer holds 1024 bytes. The smoke test connects such a client.

## Single sign-on

The default image is built without ocserv's OIDC module. That module's cjose and libcurl link against OpenSSL, so the default image has no OpenSSL. `OIDC=true` builds the image with the module, which the `-oidc` tags publish:

```bash
docker build --build-arg OIDC=true -t openconnect:oidc .
```

The default image refuses the OIDC settings at start, naming the `-oidc` tags.

## Publishing

`.github/workflows/publish.yml` builds the image for `linux/amd64`, `linux/arm64` and `linux/arm/v7` and publishes it to `markusmcnugen/openconnect` on Docker Hub and `ghcr.io/markusmcnugen/docker-openconnect`:

- **On every push to main**, and when run by hand.
- **Every day**, when ocserv has released a version that has no image yet. A new ocserv release is therefore published within a day.
- **Every week**, whatever ocserv did, so the Alpine packages in the image have their latest security fixes.

Each platform's image is tested before it is tagged: amd64 and arm64 run the full smoke test on native machines, connecting real OpenConnect clients through the tunnel; arm/v7, which runs only under emulation there, gets the checks that emulation allows. The image with single sign-on is built and tested for every platform beside the default one, and runs the parts of the smoke test its module reaches. The release step tags the exact images that passed.

## Tags

| Tag | Points to |
|---|---|
| `latest` | The newest build. |
| `1.6.0` (the ocserv version) | The newest build of that ocserv version. |
| `1.6` | The newest build of that ocserv minor version. |
| `sha-<commit>` | The build of one commit of this repository. |
| `latest-oidc`, `1.6.0-oidc`, `1.6-oidc`, `sha-<commit>-oidc` | The same builds with single sign-on. |

## The base image

Alpine is pinned by digest in both stages of the `Dockerfile`. Dependabot proposes new digests and new Alpine releases, and updates the workflow actions, each pinned to a commit.
