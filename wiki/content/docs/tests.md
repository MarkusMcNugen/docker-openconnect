---
title: How The Image Is Tested
weight: 5
aliases: [/docs/reference/tests/]
---

Before an image is published, GitHub starts it as a real server and tests it. VPN clients connect to this server, sign in, and send data through the VPN. The tests consist of more than 2,000 checks. If one of them fails, the image is not published.

## What is tested

| Area | What the tests check |
|---|---|
| **VPN connections** | VPN clients connect with IPv4 and IPv6, and over TCP and UDP. Their internet traffic and their DNS queries go through the VPN, or only the traffic for some networks if the server is set up this way. Clients cannot connect to each other unless this is allowed. |
| **Sign-in** | Users sign in with a password, with a code from an authenticator app, with a certificate, at a RADIUS server and at an identity provider. The server refuses wrong passwords and codes, locked users and revoked certificates. |
| **Sessions** | Users stay signed in when the server restarts, and when one of its programs crashes. |
| **Admin panel** | A program uses the pages of the panel as an admin does. For example, it adds users, changes settings, issues certificates, and makes and restores backups. |
| **User portal** | Users open web apps, terminals, remote desktops and file shares. If an app needs a new code or a compliant device, it does not open without them. |
| **Firewall** | The rules for users, groups, networks, domain names and countries work. Blocked addresses cannot connect. The rules also work on computers with the older iptables. |
| **Protection against attacks** | Suricata finds and blocks attacks in the traffic. The server recognizes password attacks from many addresses. With camouflage, the server looks like an empty web server. |
| **Connections to other networks** | Other networks are connected through a VPN client or through an IPsec tunnel, and computers on both sides can open each other. |
| **Several servers** | If the first server of a failover cluster loses its network, the second one takes its place. The users stay signed in, and their VPN clients are connected again within 10 seconds. |
| **Monitoring** | The server sends alerts by webhook and by email, and provides its metrics. |
| **Updates** | A server that ran with an older version of the image starts with the new one, and its users can still connect. |

These tests run on computers with 64-bit Intel processors and on computers with 64-bit ARM processors. GitHub has no computers with 32-bit ARM processors. For these, the image runs in an emulator. There, the tests check only that all programs start and that the configuration is correct, because an emulator cannot run a VPN.

## Run the tests yourself

You need a computer with Linux, Docker or Podman, and a copy of the [repository](https://github.com/MarkusMcNugen/docker-openconnect). Run the commands in the folder of the repository. Replace `IMAGE` with the name of the image, such as `markusmcnugen/openconnect`:

| Command | What the command does |
|---|---|
| `bash tests/run.sh unit` | Checks the scripts that create the configuration and the firewall rules. This test does not start a container. |
| `bash tests/run.sh smoke IMAGE` | Starts the image and checks everything that the table above lists. This takes a few hours. |
| `bash tests/run.sh emulated IMAGE` | Checks an image for a different processor in an emulator. Set the variable `TEST_PLATFORM`, for example to `linux/arm/v7`. |
| `bash tests/run.sh security IMAGE` | Looks for vulnerabilities in the image. [How The Security Is Checked](../security-checks/) describes this test. |
| `bash tests/run.sh ocserv` | Compiles ocserv with [our changes](../how-the-image-stays-current/#what-we-change-in-ocserv), and runs the tests of the ocserv project. |

For each check, the script prints a line that begins with `PASS` or `FAIL`. At the end, it prints the number of checks. If a check has failed, the exit status is not 0.

You can change what the script does with these variables:

| Variable | What you can set |
|---|---|
| `TEST_SECTIONS` | Set it if you want to run only some parts of the smoke test, for example `TEST_SECTIONS="smoke_tunnel smoke_radius"`. The names of all parts are in the file `tests/run.sh`. They begin with `smoke_`. |
| `CONTAINER_ENGINE` | Set it to `docker` or `podman` if both are installed. Without it, the script uses Podman. |
| `SMOKE_INTERNET` | Set it to `0` if the computer has no internet connection. The script then leaves out the checks that need the internet. |
| `SMOKE_SAMPLES` | Set it to `1` if you also want to see the log of the server. |
