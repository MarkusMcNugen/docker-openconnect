---
title: How The Security Is Checked
weight: 6
aliases: [/docs/reference/security-checks/]
---

Security scanners examine each image before it is published. Before each release, there is also a much longer check. It starts a complete server and attacks it, as an attacker on the internet would.

If a check finds a problem, we correct it. If a finding is not a problem for this image, for example because the image does not use the vulnerable function, we write down the reason in the repository. A check passes only if each finding is corrected or has such a reason.

## Before each new image

| Scanner | What it checks |
|---|---|
| [Trivy](https://trivy.dev) | Compares all programs and libraries in the image with lists of known vulnerabilities. It also looks for passwords and private keys that do not belong in the image. The file `tests/trivyignore` contains the findings that are not a problem, with the reasons. |
| [ZAP](https://www.zaproxy.org) | Opens the pages of the VPN port, the admin panel, the user portal and the metrics of a running server, and looks for missing protection, for example against forged forms. The file `tests/zap-baseline.conf` contains the findings that are not a problem, with the reasons. |
| [testssl.sh](https://github.com/testssl/testssl.sh) | Checks the encryption of the VPN port, the admin panel and the user portal for known weaknesses. |

## Before each release

A script starts a server on which all functions are turned on: the admin panel, the user portal with web apps, terminals, remote desktops and file shares, single sign-on and the REST API. Then it attacks this server.

### Attacks with scanners

| Scanner | What it does |
|---|---|
| [ZAP](https://www.zaproxy.org) | Signs in as an owner and as a user, opens all pages of the panel, the portal and the web apps, and sends harmful data to every field that it finds. |
| [Nuclei](https://github.com/projectdiscovery/nuclei) and [Nikto](https://github.com/sullo/nikto) | Look for known vulnerabilities and wrong settings on each port, without signing in. |
| [Semgrep](https://semgrep.dev) | Reads the source code of ocpanel and looks for dangerous places in it. |

The file `tools/security/accepted.tsv` contains each finding that is not a problem, with the reason.

### Attacks that scanners cannot try

A scanner cannot tell whether a person is allowed to do something on this server. The script therefore tries these attacks itself:

| Area | What the script tries |
|---|---|
| **Rights of admins** | It sends every form of the admin panel as an admin who only has the right to look at the pages. The panel must refuse each form. |
| **Access without signing in** | It opens every address of the portal without a session. Only the sign-in pages may open. |
| **Sessions** | It uses changed and expired cookies, and sends forms from other websites. |
| **Terminals, desktops and file shares** | It opens them from other websites, tries to leave the shared folder, and tries to read the files of other users. |
| **Web apps** | It opens apps that are not allowed for the user. It also checks that an app never receives the cookies of the portal or the panel. |
| **Single sign-on, REST API and user sync** | It uses codes and tokens twice, for the wrong purpose, or with changed addresses. |
| **Passwords** | It guesses passwords from many networks. The server must lock the account and must not show whether a user name exists. |
| **Many requests at the same time** | It sends hundreds of sign-ins per second, and 200,000 packets as fast as possible. Other users must still be able to work. |
| **Camouflage** | It sends requests without the secret. No reply may show that the server is a VPN. |
| **Saved VPN sessions** | It uses changed cookies, and cookies of users who have signed out or are locked. |
| **Firewall** | It sends false DNS replies, and packets with the address of another VPN client. They must not open a connection, and must not cause another user to be locked. |
| **Several servers** | It sends false messages about attacks, and connects to the servers of a cluster without a valid certificate. |
| **Log** | It signs in with user names that look like messages of the log. They must not appear as separate messages. |

## Look at the results

GitHub stores the reports of the checks. You find them in the repository under [**Actions**](https://github.com/MarkusMcNugen/docker-openconnect/actions): for each image under **Publish image**, and for the checks before a release under **Security assessment**.

## Run the checks yourself

You need a computer with Linux, Docker or Podman, and a copy of the [repository](https://github.com/MarkusMcNugen/docker-openconnect). Use only a computer on which this can run undisturbed, because the check before a release uses all processors for several hours.

This command runs the scanners that also check each new image:

```bash
bash tests/run.sh security IMAGE
```

This command runs the check before a release:

```bash
bash tools/security/assess.sh IMAGE OCPANEL_SOURCE
```

Replace `IMAGE` with the name of the image, such as `markusmcnugen/openconnect`. Replace `OCPANEL_SOURCE` with a folder that contains the source code of ocpanel. Use the version of ocpanel that is in the image. The `Dockerfile` names it in the line `OCPANEL_VERSION`.

The first command stores its reports in the folder `security-reports`, and the second one in the folder `security-assessment`. The reports whose names end with `.html` are easy to read in a browser. To use another folder, set the variable `SECURITY_REPORTS`.
