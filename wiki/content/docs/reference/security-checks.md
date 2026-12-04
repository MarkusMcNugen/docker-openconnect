---
title: Security Checks
weight: 7
---

What scans the image and a server of it, and when. A check fails on any finding that is neither fixed nor accepted, and each accepted finding has its reason in the repository, beside the check that accepts it.

## On every build

The publish workflow runs `tests/run.sh security` on both amd64 images after the smoke test, and keeps its reports with the run. [Tests](../tests/#security) lists what it checks: Trivy over the image, against the waivers in `tests/trivyignore`; ZAP's baseline scan of the VPN port, the admin panel, the user portal and the metrics port, against `tests/zap-baseline.conf`; and testssl.sh on the three TLS ports.

## Before a release

`tools/security/assess.sh` assesses a server of the image as the internet reaches it, with the admin panel, the user portal and the metrics port on, every client reaching it by its host name:

- ZAP spiders and actively scans the user portal signed in as a VPN user, and the admin panel signed in as the owner, kept away from the pages that sign in or out, change a password or change admins.
- nuclei and nikto scan every port signed out, on a server started again on a new volume so that nothing the active scans changed remains; the checks below run on it too.
- Checks a scanner cannot judge: the session cookies' attributes, session fixation, the origin and CSRF checks, a sign-out without the session's token, every form on the owner's pages, and one built from the handler of each route the panel takes forms on, sent again as a viewer, and those of the pages only owners see as an operator, each of which must be refused after reaching its role check, with the audit log showing no change the viewer made, path traversal, the size limits on a form and on an upload, the methods allowed, no server software named in the headers, the metrics port's answers and, last, the lockout after wrong passwords.
- semgrep reads the ocpanel source the image was built from.

`tools/security/judge.py` then holds every finding of ZAP, nuclei, nikto and semgrep against `tools/security/accepted.tsv`, which names each accepted finding, where it may occur and why it is accepted. A finding the file does not accept, a failed check or a missing report fails the assessment.

Start it from the repository's Actions tab: the **Security assessment** workflow builds the images of the chosen branch or tag, both by default, assesses each in a job of its own and keeps every report as the artifact `security-assessment-default` or `security-assessment-oidc`. An assessment takes about an hour, most of it ZAP's active scan of the panel. A run that would pass GitHub's 6-hour limit for a job runs on a test host with podman or Docker instead:

```bash
bash tools/security/assess.sh IMAGE OCPANEL_SOURCE
```

`OCPANEL_SOURCE` is the directory of the ocpanel source the image was built from: the release archive the `Dockerfile` pins, unpacked. `CONTAINER_ENGINE` chooses the engine, and `SECURITY_REPORTS` the directory for the reports, `security-assessment` in the working directory by default.

## The reports

| File | What it holds |
|---|---|
| `zap-portal.json`, `zap-panel.json` | ZAP's alerts for the portal and the panel, with each address raised at; `.html` beside each is the same for reading |
| `zap-portal.plan.txt`, `zap-panel.plan.txt` | The plan ZAP ran, the session cookie left out |
| `nuclei-PORT.jsonl` | nuclei's findings on each port |
| `nikto-PORT.json` | nikto's findings on each port |
| `semgrep.json` | semgrep's findings in the ocpanel source, and the files and rules it could not read |
| `forms.tsv`, `routes.tsv`, `roles.tsv` | The forms on the owner's pages, those built from each route's handler, and what each answered a viewer and an operator |
| `post-routes.txt`, `routes-without-forms.txt`, `routes-not-built.txt` | The routes the panel takes forms on, those no page the owner sees holds, and those no form could be built for, with why |
| `signin-panel.txt`, `signin-portal.txt` | The headers of each sign-in's answer, the cookie values left out |
| `container-zap.log`, `container.log` | The log of the server the active scans ran against, and of the server that took the rest |
