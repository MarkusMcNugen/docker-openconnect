"""Checks the findings of assess.sh's scanners against the accepted list.

judge.py REPORTS ACCEPTED

Reads ZAP's reports of the portal, the web apps' port, an app at its own host
name, the panel and its Log streaming page, nuclei's and nikto's of each port,
all three of the portal's page inside the VPN, and semgrep's, from REPORTS,
and prints one line per finding: accepted, with the reason, or not accepted. A
ZAP alert is judged once per address it was raised at. Exits 1 when a finding
is not accepted or a report is missing, since a scan that wrote nothing has not
shown there is nothing.

ACCEPTED has one accepted finding a line: the tool, the finding's id, where
it may occur and the reason, separated by tabs; lines starting with # are
comments. A ZAP id is the alert's plugin id, a nuclei id its template, with
the matcher after a colon when the template names one, a nikto id its test
and a semgrep id its rule. Where is a regular expression searched in the
finding's address, or for semgrep in its path and line; .* accepts the id
anywhere. An accepted line no finding matched is reported, so the list can
lose it.
"""

import json
import os
import re
import sys

# The ports nuclei and nikto scan, and the portal's page inside the VPN.
SITES = ("4443", "8443", "8444", "8447", "8448", "inside")


def accepted_list(path):
    rows = []
    with open(path, encoding="utf-8") as lines:
        for number, line in enumerate(lines, 1):
            text = line.rstrip("\n")
            if not text.strip() or text.lstrip().startswith("#"):
                continue
            fields = [field.strip() for field in text.split("\t")]
            if len(fields) != 4 or not all(fields):
                raise SystemExit(f"{path}:{number}: expected tool, id, where and reason, separated by tabs")
            tool, ident, where, reason = fields
            rows.append({"tool": tool, "id": ident, "where": re.compile(where), "text": where,
                         "reason": reason, "used": 0})
    return rows


def read_json(path):
    with open(path, encoding="utf-8") as stream:
        return json.load(stream)


def zap_findings(reports, missing):
    for label in ("portal", "apps", "named", "panel", "log-streaming", "inside"):
        path = os.path.join(reports, f"zap-{label}.json")
        if not os.path.exists(path):
            missing.append(path)
            continue
        for site in read_json(path).get("site", []):
            for alert in site.get("alerts", []):
                instances = alert.get("instances") or [{"uri": site.get("@name", ""), "method": ""}]
                for instance in instances:
                    where = f"{instance.get('method', '')} {instance.get('uri', '')}".strip()
                    yield ("zap", str(alert.get("pluginid", "")), alert.get("riskdesc", ""),
                           alert.get("alert", ""), where)


def nuclei_findings(reports, missing):
    for site in SITES:
        path = os.path.join(reports, f"nuclei-{site}.jsonl")
        if not os.path.exists(path):
            missing.append(path)
            continue
        with open(path, encoding="utf-8") as lines:
            for line in lines:
                if not line.strip():
                    continue
                result = json.loads(line)
                info = result.get("info", {})
                ident = result.get("template-id", "")
                if result.get("matcher-name"):
                    ident += ":" + result["matcher-name"]
                extracted = ",".join(result.get("extracted-results") or [])
                name = info.get("name", "") + (f" [{extracted}]" if extracted else "")
                yield ("nuclei", ident, info.get("severity", ""), name, result.get("matched-at", ""))


def nikto_findings(reports, missing):
    for site in SITES:
        path = os.path.join(reports, f"nikto-{site}.json")
        if not os.path.exists(path):
            missing.append(path)
            continue
        data = read_json(path)
        hosts = data if isinstance(data, list) else [data]
        for host in hosts:
            for item in host.get("vulnerabilities", []):
                where = f"{item.get('method', '')} :{site}{item.get('url', '')}".strip()
                yield ("nikto", str(item.get("id", "")), "", item.get("msg", ""), where)


def semgrep_findings(reports, missing):
    path = os.path.join(reports, "semgrep.json")
    if not os.path.exists(path):
        missing.append(path)
        return
    data = read_json(path)
    for result in data.get("results", []):
        extra = result.get("extra", {})
        message = " ".join(extra.get("message", "").split())[:120]
        where = f"{result.get('path', '')}:{result.get('start', {}).get('line', '')}"
        yield ("semgrep", result.get("check_id", ""), extra.get("severity", ""), message, where)
    print(f"semgrep: {len(data.get('errors', []))} files or rules it could not read, as semgrep.json lists")


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: judge.py REPORTS ACCEPTED")
    reports, accepted_path = sys.argv[1], sys.argv[2]
    accepted = accepted_list(accepted_path)
    missing = []
    findings = {}
    for source in (zap_findings, nuclei_findings, nikto_findings, semgrep_findings):
        for finding in source(reports, missing):
            findings[finding] = findings.get(finding, 0) + 1
    refused = 0
    for (tool, ident, severity, name, where), count in findings.items():
        times = f" ({count} times)" if count > 1 else ""
        row = next((row for row in accepted
                    if row["tool"] == tool and row["id"] == ident and row["where"].search(where)), None)
        if row:
            row["used"] += count
            print(f"accepted {tool} {ident} {where}{times}: {row['reason']}")
        else:
            refused += count
            print(f"not accepted {tool} {ident} {severity} {name} at {where}{times}")
    for path in missing:
        print(f"missing report {path}")
    for row in accepted:
        if not row["used"]:
            print(f"no finding matched accepted {row['tool']} {row['id']} {row['text']}")
    total = sum(findings.values())
    print(f"{total} findings: {total - refused} accepted, {refused} not accepted; {len(missing)} reports missing")
    return 1 if refused or missing else 0


if __name__ == "__main__":
    sys.exit(main())
