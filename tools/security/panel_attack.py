#!/usr/bin/env python3
"""The Servers pages' part of the assessment: the panel of a server its owner
lost control of, and what it sends an ocpanel that shows and changes it.

panel_attack.py <folder> <port> <text>

The panel listens on ports in a row from <port>, one for each of WAYS, and
behaves on each in the way of that name:

names: every text it sends is <text>, every number the largest there is, and
the rule of its firewall is another one from the second time it is read.
long: its lists are longer than ocpanel takes, some in the reply and some
once they are read, and the others are broken off by an error that quotes one.
slow: its lists come a byte a second.
moved: it sends each request on to the next port.
elsewhere: that port, which no request may get to.
refusing: it refuses the token in lines that would look like a log's own.
other: as names, with a certificate of another CA.

<folder> has the certificates with their keys: panel.pem, and other.pem for
the last way. Each request puts a line into <folder>/requests: the way, the
method, the path, whether a token came with it, and the admin it is for.
"""

import http.server
import itertools
import json
import ssl
import sys
import threading
import time

WAYS = ("names", "long", "slow", "moved", "elsewhere", "refusing", "other")
MOST = 2**64 - 1
REFUSAL = 'no\r\n{"actor":"admin","action":"login","result":"allowed","detail":"forged"}\n\x1b[31m' + "x" * 3000
# Short enough for one reply and too long with every field ocpanel reads, too
# long for one reply, and two values whose type is wrong.
LONG = {
    "users": {"users": [{"name": "a"}] * 40000},
    "sessions": {"sessions": [{"id": 1, "user": "a"}] * 100000},
    "groups": {"groups": [{"name": "a"}] * 100000},
    "blocks": {"blocks": "x" * 900000},
    "firewall": {"applied": {"rules": [{"id": "x" * 900000}]}},
    "attack-protection/signals": {"server": {"id": "long", "name": "x" * 1100000}},
}


def rule(action, network, text):
    return {
        "id": 5, "action": action, "from": "clients", "to": {"network": network}, "service": "any",
        "enabled": True, "log": False, "remark": text, "by": text, "created": MOST,
    }


def named(part, text, reads):
    """What the ways names and other reply for a part that is read."""
    session = {name: text for name in ("user", "group", "remote_ip", "vpn_ipv4", "vpn_ipv6", "user_agent", "hostname")}
    session |= {name: MOST for name in ("id", "connected_at", "received", "sent")}
    if part == "firewall":
        first = next(reads) == 0
        rules = [rule("deny", "192.0.2.0/24", text) if first else rule("allow", "198.51.100.0/24", text)]
        return {"applied": {"rules": rules}, "changes": []}
    return {
        "sessions": {"sessions": [session]},
        "users": {"users": [
            {"name": text, "groups": [text], "locked": True},
            {"name": "../../logout", "groups": [text]},
            {"name": "scanuser", "groups": [text]},
        ]},
        "groups": {"groups": [{"name": text}]},
        "blocks": {"blocks": [{"network": text, "until": MOST, "by": text, "reason": text}]},
    }[part]


def signals(text, manager):
    """What the way names tells of attacks to the panel at <manager>: blocks of
    networks no server may have blocked and of one it may, a lockdown without
    an end, and a user whom Suricata locked and whose password was guessed."""
    networks = (
        "0.0.0.0/0", "::/0", "127.0.0.1", manager, f"{manager}/24", "198.51.100.7", "192.0.2.7", text, "45.77.0.3",
    )
    marks = {"tag": text, "list": [{"kind": "vpn", "name": name, "at": MOST} for name in ("scanuser", text)]}
    blocks = [{"network": one, "since": 1, "until": MOST, "why": text} for one in networks]
    return {
        "server": {
            "id": "names", "name": text, "now": 1, "failures": [MOST] * 100,
            "lockdown": {"since": 1, "left": MOST, "why": text},
            "blocks": {"tag": text, "list": blocks}, "locked": marks, "guessed": marks,
        },
        "have": {text: {"accounts": text}}, "acts": True,
    }


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def reply(self, status, body, to=None):
        text = json.dumps(body).encode() if body is not None else b""
        self.send_response(status)
        if to is not None:
            self.send_header("Location", to)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(text)))
        self.end_headers()
        self.wfile.write(text)

    def trickle(self):
        self.send_response(200)
        self.send_header("Content-Length", "1000")
        self.end_headers()
        for _ in range(1000):
            self.wfile.write(b" ")
            self.wfile.flush()
            time.sleep(1)

    def respond(self):
        panel = self.server
        way, text = panel.way, panel.text
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        token = "token" if self.headers.get("Authorization", "").startswith("Bearer ocp_") else "-"
        with open(panel.requests, "a", encoding="utf-8") as requests:
            requests.write(f"{way} {self.command} {self.path} {token} {self.headers.get('Ocpanel-Acting-For', '-')}\n")
        part = self.path.removeprefix("/api/v1/")
        if way == "moved":
            address = self.connection.getsockname()[0]
            self.reply(307, None, f"https://{address}:{panel.server_port + 1}{self.path}")
        elif way == "refusing":
            self.reply(403, {"title": "no", "detail": REFUSAL})
        elif part == "token":
            self.reply(200, {"name": text, "role": "operator", "kind": "service", "expires": MOST})
        elif part == "status":
            server = {name: text for name in ("name", "ocpanel", "ocserv", "image")}
            self.reply(200, {"state": "online", "up_since": MOST, "active_sessions": MOST, "server": server})
        elif way == "slow":
            self.trickle()
        elif self.command == "GET":
            self.reply(200, LONG[part] if way == "long" else named(part, text, panel.reads))
        elif part == "attack-protection/signals":
            self.reply(200, LONG[part] if way == "long" else signals(text, self.client_address[0]))
        elif part == "users":
            entrance = {name: text for name in ("user", "address", "camouflage", "pin", "next_pin")}
            self.reply(201, entrance | {"authenticator": {"key": text}})
        else:
            self.reply(200, None)

    do_GET = do_POST = do_PATCH = do_DELETE = respond


def main():
    folder, first, text = sys.argv[1:]
    for port, way in enumerate(WAYS, int(first)):
        panel = http.server.ThreadingHTTPServer(("", port), Handler)
        panel.way, panel.text, panel.reads = way, text, itertools.count()
        panel.requests = f"{folder}/requests"
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(f"{folder}/{'other' if way == 'other' else 'panel'}.pem")
        panel.socket = context.wrap_socket(panel.socket, server_side=True)
        threading.Thread(target=panel.serve_forever).start()


main()
