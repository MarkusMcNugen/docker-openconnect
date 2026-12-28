"""The portal's page of a file share without a browser, for tests/run.sh and
tools/security/assess.sh. The share is the folder file_host.sh makes.

    file_share.py use|attack --portal URL --share NAME --cookie NAME=VALUE
        --account NAME --password TEXT [--connect ADDRESS] [--ca FILE] ...

`use` does what a user does there: signs in to the host, makes a folder,
uploads, replaces, renames, downloads and deletes. `attack` sends what the page
never sends: ways out of the share, uploads of another size than announced,
changes to a read-only share, requests for files from other sessions, and
unknown messages. At its end it signs the portal session out.

Each check prints PASS or FAIL, what was checked and what came of it, with tabs
between, and the last line END and how many checks there were.
"""

import argparse
import base64
import hashlib
import html
import http.client
import itertools
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.parse

# How long the portal may take for one step, in seconds.
WAIT = 60

# What is in the file outside the share.
SECRET = b"outside the share"

# How many bytes the number of an upload takes in front of a part of it.
NUMBER = 4


class Ended(Exception):
    """The server closed the socket, or took no more of it."""


def key(name):
    """An item's name as the page names it to the server."""
    return base64.urlsafe_b64encode(name).decode().rstrip("=")


def content(name, size):
    """The bytes of a file for the checks, the same for the same name."""
    return hashlib.shake_256(name.encode()).digest(size)


def masked(data, mask):
    """The data of a WebSocket frame under its mask."""
    whole = (mask * (len(data) // 4 + 1))[: len(data)]
    return (int.from_bytes(data, "big") ^ int.from_bytes(whole, "big")).to_bytes(len(data), "big")


class Site:
    """The portal at `url`, at `address` when its name resolves to none. Its
    certificate must come from `ca`, and is not checked without one."""

    def __init__(self, url, address, ca):
        parts = urllib.parse.urlsplit(url)
        self.origin = url
        self.name, self.port = parts.hostname, parts.port
        self.address = address or parts.hostname
        self.tls = None
        if parts.scheme == "https":
            self.tls = ssl.create_default_context(cafile=ca)
            if ca is None:
                self.tls.check_hostname = False
                self.tls.verify_mode = ssl.CERT_NONE

    def connect(self):
        stream = socket.create_connection((self.address, self.port), timeout=WAIT)
        return self.tls.wrap_socket(stream, server_hostname=self.name) if self.tls else stream

    def request(self, path, cookie=None, method="GET", form=None, headers=None):
        """The status, the headers and the body of the response."""
        headers = dict(headers or {})
        if cookie:
            headers["Cookie"] = cookie
        body = None
        if form is not None:
            headers["Origin"] = self.origin
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            body = urllib.parse.urlencode(form)
        connection = http.client.HTTPConnection(self.name, self.port)
        connection.sock = self.connect()
        try:
            connection.request(method, path, body, headers)
            response = connection.getresponse()
            return response.status, response.headers, response.read()
        finally:
            connection.close()


class Page:
    """The page of the share `name` in the portal session of `cookie`."""

    def __init__(self, site, name, cookie):
        self.site, self.name, self.cookie = site, name, cookie
        self.numbers = itertools.count(1)
        self.stream = site.connect()
        self.key, self.part, self.ahead, self.rules = "", 0, 0, {}
        nonce = base64.b64encode(os.urandom(16)).decode()
        request = [
            f"GET /files/{name}/socket HTTP/1.1",
            f"Host: {site.name}:{site.port}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {nonce}",
            "Sec-WebSocket-Version: 13",
            f"Origin: {site.origin}",
            f"Cookie: {cookie}",
        ]
        self.stream.sendall(("\r\n".join(request) + "\r\n\r\n").encode())
        reply = b""
        while not reply.endswith(b"\r\n\r\n"):
            byte = self.stream.recv(1)
            if not byte:
                break
            reply += byte
        self.status = int(reply.split()[1]) if reply else 0

    def frame(self, kind, data, mask=True):
        length = len(data)
        if length < 126:
            size = bytes([length])
        elif length < 65536:
            size = bytes([126]) + length.to_bytes(2, "big")
        else:
            size = bytes([127]) + length.to_bytes(8, "big")
        if mask:
            four = os.urandom(4)
            size = bytes([size[0] | 128]) + size[1:] + four
            data = masked(data, four)
        try:
            self.stream.sendall(bytes([128 | kind]) + size + data)
        except OSError as error:
            raise Ended(str(error)) from error

    def text(self, text, mask=True):
        self.frame(1, text.encode(), mask)

    def send(self, message):
        self.text(json.dumps(message))

    def exactly(self, length):
        data = bytearray()
        while len(data) < length:
            try:
                more = self.stream.recv(min(length - len(data), 65536))
            except (ConnectionError, ssl.SSLError) as error:
                # The second one when the connection ends in the middle of TLS.
                raise Ended(str(error)) from error
            if not more:
                raise Ended("the socket closed")
            data += more
        return bytes(data)

    def next(self):
        """The server's next message."""
        while True:
            first, length = self.exactly(2)
            if length == 126:
                length = int.from_bytes(self.exactly(2), "big")
            elif length == 127:
                length = int.from_bytes(self.exactly(8), "big")
            data = self.exactly(length)
            if first & 15 == 8:
                raise Ended("the server closed the socket")
            if first & 15 == 9:
                self.frame(10, data)
            elif first & 15 == 1:
                return json.loads(data)

    def sign_in(self, account, password):
        """Signs in to the host, whose key it accepts; every message up to the
        one that says what came of it."""
        self.send({"type": "connect", "user": account, "password": password})
        told = []
        while True:
            message = self.next()
            told.append(message)
            if message["type"] == "hostkey":
                self.send({"type": "accept"})
            elif message["type"] == "connected":
                self.key = message["key"]
                self.part, self.ahead = message["part"], message["ahead"]
                self.rules = message["rules"]
                return told
            elif message["type"] in ("failed", "closed", "confirm"):
                return told

    def begin(self, work):
        """Sends a piece of work; its number."""
        number = next(self.numbers)
        self.send({"type": "work", "id": number, "work": work})
        return number

    def about(self, number):
        """The next message about the work with that number."""
        while True:
            message = self.next()
            if message.get("id") == number:
                return message

    def end(self, number):
        """What came of the work with that number, and the items it listed."""
        items = []
        while True:
            message = self.about(number)
            if message["type"] == "listed":
                items += message["items"]
            elif message["type"] not in ("go", "taken", "gone"):
                return message, items

    def do(self, work):
        return self.end(self.begin(work))[0]

    def list(self, folder=""):
        """What came of listing a folder, and its items by their names."""
        message, items = self.end(self.begin({"list": {"folder": folder}}))
        return message, {item["name"]: item for item in items}

    def upload(self, folder, name, data, replace=False, leftover=None, size=None, meanwhile=None):
        """Uploads data as the page does, no more parts ahead than it may; what
        came of it. `meanwhile` is called before the first part, with the name
        of the temporary file."""
        size = len(data) if size is None else size
        upload = {"folder": folder, "name": name, "size": size, "replace": replace, "leftover": leftover}
        number = self.begin({"upload": upload})
        message = self.about(number)
        if message["type"] != "go":
            return message
        if meanwhile:
            meanwhile(message["temporary"])
        ahead = 0
        for at in range(0, len(data), self.part):
            if ahead == self.ahead:
                message = self.about(number)
                if message["type"] != "taken":
                    return message
                ahead -= 1
            self.frame(2, number.to_bytes(NUMBER, "big") + data[at : at + self.part])
            ahead += 1
        while True:
            message = self.about(number)
            if message["type"] != "taken":
                return message

    def last(self):
        """Why the page ended, once the server has closed the socket."""
        why = "no reason given"
        try:
            while True:
                message = self.next()
                if message["type"] == "closed":
                    why = message["message"]
        except Ended:
            return why

    def file(self, item, name="file", how="download", **request):
        """The response to a request for a file in this session, or in the one
        of another cookie."""
        address = f"/files/{request.pop('share', self.name)}/{how}/{request.pop('key', self.key)}/{item}/{name}"
        return self.site.request(address, request.pop("cookie", self.cookie), **request)

    def close(self):
        self.stream.close()


class Report:
    def __init__(self):
        self.count = 0

    def check(self, name, holds, detail=""):
        self.count += 1
        words = " ".join(str(detail).split())
        print("PASS" if holds else "FAIL", name, words, sep="\t", flush=True)

    def refused(self, name, tries):
        """Checks that each of the tries, a name and what came of it, was
        refused with a reason."""
        through = [f"{tried!r}: {message}" for tried, message in tries if message.get("type") != "problem"]
        self.check(name, not through, "; ".join(through) or f"{len(tries)} tried, such as: {tries[0][1]['message']}")


def opened(site, options, share, report):
    """The page of a share, signed in to its host."""
    page = Page(site, share, options.cookie)
    report.check("the page's socket opens", page.status == 101, page.status)
    told = page.sign_in(options.account, options.password)
    report.check("the account signs in to the host", told[-1]["type"] == "connected", told[-1].get("message", "connected"))
    return page, [message for message in told if message["type"] == "hostkey"]


def use(site, options, report):
    page, keys = opened(site, options, options.share, report)
    shown = [message["fingerprint"] for message in keys]
    wanted = [options.fingerprint] if options.fingerprint else []
    report.check("a new host's key is shown with its fingerprint", shown == wanted, shown or "no key shown")
    _message, top = page.list()
    report.check("the page lists the share's folder", {"plans", "kept.txt"} <= top.keys(), ", ".join(sorted(top)))

    folder, name = "Übersicht & 100% #1", "Bericht 2026.bin"
    message = page.do({"make_folder": {"folder": "", "name": folder}})
    report.check("a folder is made", message["type"] == "done", message)
    way = key(folder.encode())
    first, second = content("first", page.part * 3 + 1000), content("second", page.part + 1)
    inside = {}

    def look(temporary):
        inside.update(page.list(way)[1])
        inside["temporary"] = temporary

    message = page.upload(way, name, first, meanwhile=look)
    report.check("a file is uploaded in several parts", message["type"] == "done", message)
    temporary = inside.pop("temporary", None)
    report.check(
        "until all of it is there it has a temporary name",
        list(inside) == [temporary] and re.fullmatch(r"\.ocpanel-[\w-]+\.part", temporary or ""),
        ", ".join(inside),
    )
    _message, items = page.list(way)
    report.check(
        "then the folder has the file with its size and nothing else",
        {name: len(first)} == {listed: item["size"] for listed, item in items.items()},
        ", ".join(items),
    )
    item = f"{way}.{key(name.encode())}"
    status, headers, body = page.file(item)
    report.check(
        "the file is downloaded as it was uploaded",
        (status, body) == (200, first) and headers["Content-Disposition"].startswith("attachment;"),
        f"{status}, {len(body)} bytes, {headers['Content-Disposition']}",
    )
    status, headers, body = page.file(item, headers={"Range": f"bytes={page.part}-"})
    report.check(
        "a download that broke off goes on where it was",
        (status, body) == (206, first[page.part :]),
        f"{status}, {headers['Content-Range']}",
    )
    message = page.upload(way, name, second)
    report.check("a file with that name is not replaced without a question", message["type"] == "exists", message)
    message = page.upload(way, name, second, replace=True)
    status, _headers, body = page.file(item)
    report.check("and is replaced after it", (message["type"], body) == ("done", second), f"{message}, {len(body)} bytes")

    message = page.do({"rename": {"item": item, "name": "Bericht.txt"}})
    report.check("a file gets another name", message["type"] == "done", message)
    page.do({"make_folder": {"folder": way, "name": "2026"}})
    item = f"{way}.{key(b'Bericht.txt')}"
    message = page.do({"rename": {"item": item, "name": "2026"}})
    report.check("but none that is taken", message["type"] == "problem", message.get("message", message))
    status, headers, _body = page.file(item, how="open")
    report.check(
        "a text opens in a tab of its own",
        (status, headers["Content-Type"]) == (200, "text/plain; charset=utf-8"),
        f"{status}, {headers['Content-Type']}, {headers['Content-Disposition']}",
    )
    message = page.do({"delete": {"item": way}})
    _message, top = page.list()
    report.check("the folder is deleted with everything in it", message["type"] == "done" and folder not in top, message)
    page.close()

    again, keys = opened(site, options, options.share, report)
    report.check("the accepted host key is remembered", not keys, f"{len(keys)} keys shown")
    again.close()


def attack(site, options, report):
    page = Page(site, options.share, options.cookie)
    page.begin({"list": {"folder": ""}})
    told = page.sign_in(options.account, options.password)
    types = [message["type"] for message in told]
    report.check(
        "work sent before the sign-in is not done", types[-1] == "connected" and "listed" not in types, " ".join(types)
    )
    before = sorted(page.list()[1])
    ways_out(page, report)
    names(page, options, report)
    links(page, report)
    uploads(page, report)
    after = sorted(page.list()[1])
    report.check("after all of that the folder is as it was", after == before, ", ".join(sorted(set(before) ^ set(after))))
    downloads(site, page, options, report)
    page.close()
    status = 200
    for _try in range(50):
        status, _headers, _body = page.file(key(b"kept.txt"))
        if status != 200:
            break
        time.sleep(0.2)
    report.check("once the page is closed its files are not downloaded", status == 410, status)

    ends(site, options, report)
    read_only(site, options, report)
    guesses(site, options, report)
    sign_out(site, options, report)


def ways_out(page, report):
    """Items that no listing has, each a way out of the share."""
    ways = [key(way) for way in (b"..", b".", b"../outside", b"/srv/outside", b"a/../../outside", b"\0", b"")]
    ways += [f"{key(b'plans')}.{key(b'..')}.{key(b'..')}.{key(b'outside')}", "..", "../outside", "Li4=", "%2e%2e"]
    ways = [way for way in ways if way]
    for what, work in (
        ("listed", lambda way: {"list": {"folder": way}}),
        ("deleted", lambda way: {"delete": {"item": way}}),
        ("renamed", lambda way: {"rename": {"item": way, "name": "climbed"}}),
        ("given a folder", lambda way: {"make_folder": {"folder": way, "name": "climbed"}}),
    ):
        report.refused(f"a way out of the share is not {what}", [(way, page.do(work(way))) for way in ways])
    tries = [(way, page.upload(way, "climbed.txt", b"climbed")) for way in ways]
    report.refused("a way out of the share takes no upload", tries)
    tries = [(way, page.file(urllib.parse.quote(way, safe=""))) for way in [*ways, "../../../../outside/secret.txt"]]
    through = [way for way, (status, _headers, body) in tries if status < 400 or SECRET in body]
    statuses = sorted({status for _way, (status, _headers, _body) in tries})
    report.check("a way out of the share is not downloaded", not through, f"{through or statuses}")
    message = page.do({"delete": {"item": ""}})
    report.check("nor is the share's own folder deleted", message["type"] == "problem", message.get("message", message))


def names(page, options, report):
    """New names that lead to another folder, or that no item can have."""
    new = ["", ".", "..", "../climbed", "a/b", "/srv/outside/climbed", "a\0b", "a\nb", "x" * 300]
    if options.over == "smb":
        new += ["a\\b", "a:b", "a*", "con", "aux.txt", "a "]
    kept = key(b"kept.txt")
    for what, work in (
        ("a new folder", lambda name: page.do({"make_folder": {"folder": "", "name": name}})),
        ("a file that is there", lambda name: page.do({"rename": {"item": kept, "name": name}})),
        ("an upload", lambda name: page.upload("", name, b"climbed")),
    ):
        report.refused(f"a wrong name is refused for {what}", [(name, work(name)) for name in new])


def links(page, report):
    """Links from the share to a folder outside it, which the account may
    write."""
    folder, file = key(b"to-outside"), key(b"to-secret")
    inside = f"{folder}.{key(b'secret.txt')}"
    report.refused(
        "a link that leads out of the share is not followed",
        [
            ("listed", page.list(folder)[0]),
            ("given a folder", page.do({"make_folder": {"folder": folder, "name": "climbed"}})),
            ("given a file", page.upload(folder, "climbed.txt", b"climbed")),
            ("renamed in", page.do({"rename": {"item": inside, "name": "climbed"}})),
            ("deleted in", page.do({"delete": {"item": inside}})),
            ("written through", page.upload("", "to-secret", b"climbed", replace=True)),
        ],
    )
    replies = [page.file(item, how=how) for item in (inside, file) for how in ("download", "open")]
    report.check(
        "and shows no file",
        all(status >= 400 and SECRET not in body for status, _headers, body in replies),
        [status for status, _headers, _body in replies],
    )


def uploads(page, report):
    """Uploads that name another file as their temporary one, or are of another
    size than announced."""
    others = ["kept.txt", "to-secret", "../outside/secret.txt", ".ocpanel-/../kept.txt.part", ".ocpanel-.part"]
    tries = [(other, page.upload("", "leftover.txt", b"climbed", leftover=other)) for other in others]
    report.refused("an upload removes no file but a temporary one", tries)
    limit = page.rules["upload_limit"]
    if limit is not None:
        message = page.upload("", "large.bin", b"", size=limit + 1)
        report.check("a file above the limit is refused", message["type"] == "problem", message.get("message", message))
    message = page.upload("", "longer.txt", b"longer", size=5)
    report.check("so is one longer than announced", message["type"] == "problem", message.get("message", message))
    page.frame(2, (900000).to_bytes(NUMBER, "big") + b"a part of no upload")
    number = page.begin({"upload": {"folder": "", "name": "many.txt", "size": 5000, "replace": False, "leftover": None}})
    message = page.about(number)
    for _part in range(1000):
        page.frame(2, number.to_bytes(NUMBER, "big") + b"a")
    page.send({"type": "stop", "id": number})
    message, _items = page.end(number)
    report.check("an upload with more parts ahead than it may have ends", message["type"] == "stopped", message)


def downloads(site, page, options, report):
    """Requests for a file by who has no right to it, and files with scripts."""
    kept = key(b"kept.txt")
    status, _headers, body = page.file(kept)
    report.check("the page's own session gets a file", (status, body) == (200, b"kept\n"), f"{status}, {body[:20]!r}")
    made_up = key(os.urandom(32))
    wrong = {
        "no session": {"cookie": None},
        "another user's session": {"cookie": options.other_cookie},
        "a made-up session": {"cookie": f"{options.cookie.split('=')[0]}={made_up}"},
        "a made-up key": {"key": made_up},
        "the page of another share": {"share": options.read_only},
    }
    replies = {who: page.file(kept, **request) for who, request in wrong.items()}
    through = [who for who, (status, _headers, body) in replies.items() if status not in (403, 410) or b"kept\n" in body]
    report.check(
        "and nobody else does", not through, through or ", ".join(f"{who}: {reply[0]}" for who, reply in replies.items())
    )
    for name in ("page.html", "picture.svg"):
        status, headers, _body = page.file(key(name.encode()), name, "open")
        kept_only = headers["Content-Disposition"].startswith("attachment;")
        report.check(
            f"{name}, which has a script, is one to keep and never shown",
            kept_only and headers["Content-Type"] == "application/octet-stream" and nosniff(headers),
            f"{status}, {headers['Content-Type']}, {headers['Content-Disposition']}",
        )
    status, headers, _body = page.file(key(b"markup.txt"), "markup.txt", "open")
    policy = headers["Content-Security-Policy"]
    report.check(
        "a text with a script in it is shown as text, under a policy that admits none",
        headers["Content-Type"] == "text/plain; charset=utf-8"
        and nosniff(headers)
        and policy.startswith("default-src 'none';")
        and "script-src" not in policy,
        f"{headers['Content-Type']}, {policy}",
    )
    if options.over == "smb":
        return  # Samba opens no file whose name has a line break in it.
    [item] = [item for name, item in page.list()[1].items() if name.startswith("header")]
    status, headers, _body = page.file(item["key"])
    report.check(
        "a file's name adds no header",
        status == 200 and headers["Set-Cookie"] is None and len(headers.get_all("Content-Disposition")) == 1,
        f"{status}, {headers['Content-Disposition']}",
    )


def nosniff(headers):
    return headers["X-Content-Type-Options"] == "nosniff"


def ends(site, options, report):
    """What ends a page and no other with it: messages the server does not
    know, frames no browser sends, and work without end."""
    texts = ["", "none", "[]", "{}", "[" * 100000, '{"type":"run"}', '{"type":"work"}', '{"type":"done","id":1}']
    uploads = [
        {"upload": {"folder": "", "name": "odd.txt", "size": size, "replace": False, "leftover": None}}
        for size in (-1, 2**64, "5", None)
    ]
    works = [{}, {"run": {"command": "id"}}, {"list": {"folder": "", "name": "a"}}, {"list": {"folder": 1}}, *uploads]
    texts += [json.dumps({"type": "work", "id": 1, "work": work}) for work in works]
    frames = [(1, text.encode()) for text in texts] + [(2, b""), (2, b"\0\0\0")]
    kept = []
    for kind, data in frames:
        page = Page(site, options.share, options.cookie)
        page.frame(kind, data)
        message = page.last()
        if message != "This page is out of date. Reload it.":
            kept.append(f"{data[:60]!r}: {message}")
        page.close()
    report.check("an unknown message ends the page", not kept, "; ".join(kept) or f"{len(frames)} tried")

    for what, send in (
        ("a message larger than any part of an upload", lambda page: page.text(" " * 400000)),
        ("a frame no browser sends", lambda page: page.text('{"type":"active"}', mask=False)),
    ):
        page = Page(site, options.share, options.cookie)
        page.sign_in(options.account, options.password)
        try:
            send(page)
        except Ended:
            pass
        # Returns once the socket is closed, and fails the run when it stays open.
        report.check(f"{what} ends the page", True, page.last())
        page.close()

    page = Page(site, options.share, options.cookie)
    page.sign_in(options.account, options.password)
    left, refused, came = set(), 0, "the page goes on"
    try:
        for _piece in range(1000):
            left.add(page.begin({"list": {"folder": ""}}))
        while left:
            message = page.next()
            if message["type"] == "closed":
                came = message["message"]
            elif message["type"] in ("done", "problem"):
                left.discard(message["id"])
                refused += message["type"] == "problem"
    except Ended:
        left.clear()
    page.close()
    report.check(
        "a thousand pieces of work at once are each done or refused, or end the page",
        not left and came in ("the page goes on", "The page has too much going at once."),
        f"{refused} refused, {came}",
    )

    page = Page(site, options.share, options.cookie)
    page.sign_in(options.account, options.password)
    message, items = page.list()
    report.check("and the next page opens as before", message["type"] == "done" and "kept.txt" in items, message)
    page.close()


def read_only(site, options, report):
    page = Page(site, options.read_only, options.cookie)
    told = page.sign_in(options.account, options.password)
    rules = told[-1].get("rules", {})
    report.check("the read-only share opens as one", rules.get("read_only") is True, told[-1].get("message", rules))
    kept = key(b"kept.txt")
    report.refused(
        "and takes no change, whatever the page sends",
        [
            ("folder", page.do({"make_folder": {"folder": "", "name": "changed"}})),
            ("rename", page.do({"rename": {"item": kept, "name": "changed.txt"}})),
            ("delete", page.do({"delete": {"item": kept}})),
            ("upload", page.upload("", "changed.txt", b"changed")),
            ("replace", page.upload("", "kept.txt", b"changed", replace=True)),
            ("leftover", page.upload("", "changed.txt", b"changed", leftover=".ocpanel-a.part")),
        ],
    )
    status, _headers, body = page.file(kept)
    report.check("its files are as they were", (status, body) == (200, b"kept\n"), f"{status}, {body[:20]!r}")
    page.close()


def guesses(site, options, report):
    page = Page(site, options.share, options.cookie)
    told = []
    while not told or told[-1] == "failed":
        told.append(page.sign_in(options.account, "a guess")[-1]["type"])
    report.check("a page ends after a few wrong passwords", told[-1] == "closed" and len(told) <= 3, " ".join(told))
    page.close()


def sign_out(site, options, report):
    page = Page(site, options.share, options.cookie)
    page.sign_in(options.account, options.password)
    _status, _headers, body = site.request("/", options.cookie)
    found = re.search(r'name="csrf" value="([^"]+)"', body.decode())
    form = {"csrf": html.unescape(found[1]) if found else ""}
    site.request("/logout", options.cookie, "POST", form)
    why = page.last()
    report.check("signing out of the portal ends the page", why == "You signed out of the portal.", why)
    status, _headers, body = page.file(key(b"kept.txt"))
    report.check("and its files", status in (403, 410) and b"kept\n" not in body, status)
    again = Page(site, options.share, options.cookie)
    report.check("and the session opens no other", again.status == 403, again.status)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", maxsplit=1)[0])
    parser.add_argument("what", choices=["use", "attack"])
    parser.add_argument("--portal", required=True, help="the portal's address, such as https://vpn.example.com:8444")
    parser.add_argument("--connect", help="the address to connect to, when the portal's name does not resolve")
    parser.add_argument("--ca", help="the certificate of the CA the portal's own must come from")
    parser.add_argument("--share", required=True, help="the share's name in the panel")
    parser.add_argument("--over", choices=["sftp", "smb"], required=True)
    parser.add_argument("--cookie", required=True, help="the portal session's cookie, NAME=VALUE")
    parser.add_argument("--account", required=True, help="the account's name on the host")
    parser.add_argument("--password", required=True, help="and its password there")
    parser.add_argument("--fingerprint", help="use: the fingerprint of a host key that is not accepted yet")
    parser.add_argument("--read-only", help="attack: the name of a read-only share of the same folder")
    parser.add_argument("--other-cookie", help="attack: the cookie of another VPN user's portal session")
    options = parser.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")
    report = Report()
    site = Site(options.portal, options.connect, options.ca)
    try:
        {"use": use, "attack": attack}[options.what](site, options, report)
    except Exception as error:
        report.check("every check runs", False, f"{type(error).__name__}: {error} at line {error.__traceback__.tb_lineno}")
        raise
    finally:
        print("END", report.count, sep="\t", flush=True)


main()
