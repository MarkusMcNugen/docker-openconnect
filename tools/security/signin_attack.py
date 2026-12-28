#!/usr/bin/env python3
"""The attack protection's part of the assessment: what someone who guesses
passwords from many networks finds out and breaks, and what someone who got an
api token can do with the signals that servers send each other.

Every sign-in comes from an address of its caller's choice, which the computer
that runs this needs to have. <port> is the panel's or the portal's.

signin_attack.py lock <host> <port> <network> <number> <name>...
    Signs in that often under each name with a wrong password, each time from
    another network, counted on from <network>. Prints for each name what came
    back, in order.
signin_attack.py compare <host> <port> <address> <password> <name>...
    Signs in 16 times under each name with that password, the names by turns.
    Prints for each what came back, whether the page is the first name's but
    for the name, and in how many milliseconds a quarter of the replies came.
signin_attack.py cookies <host> <port> <address> <name> <password> <cookie>
    Signs in with broken forms of that browser cookie, given as name=value.
    Prints for each what came back.
signin_attack.py flood <host> <port> <network> <seconds>
    Signs in as often as 32 connections at once can, under names nobody has,
    each connection from another network. Prints how many there were in a
    second, and how many of each reply.
signin_attack.py signals <host> <port> <token> <id> <home>
    Sends the server whose guard has that ID messages no server sends.
    <home> is a network that a user of the server signs in from. Prints each
    message's name and the status it got.
signin_attack.py crowd <host> <port> <token> <number>
    Sends the longest lists of every kind that a server takes, with entries as
    short as they can be, in the names of that many other servers. Prints how
    many of each status came back.
"""

import collections
import html
import http.client
import ipaddress
import itertools
import json
import re
import socket
import ssl
import statistics
import string
import sys
import threading
import time
import urllib.parse

SIGNALS = "/api/v1/attack-protection/signals"
MARKUP = '"><script>alert(1)</script>\r\n{"actor":"admin","action":"login"}'
MOST = 2**64 - 1
NOTICE = re.compile(r'<div class="callout callout-bad" role="alert"><svg.*?</svg><span>(.*?)</span>', re.S)
# How ocpanel's pages write these characters of a name.
ESCAPED = str.maketrans({one: f"&#{ord(one)};" for one in "&<>\"'"})
CONTEXT = ssl.create_default_context()
CONTEXT.check_hostname = False
CONTEXT.verify_mode = ssl.CERT_NONE


def network(first, number):
    """An address of the network that many /24s after that of <first>."""
    return str(ipaddress.ip_address(first) + 256 * number)


def connect(host, port, address):
    return http.client.HTTPSConnection(host, int(port), timeout=60, context=CONTEXT, source_address=(address, 0))


def sign_in(connection, name, password, cookie=None):
    """The status and the page a sign-in gets."""
    headers = {
        "Origin": f"https://{connection.host}:{connection.port}",
        "Content-Type": "application/x-www-form-urlencoded",
    }
    if cookie is not None:
        headers["Cookie"] = cookie
    form = urllib.parse.urlencode({"name": name, "password": password})
    connection.request("POST", "/login", form, headers)
    reply = connection.getresponse()
    return reply.status, reply.read().decode(errors="replace"), reply.headers.get("Location", "")


def told(status, page, location):
    """What a sign-in's reply tells whoever made it."""
    notice = NOTICE.search(page)
    if notice:
        return f"{status} {html.unescape(notice.group(1))}"
    return f"{status} {location}".rstrip()


def once(host, port, address, name, password, cookie=None):
    connection = connect(host, port, address)
    try:
        return sign_in(connection, name, password, cookie)
    except (http.client.HTTPException, OSError) as problem:
        return 0, "", type(problem).__name__
    finally:
        connection.close()


def in_a_row(replies):
    return ", then ".join(f"{len(list(same))} times {reply}" for reply, same in itertools.groupby(replies))


def lock(host, port, first, number, *names):
    networks = (network(first, n) for n in itertools.count())
    replies = {name: [] for name in names}
    for _ in range(int(number)):
        for name in names:
            replies[name].append(told(*once(host, port, next(networks), name, "wrong-password")))
    for name in names:
        print(f"{name}: {in_a_row(replies[name])}")


def compare(host, port, address, password, *names):
    connection = connect(host, port, address)
    found = {name: [] for name in names}
    for turn in range(16):
        # Each round begins with another name, so that none is always first.
        for name in names[turn % len(names):] + names[:turn % len(names)]:
            began = time.monotonic()
            status, page, location = sign_in(connection, name, password)
            took = (time.monotonic() - began) * 1000
            # The name stands in its field again, and the panel's page has the
            # word admin elsewhere too.
            page = page.replace(f'value="{name.translate(ESCAPED)}"', "NAME")
            found[name].append((took, told(status, page, location), page))
    first = found[names[0]][0][2]
    for name in names:
        times, replies, pages = zip(*found[name])
        same = "the same page" if set(pages) == {first} else "another page"
        print(f"{name.splitlines()[0]}: {in_a_row(replies)}; {same}; {statistics.quantiles(times)[0]:.0f} ms")


def cookies(host, port, address, name, password, cookie):
    called, value = cookie.split("=", 1)
    other = ("A" if value[0] != "A" else "B") + value[1:]
    for what, sent in {
        "another first letter": other,
        "without its last letter": value[:-1],
        "five made up before it": ".".join(["A" * len(value)] * 5 + [value]),
        "5,000 of them": ".".join([other] * 5_000),
        "dots alone": "." * 5000,
        "markup": '"><script>alert(1)</script>',
        "bytes above 127": "\xff\xfe" * 20,
        "nothing": "",
    }.items():
        print(f"{what}: {told(*once(host, port, address, name, password, f'{called}={sent}'))}")


def flood(host, port, first, seconds):
    counted, end = collections.Counter(), time.monotonic() + float(seconds)
    number = itertools.count()

    def run():
        mine = collections.Counter()
        while time.monotonic() < end:
            n = next(number)
            connection = connect(host, port, network(first, n % 100))
            try:
                for m in range(100):
                    if time.monotonic() >= end:
                        break
                    mine[told(*sign_in(connection, f"nobody-{n}-{m}", "wrong-password"))] += 1
            except (http.client.HTTPException, OSError) as problem:
                mine[type(problem).__name__] += 1
            finally:
                connection.close()
        counted.update(mine)

    running = [threading.Thread(target=run) for _ in range(32)]
    for thread in running:
        thread.start()
    for thread in running:
        thread.join()
    print(f"{sum(counted.values()) / float(seconds):.0f} a second")
    for reply, times in counted.most_common():
        print(f"{times} times {reply}")


def written(body):
    return json.dumps(body, separators=(",", ":")).encode()


def send(host, port, token, body):
    """The status a message to the signals' endpoint gets."""
    text = body if isinstance(body, bytes) else written(body)
    connection = http.client.HTTPSConnection(host, int(port), timeout=60, context=CONTEXT)
    try:
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        connection.request("POST", SIGNALS, text, headers)
        reply = connection.getresponse()
        reply.read()
        return reply.status
    except (http.client.HTTPException, OSError) as problem:
        return type(problem).__name__
    finally:
        connection.close()


def part(*entries):
    return {"tag": f"{hash(entries)}", "list": list(entries)}


def server(called, **told_too):
    return {"id": called, "name": called, "now": int(time.time()), "age": 0, "failures": [], **told_too}


def blocked(*networks):
    now = int(time.time())
    return {"tag": MARKUP, "list": [
        {"network": one, "since": now, "until": now + 86400, "why": MARKUP} for one in networks
    ]}


def signals(host, port, token, own, home):
    one = lambda called, **told_too: {"servers": [server(called, **told_too)]}
    marks = {"tag": "x", "list": [{"kind": "admin", "name": "admin", "at": MOST}]}
    for what, body in {
        "no JSON": b"{",
        "servers that are no list": {"servers": {}},
        "100,000 lists in each other": b"[" * 100_000,
        "a number below zero": one("below", failures=[-1]),
        "a fraction": one("fraction", failures=[0.5]),
        "a number above the largest": one("above", failures=[2**64]),
        "an account of an unknown kind": one("kind", strikes={"tag": "x", "list": [
            {"kind": "root", "name": "admin", "failed": 1}]}),
        "more than 1 MiB": one("long", name="x" * 1_100_000),
        "no server": {"servers": []},
        "300,000 servers": {"servers": [{}] * 300_000},
        "a server without an ID": one(""),
        "an ID of 100,000 letters": one("x" * 100_000),
        "this server's own ID": one(own, name="mirror", lockdown={"since": 1, "left": 9999, "why": "mirror"}),
        "the most failed sign-ins": one("most", failures=[MOST] * 100),
        "an ID and a name with markup": one(MARKUP, blocks=blocked("45.77.0.1")),
        "blocks of networks nobody may have blocked": one("blocks", blocks=blocked(
            "0.0.0.0/0", "::/0", "45.0.0.0/8", "127.0.0.1", "::1", "10.0.0.1", "192.168.255.1",
            socket.gethostbyname(host), home, "fe80::1", "no network", MARKUP, "", "45.77.0.2", "45.77.0.2/32",
        )),
        "an admin whom Suricata locked": one("locks", locked=marks),
        "the largest numbers": one(
            "largest", now=MOST, age=MOST,
            strikes={"tag": "x", "list": [{"kind": "vpn", "name": "nobody-here", "failed": MOST}]},
            accounts={"tag": "x", "list": [
                {"kind": "vpn", "name": "nobody-here", "networks": {MARKUP: MOST}, "providers": {"4294967295": MOST},
                 "forgotten": MOST},
            ]},
        ),
    }.items():
        print(f"{what}: {send(host, port, token, body)}")


def filled(entry, most):
    """As many of that entry as fit into so many bytes."""
    return [entry] * (most // (len(written(entry)) + 1))


def crowd(host, port, token, number):
    letters = itertools.product(string.ascii_letters + string.digits, repeat=3)
    networks = dict.fromkeys(("".join(three) for three in itertools.islice(letters, 62_000)), 1)
    marks = filled({"kind": "vpn", "name": "a", "at": 1}, 50_000)
    known = {"accounts": [{"kind": "vpn", "name": "a", "networks": networks}]}
    others = {
        "strikes": filled({"kind": "vpn", "name": "a", "failed": 1}, 200_000),
        "blocks": filled({"network": "a", "since": 1, "until": 1, "why": ""}, 200_000),
        "guessed": marks,
        "locked": marks,
    }
    counted = collections.Counter()
    for n in range(int(number)):
        for lists, tag in ((known, "x" * 100_000), (others, f"{n}")):
            parts = {what: {"tag": tag, "list": entries} for what, entries in lists.items()}
            one = server(f"crowd-{n}", name=f"crowd-{n} {'x' * 100_000}", **parts)
            counted[send(host, port, token, {"servers": [one]})] += 1
    print(", ".join(f"{times} times {status}" for status, times in counted.items()))


def main():
    what, *rest = sys.argv[1:]
    {"lock": lock, "compare": compare, "cookies": cookies, "flood": flood, "signals": signals, "crowd": crowd}[what](*rest)


main()
