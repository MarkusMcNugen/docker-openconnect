#!/usr/bin/env python3
"""The failover port's part of the assessment: what that port gives someone who
is no member of the server's cluster, or a member that may not have it, and
what someone who keeps the port busy takes from the members.

failover_attack.py requests <address> <port> [<certificate> [<request>...]]
    Sends each request that members send each other, or only those named, with
    the certificate and key in that file or without one. Prints each request's
    name and what came back, a line each.
failover_attack.py join <address> <port> <secret> <name> <kind> <version> [<folder>]
    Sends a join with the secret of a join token and prints what came back.
    <version> is none for a member that sends no version. <folder> has
    request.pem, a certificate request, and key.pem, its key; once the server
    lets the member join, member.pem is the certificate with its key.
failover_attack.py broken <address> <port>
    Sends messages no member sends, over TLS and without it, and prints how
    many of them got a reply.
failover_attack.py hold <address> <port> <seconds>
    Keeps opening connections for that long, each of which sends a byte now
    and then. Prints how many the port served at once at most, how many
    seconds the longest one lasted, how many there were, and how long the
    port took at most to end one it did not serve.
"""

import concurrent.futures
import itertools
import json
import os
import pathlib
import socket
import ssl
import sys
import time

DIGEST = "0" * 64
TERM = {"number": 1, "primary": "first", "promotion": {"how": "founded"}}
REQUESTS = {
    "status": {"term": TERM, "digest": DIGEST, "members": []},
    "pull": {
        "term": TERM, "have": {}, "log": {"length": 0, "tail": ""}, "codes": None, "outbox": [],
        "digest": DIGEST, "version": None, "image": None,
    },
    "grant": {"term": 1, "ask": {"ask": "owner"}},
    "hand_over": {"failback": False},
    "renew": {"term": TERM, "replacement": {"ca": "", "renewed": {}}, "certificate": None, "stage": "settle"},
    "sessions": {"start": "", "number": 0},
}
# A join with nothing wrong but its token.
JOIN = {
    "secret": "A" * 43, "name": "scan", "kind": "server", "host": None, "port": 8445, "request": "",
    "primary": "scan:8445", "version": None, "image": None,
}
# The start of a TLS record of 512 bytes, whose bytes never all come.
RECORD = bytes([22, 3, 1, 2, 0])
# The connections that are opened side by side to keep the port busy.
WIDE = 64
# How many seconds a connection lasts at least that the port serves: it waits
# twice as long for a handshake. One it does not serve ends as soon as it is
# accepted, which takes longer on a busy computer.
SERVED = 3


def over_tls(plain, certificate=None, highest=ssl.TLSVersion.TLSv1_3):
    """That connection under TLS, whoever the server is."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.maximum_version = highest
    if certificate:
        context.load_cert_chain(certificate)
    return context.wrap_socket(plain)


def sent(at, message, certificate=None, highest=ssl.TLSVersion.TLSv1_3):
    """What the port replies to that message, or how it ends the connection."""
    try:
        with socket.create_connection(at, 20) as plain, over_tls(plain, certificate, highest) as stream:
            stream.sendall(message)
            reply = b""
            while piece := stream.recv(65536):
                reply += piece
            return reply.decode(errors="replace").strip() or "closed"
    except OSError as error:
        return f"closed, {getattr(error, 'reason', None) or type(error).__name__}"


def line(kind, request):
    return json.dumps({kind: request}).encode() + b"\n"


def join(at, secret, name, kind, version, folder=None):
    request = JOIN | {"secret": secret, "name": name, "kind": kind, "version": None if version == "none" else version}
    if folder:
        request["request"] = pathlib.Path(folder, "request.pem").read_text(encoding="ascii")
    reply = sent(at, line("join", request))
    if folder and reply.startswith('{"joined"'):
        certificate = json.loads(reply)["joined"]["certificate"]
        key = pathlib.Path(folder, "key.pem").read_text(encoding="ascii")
        pathlib.Path(folder, "member.pem").write_text(certificate + key, encoding="ascii")
        return "joined"
    return reply


def broken():
    """Messages of a connection under TLS."""
    yield b"\n"
    yield b"\0" * 70000 + b"\n"
    yield b"GET / HTTP/1.1\r\nHost: scan\r\n\r\n"
    yield b"[" * 60000 + b"\n"
    yield b'{"sessions":' * 5000 + b"\n"
    yield b'{"sessions":{"start":"","number":-1}}\n'
    yield b'{"sessions":{"start":"","number":1e400}}\n'
    yield b'{"join":{}}\n'
    yield b'{"ocsec-mark\\n\\u001b[31m":{}}\n'
    yield b'{"' + b"ocsec-mark" * 6000 + b'":{}}\n'
    yield line("join", JOIN | {"name": "../../ocsec-mark\n"})
    yield line("join", JOIN | {"secret": "ocsec-mark\n"})
    yield line("join", JOIN | {"port": 65536})
    yield line("join", JOIN | {"extra": 1})
    yield line("join", JOIN | {"request": "x" * 65536})
    for _ in range(40):
        yield os.urandom(3000) + b"\n"


def bare(at):
    """What the port sends back to bytes that are no TLS, a connection each."""
    for message in (b"\n", b"GET / HTTP/1.1\r\n\r\n", RECORD + os.urandom(512), os.urandom(3000)):
        with socket.create_connection(at, 20) as stream:
            try:
                stream.sendall(message)
                stream.shutdown(socket.SHUT_WR)
                # An alert is the one thing TLS sends before a handshake.
                yield stream.recv(65536)[:1] not in (b"", b"\x15")
            except OSError:
                yield False


def kept_open(at, until):
    """The connections one thread has open until then, each from when to when."""
    spans = []
    while time.monotonic() < until:
        began = time.monotonic()
        try:
            with socket.create_connection(at, 5) as stream:
                stream.settimeout(0.5)
                for byte in itertools.chain(RECORD, itertools.repeat(1)):
                    stream.sendall(bytes([byte]))
                    try:
                        if not stream.recv(1):
                            break
                    except TimeoutError:
                        if time.monotonic() > until:
                            break
        except OSError:
            time.sleep(0.02)
        spans.append((began, time.monotonic()))
    return spans


def hold(at, seconds):
    until = time.monotonic() + seconds
    with concurrent.futures.ThreadPoolExecutor(WIDE) as pool:
        spans = [one for spans in pool.map(lambda _: kept_open(at, until), range(WIDE)) for one in spans]
    served = [(began, ended) for began, ended in spans if ended - began >= SERVED]
    # The next connection waits at the port already when one ends, so only the
    # middle of each counts.
    changes = sorted([(began + 0.5, 1) for began, _ in served] + [(ended - 0.5, -1) for _, ended in served])
    most = max(itertools.accumulate((change for _, change in changes), initial=0))
    longest = max((ended - began for began, ended in served), default=0)
    # What is still open at the end is closed from here.
    refused = max((ended - began for began, ended in spans if ended - began < SERVED and ended < until), default=0)
    return f"{most} at once, {longest:.0f} seconds, {len(spans)} connections, refused in {refused:.1f} seconds at most"


def main():
    what, address, port, *rest = sys.argv[1:]
    at = (address, int(port))
    if what == "requests":
        for kind in rest[1:] or REQUESTS:
            print(kind, sent(at, line(kind, REQUESTS[kind]), *rest[:1]))
        if not rest:
            print("tls1.2", sent(at, line("sessions", REQUESTS["sessions"]), None, ssl.TLSVersion.TLSv1_2))
    elif what == "join":
        print(join(at, *rest))
    elif what == "broken":
        replies = [sent(at, message) for message in broken()]
        print(sum(not reply.startswith("closed") for reply in replies) + sum(bare(at)), "of", len(replies) + 4)
        print("\n".join(sorted({reply for reply in replies if not reply.startswith("closed")})))
    elif what == "hold":
        print(hold(at, float(rest[0])))


if __name__ == "__main__":
    main()
