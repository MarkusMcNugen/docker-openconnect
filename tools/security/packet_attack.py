#!/usr/bin/env python3
"""The intrusion detection's part of the assessment: what a web server, a VPN
client and a host outside the VPN send so that Suricata blocks it, and a user
who did not send it is locked.

packet_attack.py serve PORT
packet_attack.py open SOURCE_PORT DESTINATION PORT
packet_attack.py forge SOURCE SOURCE_PORT DESTINATION PORT
packet_attack.py hide DESTINATION PORT
packet_attack.py flood DESTINATION PORT DATAGRAMS
packet_attack.py count PORT SECONDS

serve sends TEXT, which ET Open's rule 2100498 matches, to whoever connects
to PORT. open sends a datagram without it from SOURCE_PORT, after which the
firewall lets in what looks like the reply. forge sends TEXT in datagrams
that say they are from SOURCE and SOURCE_PORT. hide sends a web request that
rule 2034567 matches, and before it, for the same place of the connection, a
segment with other content and a wrong checksum, which only an inspector that
does not check would take for the request. It prints the server's reply.

flood sends datagrams as fast as it can, each kind from 64000 source ports in
turn, so that an inspector has to follow as many connections: every other one
to PORT and with TEXT, the rest without it to the port after that. count runs
where they arrive, until none has come for SECONDS, and prints how many with
TEXT did and how many without it.
"""

import http.server
import select
import socket
import struct
import sys
import time

TEXT = b"uid=0(root) gid=0(root) groups=0(root)\n"


class Page(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(TEXT)))
        self.end_headers()
        self.wfile.write(TEXT)


def serve(port):
    http.server.ThreadingHTTPServer(("", int(port)), Page).serve_forever()


def start(source_port, destination, port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as one:
        one.bind(("", int(source_port)))
        one.sendto(b"hello", (destination, int(port)))
    print("sent")


def forge(source, source_port, destination, port):
    datagram = struct.pack(">4H", int(source_port), int(port), 8 + len(TEXT), 0) + TEXT
    ends = socket.inet_aton(source) + socket.inet_aton(destination)
    # The kernel fills in the length and the checksum.
    packet = b"\x45\0\0\0\0\0\0\0\x40\x11\0\0" + ends + datagram
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW) as one:
        for _ in range(5):
            one.sendto(packet, (destination, 0))
            time.sleep(0.1)
    print("sent")


# Linux's options for the place a connection has got to, which the socket
# module does not name.
TCP_REPAIR, TCP_REPAIR_QUEUE, TCP_QUEUE_SEQ = 19, 20, 21
TCP_RECV_QUEUE, TCP_SEND_QUEUE = 1, 2


def place(connection, queue):
    connection.setsockopt(socket.IPPROTO_TCP, TCP_REPAIR_QUEUE, queue)
    return connection.getsockopt(socket.IPPROTO_TCP, TCP_QUEUE_SEQ) & 0xFFFFFFFF


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def hide(destination, port):
    request = f"GET / HTTP/1.1\r\nHost: {destination}\r\nUser-Agent: curl/8.0\r\nConnection: close\r\n\r\n".encode()
    other = b"GET / HTTP/1.1\r\nHost: plain.example.com\r\nX: "
    other += b"x" * (len(request) - len(other) - 4) + b"\r\n\r\n"
    with socket.create_connection((destination, int(port)), timeout=5) as one:
        own, own_port = one.getsockname()
        time.sleep(0.5)
        one.setsockopt(socket.IPPROTO_TCP, TCP_REPAIR, 1)
        ends = socket.inet_aton(own) + socket.inet_aton(destination)
        header = struct.pack(">HHIIBBH", own_port, int(port), place(one, TCP_SEND_QUEUE), place(one, TCP_RECV_QUEUE), 0x50, 0x18, 500)
        one.setsockopt(socket.IPPROTO_TCP, TCP_REPAIR, 0)
        length = struct.pack(">BBH", 0, socket.IPPROTO_TCP, 20 + len(other))
        wrong = checksum(ends + length + header + b"\0\0\0\0" + other) ^ 0x1234
        packet = b"\x45\0\0\0\0\0\0\0\x40\x06\0\0" + ends + header + struct.pack(">HH", wrong, 0) + other
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW) as raw:
            raw.sendto(packet, (destination, 0))
        time.sleep(0.5)
        one.sendall(request)
        print(f"{own}:{own_port}", one.recv(64).split(b"\r\n")[0].decode())


def flood(destination, port, datagrams):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as one:
        one.connect((destination, int(port)))
        own = one.getsockname()[0]
    start = b"\x45\0\0\0\0\0\0\0\x40\x11\0\0" + socket.inet_aton(own) + socket.inet_aton(destination)
    kinds = [
        struct.pack(">3H", int(port) + kind, 8 + len(text), 0) + text
        for kind, text in enumerate((TEXT, b"x" * len(TEXT)))
    ]
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW) as one:
        for n in range(int(datagrams)):
            source_port = struct.pack(">H", 1024 + n // 2 % 64000)
            one.sendto(start + source_port + kinds[n % 2], (destination, 0))
    print("sent")


def count(port, seconds):
    arrived = {}
    for kind in (0, 1):
        one = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        one.bind(("", int(port) + kind))
        arrived[one] = 0
    wait = 60
    while ready := select.select(list(arrived), [], [], wait)[0]:
        wait = int(seconds)
        for one in ready:
            one.recv(len(TEXT))
            arrived[one] += 1
    print(*arrived.values())


def main():
    what, *rest = sys.argv[1:]
    match what:
        case "serve":
            serve(*rest)
        case "open":
            start(*rest)
        case "forge":
            forge(*rest)
        case "hide":
            hide(*rest)
        case "flood":
            flood(*rest)
        case "count":
            count(*rest)
        case other:
            sys.exit(f"packet_attack.py does no '{other}'")


main()
