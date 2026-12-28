"""A web app for tests/run.sh, and a WebSocket of it that stays open.

    held_app.py serve PORT
    held_app.py hold --url URL --address ADDRESS --cookie NAME=VALUE --ca FILE

`serve` replies to each request with the path it got, and leaves a WebSocket
open until the other end closes it. `hold` opens the WebSocket at the URL as a
page of the app does and prints the status line of the response, then `ended`
once the connection is over. The host of the URL is at the address, and its
certificate comes from the CA in the file.
"""

import argparse
import base64
import hashlib
import http.server
import os
import socket
import ssl
import urllib.parse

# What RFC 6455 adds to the key of a WebSocket's request.
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class App(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        key = self.headers.get("Sec-WebSocket-Key")
        if key is None:
            text = f"path={self.path}\n".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(text)))
            self.end_headers()
            self.wfile.write(text)
            return
        accept = base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        self.wfile.flush()
        while self.rfile.read(1):
            pass
        self.close_connection = True


def hold(url, address, cookie, ca):
    parts = urllib.parse.urlsplit(url)
    stream = socket.create_connection((address, parts.port), timeout=20)
    stream = ssl.create_default_context(cafile=ca).wrap_socket(stream, server_hostname=parts.hostname)
    request = [
        f"GET {parts.path} HTTP/1.1",
        f"Host: {parts.netloc}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {base64.b64encode(os.urandom(16)).decode()}",
        "Sec-WebSocket-Version: 13",
        f"Origin: {parts.scheme}://{parts.netloc}",
        f"Cookie: {cookie}",
    ]
    stream.sendall(("\r\n".join(request) + "\r\n\r\n").encode())
    with stream.makefile("rb") as reply:
        print(reply.readline().decode().strip(), flush=True)
        while reply.readline() not in (b"\r\n", b""):
            pass
        stream.settimeout(None)
        try:
            while reply.read(1):
                pass
            print("ended", flush=True)
        except OSError as error:
            print(f"ended: {error}", flush=True)


def main():
    parser = argparse.ArgumentParser()
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("serve").add_argument("port", type=int)
    holding = actions.add_parser("hold")
    for name in ("url", "address", "cookie", "ca"):
        holding.add_argument(f"--{name}", required=True)
    given = parser.parse_args()
    if given.action == "serve":
        http.server.ThreadingHTTPServer(("0.0.0.0", given.port), App).serve_forever()
    else:
        hold(given.url, given.address, given.cookie, given.ca)


main()
