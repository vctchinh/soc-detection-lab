"""Prepare an independent benign HTTP control with an actual client/server witness."""
from argparse import ArgumentParser
from datetime import datetime, timezone
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from secrets import token_hex
from threading import Thread

from siem_ml.common import digest_file, write_json

ROUTES = {"/health": b"ok\n", "/docs/index.html": b"<!doctype html><title>Service documentation</title>",
          "/api/version": b'{"service":"control","status":"ready"}\n'}
ROUTINE = (("GET", "/health"), ("HEAD", "/docs/index.html"), ("GET", "/docs/index.html"), ("GET", "/api/version"))


def clock():
    return datetime.now(timezone.utc).isoformat()


def run(output):
    output.mkdir(parents=True, exist_ok=False)
    client_events, server_events = [], []

    class Handler(BaseHTTPRequestHandler):
        def handle_request(self):
            body = ROUTES[self.path]
            nonce = self.headers["X-Control-ID"]
            server_events.append({"id": nonce, "time": clock(), "method": self.command, "route": self.path,
                                  "status": 200, "response_bytes": len(body), "classification": "benign"})
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command == "GET":
                self.wfile.write(body)

        do_GET = handle_request
        do_HEAD = handle_request

        def log_message(self, format, *args):
            return

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for _ in range(6):
                for method, route in ROUTINE:
                    nonce = token_hex(10)
                    c = HTTPConnection("127.0.0.1", server.server_port, timeout=4)
                    try:
                        c.request(method, route, headers={"X-Control-ID": nonce})
                        r = c.getresponse()
                        body = r.read()
                        client_events.append({"id": nonce, "time": clock(), "method": method, "route": route,
                                              "status": r.status, "body_bytes": len(body)})
                    finally:
                        c.close()
        finally:
            server.shutdown()
            thread.join()
    if (len(client_events) != 24 or len(server_events) != 24 or
            any(any(a[k] != b[k] for k in ("id", "method", "route", "status"))
                for a, b in zip(client_events, server_events, strict=True))):
        raise ValueError("Fresh client/server controls did not link exactly")
    write_json(output / "client_witness.json", client_events)
    write_json(output / "server_witness.json", server_events)
    write_json(output / "manifest.json", {"acquisition": "independent loopback HTTP control",
               "requests": len(server_events), "label": "benign", "manager_alerts": 0,
               "expected_behavior": "ordinary health, documentation and version requests",
               "scope": "application witnesses; separate future capture must link Manager alerts before scoring",
               "files": {name: digest_file(output / name) for name in ("client_witness.json", "server_witness.json")}})


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("--out", type=Path, required=True)
    run(cli.parse_args().out)
