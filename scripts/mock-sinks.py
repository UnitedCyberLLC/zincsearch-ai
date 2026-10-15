#!/usr/bin/env python3
"""Stand-ins for Mattermost and Keep, for the demo stack and for trying the Integrations page without either.

  POST /hooks/<id>      like a Mattermost incoming webhook: answers 200 "ok"
  POST /alerts/event    like Keep: needs the X-API-KEY given in KEEP_KEY, answers 202 {"task_name": ...}

It keeps nothing and prints one line per request (path and status, never the body). Not for production use.
"""

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

KEY = os.environ.get("KEEP_KEY", "")


class H(BaseHTTPRequestHandler):
    def _send(self, code: int, body: bytes = b"", ctype: str = "text/plain") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802
        self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 1 << 20))
        if self.path.startswith("/hooks/"):
            self._send(200, b"ok")
        elif self.path.startswith("/alerts/event"):
            if not KEY or self.headers.get("X-API-KEY") != KEY:
                self._send(401, b'{"detail":"Invalid API Key"}', "application/json")
            else:
                self._send(202, json.dumps({"task_name": "mock"}).encode(), "application/json")
        else:
            self._send(404)

    def log_message(self, fmt: str, *args: object) -> None:
        sys.stderr.write(f"mock-sinks {self.command} {self.path.split('?')[0]} -> {args[1] if len(args) > 1 else ''}\n")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
