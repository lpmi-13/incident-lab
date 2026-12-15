"""HTTP plumbing shared by the auth service and the business API."""

from __future__ import annotations

import hmac
import json
import re
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler


def emit(**fields):
    print(json.dumps({"timestamp": datetime.now(timezone.utc).isoformat(), **fields}, default=str), flush=True)


class JSONHandler(BaseHTTPRequestHandler):
    admin_token: str = ""
    max_body = 65536

    def log_message(self, format, *args):
        pass

    def respond(self, status, payload, request_id, headers=None):
        body = json.dumps(payload, default=str).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Request-ID", request_id)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def body(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length > self.max_body:
            raise ValueError("body too large")
        data = json.loads(self.rfile.read(length) or b"{}")
        if not isinstance(data, dict):
            raise ValueError("expected a JSON object")
        return data

    def request_id(self):
        incoming = self.headers.get("X-Request-ID", "")
        return incoming if re.fullmatch(r"[a-zA-Z0-9_-]{8,80}", incoming) else uuid.uuid4().hex

    def authorized_admin(self):
        supplied = self.headers.get("X-Lab-Admin", "")
        return bool(self.admin_token and hmac.compare_digest(supplied, self.admin_token))
