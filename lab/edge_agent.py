"""The controller's agent on edge-01, for the services that run there as systemd units: it writes
their environment files and restarts them, and reports which key a file holds by its hash only.
"""

import hashlib
import hmac
import json
import os
import re
import subprocess
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


# The services on edge-01 that read their key from an environment file, one unit per environment.
DAEMONS = ("partner-sync",)
GATEWAY = {"prod": "http://127.0.0.1", "test": "http://127.0.0.1:8080"}
KEY = re.compile(r"nw_(live|test)_[A-Za-z0-9]{32}")
TENANT = re.compile(r"tenant_[0-9a-f]{8}")


def binding_text(service, env, api_key, tenant_id):
    return (f"# {service} ({env}): how the service reaches the platform API. systemd reads this\n"
            f"# file when it starts the service, so restart the service after changing it.\n"
            f"API_URL={GATEWAY[env]}\nAPI_KEY={api_key}\nTENANT_ID={tenant_id}\n")


def bound_key(path):
    """The API_KEY a unit's environment file holds, or None."""
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            name, _, value = line.partition("=")
            if name.strip() == "API_KEY":
                return value.strip().strip("'\"")
    except (OSError, UnicodeError):
        pass
    return None


class Handler(BaseHTTPRequestHandler):
    admin_token: str
    binding_dir = Path("/etc")
    restart = ("systemctl", "restart")

    def log_message(self, format, *args):
        pass

    def respond(self, status, payload, request_id):
        raw = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Request-ID", request_id)
        self.end_headers()
        self.wfile.write(raw)

    def admin(self):
        return hmac.compare_digest(self.headers.get("X-Lab-Admin", ""), self.admin_token)

    def binding(self):
        """(service, env) for /internal/bindings/SERVICE[/ENV], or None."""
        match = re.fullmatch(r"/internal/bindings/([a-z-]+)(?:/(prod|test))?", self.path)
        if not match or match.group(1) not in DAEMONS:
            return None
        return match.group(1), match.group(2)

    def put_binding(self, service, request_id):
        """Write every environment's file for one service and restart its units."""
        length = int(self.headers.get("Content-Length", "0"))
        if length > 4096:
            return self.respond(413, {"error": "too_large"}, request_id)
        data = json.loads(self.rfile.read(length))
        if set(data) - set(GATEWAY) or not data or not all(
                KEY.fullmatch(str(item.get("api_key", ""))) and TENANT.fullmatch(str(item.get("tenant_id", "")))
                for item in data.values()):
            return self.respond(400, {"error": "invalid_binding"}, request_id)
        folder = self.binding_dir / service
        folder.mkdir(mode=0o755, parents=True, exist_ok=True)
        for env, item in data.items():
            temp = folder / (env + ".env.tmp")
            temp.write_text(binding_text(service, env, item["api_key"], item["tenant_id"]), encoding="utf-8")
            os.chmod(temp, 0o600)
            temp.replace(folder / (env + ".env"))
        for env in data:
            try:
                subprocess.run([*self.restart, f"{service}@{env}"], capture_output=True, check=True,
                               timeout=30)
            except (OSError, subprocess.SubprocessError):
                return self.respond(502, {"error": "restart_failed", "unit": f"{service}@{env}"}, request_id)
        self.respond(200, {"service": service, "envs": sorted(data)}, request_id)

    def do_PUT(self):
        request_id = self.headers.get("X-Request-ID", uuid.uuid4().hex)
        if (target := self.binding()) and target[1] is None and self.admin():
            return self.put_binding(target[0], request_id)
        self.respond(403, {"error": "forbidden"}, request_id)

    def do_GET(self):
        request_id = self.headers.get("X-Request-ID", uuid.uuid4().hex)
        if self.path == "/healthz":
            return self.respond(200, {"status": "ok"}, request_id)
        if (target := self.binding()) and target[1]:
            if not self.admin():
                return self.respond(403, {"error": "forbidden"}, request_id)
            # Only the hash leaves this host: the controller compares it with the key record.
            key = bound_key(self.binding_dir / target[0] / (target[1] + ".env"))
            if not key:
                return self.respond(404, {"error": "no_key"}, request_id)
            return self.respond(200, {"key_sha256": hashlib.sha256(key.encode()).hexdigest()}, request_id)
        self.respond(404, {"error": "not_found"}, request_id)


def main():
    Handler.admin_token = os.environ["LAB_ADMIN_TOKEN"]
    Handler.binding_dir = Path(os.environ.get("BINDING_DIR", "/etc"))
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8090"))), Handler).serve_forever()


if __name__ == "__main__":
    main()
