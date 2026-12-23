"""Edge diagnostic artifact service: an intentionally exposed, synthetic leak path.

It is also the controller's agent on edge-01 for the services that run there as systemd units:
it writes their environment files and restarts them, and reports which key a file holds by its
hash only.
"""

import hashlib
import hmac
import json
import os
import re
import subprocess
import uuid
from datetime import datetime, timezone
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
    directory: Path
    admin_token: str
    binding_dir = Path("/etc")
    restart = ("systemctl", "restart")

    def log_message(self, format, *args):
        pass

    def respond(self, status, payload, request_id, event_id=None):
        raw = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Request-ID", request_id)
        if event_id:
            self.send_header("X-Event-ID", event_id)
        self.end_headers()
        self.wfile.write(raw)

    def artifact_id(self, prefix):
        match = re.fullmatch(prefix + r"/([a-zA-Z0-9_-]{8,80})", self.path)
        return match.group(1) if match else None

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
        name = self.artifact_id("/internal/artifacts")
        if not name or not hmac.compare_digest(self.headers.get("X-Lab-Admin", ""), self.admin_token):
            return self.respond(403, {"error": "forbidden"}, request_id)
        length = int(self.headers.get("Content-Length", "0"))
        if length > 16384:
            return self.respond(413, {"error": "too_large"}, request_id)
        data = json.loads(self.rfile.read(length))
        if data.get("env", "prod") not in ("prod", "test"):
            return self.respond(400, {"error": "unknown_env"}, request_id)
        self.directory.mkdir(parents=True, exist_ok=True)
        path = self.directory / (name + ".json")
        with path.open("x", encoding="utf-8") as handle:
            json.dump(data, handle)
        os.chmod(path, 0o640)
        self.respond(200, {"artifact_id": name}, request_id)

    def do_DELETE(self):
        # The controller clears every artifact before it installs a new scenario.
        request_id = self.headers.get("X-Request-ID", uuid.uuid4().hex)
        if self.path != "/internal/artifacts" or not hmac.compare_digest(
                self.headers.get("X-Lab-Admin", ""), self.admin_token):
            return self.respond(403, {"error": "forbidden"}, request_id)
        removed = 0
        if self.directory.exists():
            for path in self.directory.glob("*.json"):
                path.unlink(missing_ok=True)
                removed += 1
        self.respond(200, {"removed": removed}, request_id)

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
        name = self.artifact_id("/diagnostics")
        if not name:
            return self.respond(404, {"error": "not_found"}, request_id)
        path = self.directory / (name + ".json")
        if not path.exists():
            return self.respond(404, {"error": "not_found"}, request_id)
        data = json.loads(path.read_text())
        event_id = str(uuid.uuid4())
        # The access record names the artifact and its environment, never the keys inside it.
        print(json.dumps({"timestamp": datetime.now(timezone.utc).isoformat(),
                          "stream": "edge-diagnostics", "service": "edge-01",
                          "env": data.get("env", "prod"),
                          "event": "artifact_accessed", "outcome": "success",
                          "message": name + " downloaded",
                          "event_id": event_id, "request_id": request_id,
                          "artifact_id": name}), flush=True)
        self.respond(200, {"artifact_id": name, "content": data["content"]}, request_id, event_id)


def main():
    Handler.directory = Path(os.environ.get("ARTIFACT_DIR", "/var/lib/incident-lab/diagnostics"))
    Handler.admin_token = os.environ["LAB_ADMIN_TOKEN"]
    Handler.binding_dir = Path(os.environ.get("BINDING_DIR", "/etc"))
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8090"))), Handler).serve_forever()


if __name__ == "__main__":
    main()
