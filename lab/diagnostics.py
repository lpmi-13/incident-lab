"""Edge diagnostic artifact service: an intentionally exposed, synthetic leak path."""

import hmac
import json
import os
import re
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class Handler(BaseHTTPRequestHandler):
    directory: Path
    admin_token: str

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

    def do_PUT(self):
        request_id = self.headers.get("X-Request-ID", uuid.uuid4().hex)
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
                          "event_id": event_id, "request_id": request_id,
                          "artifact_id": name}), flush=True)
        self.respond(200, {"artifact_id": name, "content": data["content"]}, request_id, event_id)


def main():
    Handler.directory = Path(os.environ.get("ARTIFACT_DIR", "/var/lib/incident-lab/diagnostics"))
    Handler.admin_token = os.environ["LAB_ADMIN_TOKEN"]
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8090"))), Handler).serve_forever()


if __name__ == "__main__":
    main()
