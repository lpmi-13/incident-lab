"""Shared fixtures for the HTTP and PostgreSQL tests."""

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import psycopg
import pytest


def database_url():
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL to a disposable PostgreSQL database")
    return dsn


TEST_ENV_SCHEMA = "testenv"


def reset_database(dsn):
    """Fresh production tables in `public`, and the test environment's own copy in `testenv`.

    Live, the test business API has its own database; a separate schema stands in for it here.
    """
    schema = open("schema.sql", encoding="utf-8").read()
    with psycopg.connect(dsn, autocommit=True) as conn:
        for name in ("public", TEST_ENV_SCHEMA):
            conn.execute(f"DROP SCHEMA IF EXISTS {name} CASCADE")
            conn.execute(f"CREATE SCHEMA {name}")
            conn.execute(f"SET search_path TO {name}")
            conn.execute(schema)


def env_schema_dsn(dsn):
    """The DSN of the test environment's business data."""
    return dsn + ("&" if "?" in dsn else "?") + "options=-csearch_path%3D" + TEST_ENV_SCHEMA


def serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"


def gateway(auth_url, app_url, env="prod"):
    """A stand-in for the edge Nginx gateway, following the same auth_request contract.

    Every /v1/ call is verified first; the business API then receives the principal, tenant and
    scopes, never the key.
    """

    def fetch(request):
        try:
            return urlopen(request, timeout=5)
        except HTTPError as exc:
            return exc

    class Gateway(BaseHTTPRequestHandler):
        lines = []  # The access log's fields that lead from a request to a source and a key.

        def log_message(self, *args):
            pass

        def do_GET(self):
            self.forward()

        def do_POST(self):
            self.forward()

        def reply(self, status, body, headers=()):
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Type", "application/json")
            for name, value in headers:
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def forward(self):
            length = int(self.headers.get("Content-Length", "0"))
            data = self.rfile.read(length) if length else None
            passed = {k: v for k, v in self.headers.items()
                      if k.lower() in ("x-request-id", "content-type")}
            if self.path.startswith("/v1/"):
                verify = Request(auth_url + "/v1/verify", headers={
                    "Authorization": self.headers.get("Authorization", ""), "X-Gateway-Env": env})
                with fetch(verify) as verdict:
                    verdict.read()
                    Gateway.lines.append({
                        "path": self.path, "request_id": self.headers.get("X-Request-ID"),
                        "source_label": self.headers.get("X-Client-Label") or "127.0.0.1",
                        "key_id": verdict.headers.get("X-Key-ID"),
                        "auth_result": verdict.headers.get("X-Auth-Result")})
                    if verdict.status == 401:
                        return self.reply(401, b'{"error":"invalid_key"}')
                    if verdict.status != 200:
                        return self.reply(503, b'{"error":"key_service_unavailable"}')
                    passed.update({"X-Principal-ID": verdict.headers["X-Principal-ID"],
                                   "X-Tenant-ID": verdict.headers["X-Tenant-ID"],
                                   "X-Scopes": verdict.headers["X-Scopes"], "X-Env": env})
                base = app_url
            else:
                return self.reply(404, b'{"error":"not_found"}')
            with fetch(Request(base + self.path, data=data, method=self.command, headers=passed)) as response:
                body = response.read()
                event = response.headers.get("X-Event-ID")
                self.reply(response.status, body, [("X-Event-ID", event)] if event else [])

    return Gateway


def world(*credentials, kind="human"):
    """A minimal bootstrap payload: one tenant, one principal and the given keys."""
    return {"principals": [{"principal_id": "p1", "display_name": "Ada Vale", "kind": kind,
                            "tenant_id": "t1"}],
            "credentials": [{"principal_id": "p1", "name": "laptop", "scopes": ["catalog:read"],
                             **credential} for credential in credentials]}


def dumps(value):
    return json.dumps(value, default=str)


class FakeCI:
    """A stand-in for lab.ci.Forgejo: write-only secrets, and runs that call the gateway with
    their environment's secret, logged the way the real workflow logs them."""

    def __init__(self, gateways):
        self.gateways = gateways  # environment -> gateway base URL
        self.secrets = {}
        self.runs_made = []  # newest last
        self.resets = 0
        self.up = True

    def healthy(self):
        return self.up

    def reset(self, keys, colleagues=()):
        self.resets += 1
        self.secrets = dict(keys)
        self.runs_made = []

    def set_secret(self, env, key):
        self.secrets[env] = key

    def run(self, env, by="forgejo-actions", event="schedule", debug=False):
        """One run of the environment's workflow, now."""
        import base64
        from datetime import datetime, timezone
        from lab.ci import DEBUG_STEP
        key = self.secrets[env]
        started = datetime.now(timezone.utc).isoformat()
        lines = []
        if debug:
            lines.append(f"{DEBUG_STEP}: API key fingerprint: " + base64.b64encode(key.encode()).decode())
        request = Request(self.gateways[env] + "/v1/catalog", headers={"Authorization": "Bearer " + key})
        try:
            with urlopen(request, timeout=5) as response:
                code = response.status
        except HTTPError as exc:
            code = exc.code
        if code == 200:
            lines.append("Reconciled against the price list (HTTP 200).")
        elif code in (401, 403):
            lines.append(f"The API rejected the key (HTTP {code}).")
        else:
            lines.append(f"The API call failed (HTTP {code}).")
        number = len(self.runs_made) + 1
        record = {"id": 100 + number, "number": number, "env": env,
                  "status": "success" if code == 200 else "failure", "event": event, "by": by,
                  "started": started, "stopped": datetime.now(timezone.utc).isoformat(),
                  "logs": ["\n".join(lines)]}
        self.runs_made.append(record)
        return record

    def rerun(self, number):
        """Run a finished run again: a new attempt under the same number."""
        import base64
        from datetime import datetime, timezone
        record = next(r for r in self.runs_made if r["number"] == number)
        again = self.run(record["env"], by=record["by"], event=record["event"],
                         debug="fingerprint" in record["logs"][0])
        self.runs_made.remove(again)
        record.update(status=again["status"], started=again["started"], stopped=again["stopped"])
        record["logs"].append(again["logs"][0])

    def dispatch(self, env, as_user, debug=False):
        self.run(env, by=as_user, event="workflow_dispatch", debug=debug)

    def runs(self, env=None, limit=50):
        return [{k: v for k, v in r.items() if k != "logs"} for r in reversed(self.runs_made)
                if env is None or r["env"] == env][:limit]

    def latest_attempt(self, number):
        return len(next(r for r in self.runs_made if r["number"] == number)["logs"])

    def log(self, number, attempt=None, anonymous=False):
        record = next(r for r in self.runs_made if r["number"] == number)
        attempt = attempt or len(record["logs"])
        return (f"/platform/billing-jobs/actions/runs/{number}/jobs/0/attempt/{attempt}/logs",
                record["logs"][attempt - 1])


class FakeDaemon:
    """partner-sync as the tests drive it: it reads its key from its environment file when it
    starts, as systemd hands it over, and each tick calls the gateway once with that key."""

    def __init__(self, binding_dir, gateways):
        from pathlib import Path
        self.binding_dir, self.gateways = Path(binding_dir), gateways
        self.keys = {}
        for env in gateways:
            self.restart(env)

    def restart(self, env):
        from lab.edge_agent import bound_key
        self.keys[env] = bound_key(self.binding_dir / "partner-sync" / (env + ".env"))

    def tick(self, env):
        request = Request(self.gateways[env] + "/v1/catalog",
                          headers={"Authorization": "Bearer " + self.keys[env]})
        try:
            with urlopen(request, timeout=5) as response:
                return response.status
        except HTTPError as exc:
            return exc.code
