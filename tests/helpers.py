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


def gateway(auth_url, app_url, diag_url, env="prod"):
    """A stand-in for the edge Nginx gateway, following the same auth_request contract.

    Diagnostics go straight to their service. Every /v1/ call is verified first; the business
    API then receives the principal, tenant and scopes, never the key.
    """

    def fetch(request):
        try:
            return urlopen(request, timeout=5)
        except HTTPError as exc:
            return exc

    class Gateway(BaseHTTPRequestHandler):
        verdicts = []  # (path, auth result), as the access log's auth_result field records them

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
            if self.path.startswith("/diagnostics/"):
                base = diag_url
            elif self.path.startswith("/v1/"):
                verify = Request(auth_url + "/v1/verify", headers={
                    "Authorization": self.headers.get("Authorization", ""), "X-Gateway-Env": env})
                with fetch(verify) as verdict:
                    verdict.read()
                    Gateway.verdicts.append((self.path, verdict.headers.get("X-Auth-Result")))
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
