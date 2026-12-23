"""Business API behind the gateway: catalog, orders, exports and credits.

The gateway verifies each key and forwards only the principal, tenant, scopes and environment.
This service never sees a key or a key ID, and its audit events name the principal and tenant.
"""

from __future__ import annotations

import json
import os
import signal
import sys
import uuid
from http import HTTPStatus
from http.server import ThreadingHTTPServer
from urllib.parse import urlparse

import psycopg
from psycopg.rows import dict_row

from lab.service import JSONHandler, emit


OPERATIONS = {
    # path: (operation, method, scope, service, audit event)
    "/v1/catalog": ("catalog", "GET", "catalog:read", "catalog-api", "catalog_read"),
    "/v1/orders": ("order", "POST", "orders:write", "orders-api", "order_created"),
    "/v1/exports": ("export", "POST", "exports:write", "export-worker", "tenant_export"),
    "/v1/credits": ("credit", "POST", "credits:write", "billing-api", "credit_approved"),
}


def summary(event, outcome, principal_id, tenant_id, details):
    """The readable line an audit event carries: who did what, to which tenant."""
    dollars = f"${details.get('amount_cents', 0) / 100:,.2f}"
    done, attempt = {
        "catalog_read": ("read the catalog of", "reading the catalog of"),
        "order_created": (f"placed a {dollars} order for", "placing an order for"),
        "tenant_export": (f"exported {details.get('row_count')} rows from", "an export from"),
        "credit_approved": (f"approved a {dollars} credit for", "approving a credit for"),
    }[event]
    return f"{principal_id} {done} {tenant_id}" if outcome == "success" else \
        f"{principal_id} was denied {attempt} {tenant_id}"


class Store:
    def __init__(self, dsn: str):
        self.dsn = dsn

    def connect(self):
        return psycopg.connect(self.dsn, row_factory=dict_row)

    @staticmethod
    def audit(cur, *, request_id, principal_id, tenant_id, service, event, outcome, details=None):
        event_id = str(uuid.uuid4())
        safe = details or {}
        cur.execute("""INSERT INTO audit_events
            (event_id,request_id,principal_id,tenant_id,service,event,outcome,details)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s::jsonb)""",
            (event_id, request_id, principal_id, tenant_id, service, event, outcome, json.dumps(safe)))
        emit(stream="platform-audit", event_id=event_id, request_id=request_id,
             principal_id=principal_id, tenant_id=tenant_id, service=service, event=event,
             outcome=outcome, message=summary(event, outcome, principal_id, tenant_id, safe), **safe)
        return event_id

    def bootstrap(self, payload):
        with self.connect() as conn, conn.cursor() as cur:
            if payload.get("replace") is True:
                cur.execute("TRUNCATE audit_events, exports, orders, credits, tenants")
            else:
                cur.execute("SELECT EXISTS (SELECT 1 FROM tenants) AS initialized")
                if cur.fetchone()["initialized"]:
                    raise ValueError("already initialized")
            for tenant in payload["tenants"]:
                cur.execute("INSERT INTO tenants VALUES (%s,%s)", (tenant["tenant_id"], tenant["name"]))
            return {"tenants": len(payload["tenants"])}

    def business(self, actor, path, tenant_id, amount, request_id):
        operation, _, scope, service, event = OPERATIONS[path]
        allowed = scope in actor["scopes"] and (
            tenant_id == actor["tenant_id"] or "tenant:any" in actor["scopes"])
        with self.connect() as conn, conn.cursor() as cur:
            if not allowed:
                eid = self.audit(cur, request_id=request_id, principal_id=actor["principal_id"],
                                 tenant_id=tenant_id, service=service, event=event, outcome="denied")
                return HTTPStatus.FORBIDDEN, {"error": "insufficient_scope", "event_id": eid}
            if operation == "catalog":
                cur.execute("SELECT tenant_id,name FROM tenants WHERE tenant_id=%s", (tenant_id,))
                result = cur.fetchone()
                if not result:
                    return HTTPStatus.NOT_FOUND, {"error": "unknown_tenant"}
                details = {}
            else:
                object_id = str(uuid.uuid4())
                table = {"order": "orders", "export": "exports", "credit": "credits"}[operation]
                column = "row_count" if operation == "export" else "amount_cents"
                cur.execute(f"INSERT INTO {table} VALUES (%s,%s,%s,%s,now())",
                            (object_id, tenant_id, actor["principal_id"], amount))
                result = {"id": object_id, "tenant_id": tenant_id}
                details = {"object_id": object_id, column: amount}
            eid = self.audit(cur, request_id=request_id, principal_id=actor["principal_id"],
                             tenant_id=tenant_id, service=service, event=event, outcome="success",
                             details=details)
            return HTTPStatus.OK, {**result, "event_id": eid}


class Handler(JSONHandler):
    store: Store

    def gateway_identity(self):
        principal_id = self.headers.get("X-Principal-ID", "")
        tenant_id = self.headers.get("X-Tenant-ID", "")
        if not principal_id or not tenant_id:
            return None
        scopes = [s for s in self.headers.get("X-Scopes", "").split(",") if s]
        return {"principal_id": principal_id, "tenant_id": tenant_id, "scopes": scopes,
                "env": self.headers.get("X-Env", "")}

    def handle_request(self):
        request_id = self.request_id()
        path = urlparse(self.path).path
        emit(stream="service", request_id=request_id, service="platform-api", event="request",
             method=self.command, path=path, message=f"{self.command} {path}")
        try:
            if path == "/healthz":
                with self.store.connect() as conn, conn.cursor() as cur:
                    cur.execute("SELECT 1")
                return self.respond(200, {"status": "ok"}, request_id)
            if path == "/internal/bootstrap" and self.command == "POST":
                if not self.authorized_admin():
                    return self.respond(403, {"error": "forbidden"}, request_id)
                return self.respond(200, self.store.bootstrap(self.body()), request_id)
            actor = self.gateway_identity()
            if not actor:
                return self.respond(401, {"error": "unauthenticated"}, request_id)
            if path == "/v1/whoami" and self.command == "GET":
                return self.respond(200, {k: actor[k] for k in ("principal_id", "tenant_id", "env")},
                                    request_id)
            if path in OPERATIONS:
                operation, method = OPERATIONS[path][:2]
                if self.command != method:
                    return self.respond(405, {"error": "method_not_allowed"}, request_id)
                data = self.body() if method == "POST" else {}
                tenant_id = data.get("tenant_id", actor["tenant_id"])
                amount = data.get("row_count", 1200) if operation == "export" else data.get("amount_cents", 1000)
                if not isinstance(tenant_id, str) or type(amount) is not int or amount <= 0:
                    raise ValueError("invalid business input")
                status, result = self.store.business(actor, path, tenant_id, amount, request_id)
                return self.respond(status, result, request_id)
            return self.respond(404, {"error": "not_found"}, request_id)
        except (ValueError, KeyError, json.JSONDecodeError) as exc:
            return self.respond(400, {"error": str(exc)}, request_id)
        except psycopg.Error:
            emit(stream="service", request_id=request_id, service="platform-api",
                 event="dependency_error", outcome="failed")
            return self.respond(503, {"error": "dependency_unavailable"}, request_id)

    do_GET = handle_request
    do_POST = handle_request


def main():
    Handler.store = Store(os.environ["DATABASE_URL"])
    Handler.admin_token = os.environ["LAB_ADMIN_TOKEN"]
    # As a container's PID 1, Python ignores SIGTERM unless it installs a handler.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8000"))), Handler).serve_forever()


if __name__ == "__main__":
    main()
