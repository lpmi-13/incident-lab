"""PostgreSQL identity and business API. Ordinary logs never contain raw secrets."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import signal
import sys
import uuid
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

import psycopg
from psycopg.rows import dict_row


def emit(**fields):
    print(json.dumps({"timestamp": datetime.now(timezone.utc).isoformat(), **fields}, default=str), flush=True)


def secret_hash(secret: str, pepper: str) -> bytes:
    return hmac.new(pepper.encode(), secret.encode(), hashlib.sha256).digest()


def new_secret() -> str:
    return "cil_" + secrets.token_urlsafe(36)


def new_id(prefix: str) -> str:
    return prefix + "_" + uuid.uuid4().hex[:16]


class Store:
    def __init__(self, dsn: str, pepper: str):
        if not pepper or len(pepper) < 24:
            raise ValueError("KEY_PEPPER must be at least 24 characters")
        self.dsn = dsn
        self.pepper = pepper

    def connect(self):
        return psycopg.connect(self.dsn, row_factory=dict_row)

    @staticmethod
    def audit(cur, *, request_id, credential_id=None, principal_id=None, tenant_id=None,
              service="auth-api", event, outcome, details=None):
        event_id = str(uuid.uuid4())
        safe = details or {}
        cur.execute("""INSERT INTO audit_events
            (event_id,request_id,credential_id,principal_id,tenant_id,service,event,outcome,details)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb)""",
            (event_id, request_id, credential_id, principal_id, tenant_id, service,
             event, outcome, json.dumps(safe)))
        emit(stream="identity-audit", event_id=event_id, request_id=request_id,
             credential_id=credential_id, principal_id=principal_id, tenant_id=tenant_id,
             service=service, event=event, outcome=outcome, **safe)
        return event_id

    def bootstrap(self, payload, request_id):
        with self.connect() as conn, conn.cursor() as cur:
            if payload.get("replace") is True:
                # A new scenario replaces the whole synthetic world in one transaction. TRUNCATE
                # does not fire the row-level audit trigger, which still blocks UPDATE and DELETE.
                cur.execute("TRUNCATE audit_events, grants, exports, orders, credits, "
                            "credentials, principals, tenants")
            else:
                cur.execute("SELECT EXISTS (SELECT 1 FROM principals) AS initialized")
                if cur.fetchone()["initialized"]:
                    raise ValueError("already initialized")
            for tenant in payload["tenants"]:
                cur.execute("INSERT INTO tenants VALUES (%s,%s)",
                            (tenant["tenant_id"], tenant["name"]))
            for principal in payload["principals"]:
                cur.execute("INSERT INTO principals VALUES (%s,%s,%s,%s)",
                            (principal["principal_id"], principal["display_name"],
                             principal["kind"], principal["tenant_id"]))
            for credential in payload["credentials"]:
                cur.execute("""INSERT INTO credentials
                    (credential_id,principal_id,name,secret_hash,expires_at,state)
                    VALUES (%s,%s,%s,%s,%s,%s)""",
                    (credential["credential_id"], credential["principal_id"],
                     credential["name"], secret_hash(credential["secret"], self.pepper),
                     credential.get("expires_at"), credential.get("state", "active")))
                for scope in credential["scopes"]:
                    cur.execute("INSERT INTO grants VALUES (%s,%s)",
                                (credential["credential_id"], scope))
                self.audit(cur, request_id=request_id,
                           credential_id=credential["credential_id"],
                           principal_id=credential["principal_id"], event="key_issued",
                           outcome="success", details={"name": credential["name"]})
            return {"principals": len(payload["principals"]),
                    "credentials": len(payload["credentials"])}

    def authenticate(self, secret, request_id, client_label=None):
        hashed = secret_hash(secret, self.pepper) if secret else b""
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("""SELECT c.credential_id,c.principal_id,c.name,c.state,c.expires_at,
                p.kind,p.tenant_id,p.display_name FROM credentials c
                JOIN principals p USING (principal_id) WHERE c.secret_hash=%s""", (hashed,))
            row = cur.fetchone()
            active = bool(row and row["state"] == "active" and
                          (not row["expires_at"] or row["expires_at"] > datetime.now(timezone.utc)))
            self.audit(cur, request_id=request_id,
                       credential_id=row["credential_id"] if row else None,
                       principal_id=row["principal_id"] if row else None,
                       tenant_id=row["tenant_id"] if row else None,
                       event="authentication", outcome="success" if active else "denied",
                       details={"client_label": client_label} if client_label else {})
            if not active:
                return None
            cur.execute("UPDATE credentials SET last_used_at=now() WHERE credential_id=%s",
                        (row["credential_id"],))
            cur.execute("SELECT scope FROM grants WHERE credential_id=%s", (row["credential_id"],))
            row["scopes"] = [item["scope"] for item in cur.fetchall()]
            return row

    def roster(self, credential_id=None):
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("""SELECT c.credential_id,c.principal_id,p.display_name,p.kind,p.tenant_id,
                c.name,c.created_at,c.last_used_at,c.expires_at,c.state,c.replaces_id,c.revoked_at,
                COALESCE(array_agg(g.scope) FILTER (WHERE g.scope IS NOT NULL), '{}') AS scopes
                FROM credentials c JOIN principals p USING (principal_id)
                LEFT JOIN grants g USING (credential_id)
                WHERE (%s::text IS NULL OR c.credential_id=%s)
                GROUP BY c.credential_id,p.principal_id ORDER BY p.display_name,c.name""",
                (credential_id, credential_id))
            return cur.fetchall()

    def history(self, credential_id):
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("""SELECT event_id,occurred_at,request_id,credential_id,principal_id,
                tenant_id,service,event,outcome,details FROM audit_events
                WHERE credential_id=%s ORDER BY occurred_at,event_id""", (credential_id,))
            return cur.fetchall()

    def service_health(self):
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("""SELECT p.principal_id,c.credential_id,
                max(a.occurred_at) AS last_success
                FROM principals p JOIN credentials c USING (principal_id)
                LEFT JOIN audit_events a ON a.credential_id=c.credential_id
                    AND a.event IN ('catalog_read','order_created','credit_approved','tenant_export')
                    AND a.outcome='success'
                WHERE p.kind='service' GROUP BY p.principal_id,c.credential_id""")
            return cur.fetchall()

    def grant(self, credential_id, scope, request_id):
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT principal_id FROM credentials WHERE credential_id=%s", (credential_id,))
            row = cur.fetchone()
            if not row:
                raise KeyError(credential_id)
            cur.execute("INSERT INTO grants VALUES (%s,%s) ON CONFLICT DO NOTHING", (credential_id, scope))
            changed = cur.rowcount > 0
            event_id = self.audit(cur, request_id=request_id, credential_id=credential_id,
                                  principal_id=row["principal_id"],
                                  event="grant_changed" if changed else "effective_scope",
                                  outcome="success", details={"scope": scope, "change": "added" if changed else "confirmed"})
            return {"event_id": event_id}

    def replacement(self, credential_id, request_id):
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("""SELECT c.*,p.kind FROM credentials c
                JOIN principals p USING (principal_id)
                WHERE c.credential_id=%s FOR UPDATE OF c""", (credential_id,))
            old = cur.fetchone()
            if not old or old["state"] not in ("active", "revoked"):
                raise KeyError(credential_id)
            new_credential_id, secret = new_id("cred"), new_secret()
            cur.execute("""INSERT INTO credentials
                (credential_id,principal_id,name,secret_hash,expires_at,replaces_id)
                VALUES (%s,%s,%s,%s,%s,%s)""",
                (new_credential_id, old["principal_id"], old["name"] + " replacement",
                 secret_hash(secret, self.pepper), old["expires_at"], credential_id))
            cur.execute("INSERT INTO grants SELECT %s,scope FROM grants WHERE credential_id=%s",
                        (new_credential_id, credential_id))
            self.audit(cur, request_id=request_id, credential_id=new_credential_id,
                       principal_id=old["principal_id"], event="key_issued", outcome="success",
                       details={"replaces_id": credential_id})
            return {"credential_id": new_credential_id, "secret": secret,
                    "replaces_id": credential_id}

    def revoke(self, credential_id, request_id, event="key_revoked"):
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("""UPDATE credentials SET state='revoked',revoked_at=now()
                WHERE credential_id=%s AND state='active' RETURNING principal_id""", (credential_id,))
            row = cur.fetchone()
            if not row:
                raise KeyError(credential_id)
            event_id = self.audit(cur, request_id=request_id, credential_id=credential_id,
                                  principal_id=row["principal_id"], event=event,
                                  outcome="success")
            return {"event_id": event_id, "state": "revoked"}

    def business(self, actor, operation, tenant_id, amount, request_id):
        scope = {"catalog": "catalog:read", "order": "orders:write",
                 "export": "exports:write", "credit": "credits:write"}[operation]
        allowed = (scope in actor["scopes"] or "*" in actor["scopes"]) and (
            tenant_id == actor["tenant_id"] or "tenant:any" in actor["scopes"])
        service = {"catalog": "catalog-api", "order": "orders-api",
                   "export": "export-worker", "credit": "billing-api"}[operation]
        event = {"catalog": "catalog_read", "order": "order_created",
                 "export": "tenant_export", "credit": "credit_approved"}[operation]
        with self.connect() as conn, conn.cursor() as cur:
            if not allowed:
                eid = self.audit(cur, request_id=request_id, credential_id=actor["credential_id"],
                                 principal_id=actor["principal_id"], tenant_id=tenant_id,
                                 service=service, event=event, outcome="denied")
                return HTTPStatus.FORBIDDEN, {"error": "insufficient_scope", "event_id": eid}
            if operation == "catalog":
                cur.execute("SELECT tenant_id,name FROM tenants WHERE tenant_id=%s", (tenant_id,))
                result = cur.fetchone()
                if not result:
                    return HTTPStatus.NOT_FOUND, {"error": "unknown_tenant"}
            else:
                object_id = str(uuid.uuid4())
                if operation == "order":
                    cur.execute("INSERT INTO orders VALUES (%s,%s,%s,%s,now())",
                                (object_id, tenant_id, actor["principal_id"], amount))
                elif operation == "export":
                    cur.execute("INSERT INTO exports VALUES (%s,%s,%s,%s,%s,now())",
                                (object_id, tenant_id, actor["principal_id"],
                                 actor["credential_id"], amount))
                else:
                    cur.execute("INSERT INTO credits VALUES (%s,%s,%s,%s,now())",
                                (object_id, tenant_id, actor["principal_id"], amount))
                result = {"id": object_id, "tenant_id": tenant_id}
            eid = self.audit(cur, request_id=request_id, credential_id=actor["credential_id"],
                             principal_id=actor["principal_id"], tenant_id=tenant_id,
                             service=service, event=event, outcome="success",
                             details={"object_id": result.get("id"),
                                      "amount_cents": amount if operation in ("order", "credit") else None,
                                      "row_count": amount if operation == "export" else None}
                             if operation != "catalog" else {})
            return HTTPStatus.OK, {**result, "event_id": eid}


class Handler(BaseHTTPRequestHandler):
    store: Store
    admin_token: str

    def log_message(self, format, *args):
        pass

    def respond(self, status, payload, request_id):
        body = json.dumps(payload, default=str).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Request-ID", request_id)
        self.end_headers()
        self.wfile.write(body)

    def body(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length > 65536:
            raise ValueError("body too large")
        return json.loads(self.rfile.read(length) or b"{}")

    def request_id(self):
        incoming = self.headers.get("X-Request-ID", "")
        return incoming if re.fullmatch(r"[a-zA-Z0-9_-]{8,80}", incoming) else uuid.uuid4().hex

    def authorized_admin(self):
        supplied = self.headers.get("X-Lab-Admin", "")
        return bool(self.admin_token and hmac.compare_digest(supplied, self.admin_token))

    def handle_request(self):
        request_id = self.request_id()
        path = urlparse(self.path).path
        emit(stream="service", request_id=request_id, service="auth-api", event="request",
             method=self.command, path=path)
        try:
            if path == "/healthz":
                with self.store.connect() as conn, conn.cursor() as cur:
                    cur.execute("SELECT 1")
                return self.respond(200, {"status": "ok"}, request_id)
            if path.startswith("/internal/") or path.startswith("/admin/"):
                if not self.authorized_admin():
                    return self.respond(403, {"error": "forbidden"}, request_id)
                return self.handle_admin(path, request_id)
            secret = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
            actor = self.store.authenticate(secret, request_id, self.headers.get("X-Client-Label"))
            if not actor:
                return self.respond(401, {"error": "invalid_credential"}, request_id)
            if path == "/v1/auth/check" and self.command == "GET":
                return self.respond(200, {"credential_id": actor["credential_id"],
                                          "principal_id": actor["principal_id"]}, request_id)
            if path in ("/v1/catalog", "/v1/orders", "/v1/exports", "/v1/credits"):
                operation = path.removeprefix("/v1/").removesuffix("s")
                if path == "/v1/catalog":
                    operation = "catalog"
                data = self.body() if self.command == "POST" else {}
                tenant_id = data.get("tenant_id", actor["tenant_id"])
                amount = data.get("row_count", 1200) if operation == "export" else data.get("amount_cents", 1000)
                if not isinstance(tenant_id, str) or not isinstance(amount, int) or amount <= 0:
                    raise ValueError("invalid business input")
                if (operation == "catalog" and self.command != "GET") or (
                    operation != "catalog" and self.command != "POST"):
                    return self.respond(405, {"error": "method_not_allowed"}, request_id)
                status, result = self.store.business(actor, operation, tenant_id, amount, request_id)
                return self.respond(status, result, request_id)
            return self.respond(404, {"error": "not_found"}, request_id)
        except (ValueError, KeyError, json.JSONDecodeError) as exc:
            return self.respond(400, {"error": str(exc)}, request_id)
        except psycopg.Error:
            emit(stream="service", request_id=request_id, service="auth-api",
                 event="dependency_error", outcome="failed")
            return self.respond(503, {"error": "dependency_unavailable"}, request_id)

    def handle_admin(self, path, request_id):
        if path == "/internal/bootstrap" and self.command == "POST":
            return self.respond(200, self.store.bootstrap(self.body(), request_id), request_id)
        if path == "/internal/grants" and self.command == "POST":
            data = self.body()
            return self.respond(200, self.store.grant(data["credential_id"], data["scope"], request_id), request_id)
        if path == "/admin/keys" and self.command == "GET":
            return self.respond(200, {"keys": self.store.roster()}, request_id)
        if path == "/admin/service-health" and self.command == "GET":
            return self.respond(200, {"services": self.store.service_health()}, request_id)
        match = re.fullmatch(r"/admin/keys/([a-zA-Z0-9_-]+)(?:/(history|replacement|revoke|delete))?", path)
        if match:
            credential_id, action = match.groups()
            if action is None and self.command == "GET":
                rows = self.store.roster(credential_id)
                return self.respond(200 if rows else 404, rows[0] if rows else {"error": "not_found"}, request_id)
            if action == "history" and self.command == "GET":
                return self.respond(200, {"events": self.store.history(credential_id)}, request_id)
            if action == "replacement" and self.command == "POST":
                return self.respond(200, self.store.replacement(credential_id, request_id), request_id)
            if action in ("revoke", "delete") and self.command == "POST":
                return self.respond(200, self.store.revoke(credential_id, request_id,
                    "key_deleted" if action == "delete" else "key_revoked"), request_id)
        return self.respond(404, {"error": "not_found"}, request_id)

    do_GET = handle_request
    do_POST = handle_request


def main():
    Handler.store = Store(os.environ["DATABASE_URL"], os.environ["KEY_PEPPER"])
    Handler.admin_token = os.environ["LAB_ADMIN_TOKEN"]
    port = int(os.environ.get("PORT", "8000"))
    # As a container's PID 1, Python ignores SIGTERM unless it installs a handler; without one,
    # every rollout waits out the full termination grace period before the pod is killed.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
