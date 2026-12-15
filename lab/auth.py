"""Key service modelled on Unkey's key lifecycle: create, verify, roll with a grace period, revoke.

Keys are stored only as the hex SHA-256 of their value. Verification writes nothing to the
shared log index; key lifecycle events go to key_events with the actor who caused them.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import signal
import string
import sys
import uuid
from http import HTTPStatus
from http.server import ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import psycopg
from psycopg.rows import dict_row

from lab.service import JSONHandler, emit


ENV_PREFIX = {"prod": "nw_live_", "test": "nw_test_"}
KEY_ALPHABET = string.ascii_letters + string.digits
ACTOR_KINDS = ("system", "engineer", "learner")
MAX_GRACE_SECONDS = 86400


def key_hash(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def new_key(env: str) -> str:
    return ENV_PREFIX[env] + "".join(secrets.choice(KEY_ALPHABET) for _ in range(32))


def key_env(key: str) -> str | None:
    return next((env for env, prefix in ENV_PREFIX.items() if key.startswith(prefix)), None)


def new_id(prefix: str) -> str:
    return prefix + "_" + uuid.uuid4().hex[:16]


class Store:
    def __init__(self, dsn: str):
        self.dsn = dsn

    def connect(self):
        return psycopg.connect(self.dsn, row_factory=dict_row)

    @staticmethod
    def record(cur, *, request_id, credential_id, principal_id, event, actor, details=None):
        event_id = str(uuid.uuid4())
        kind, name = actor
        cur.execute("""INSERT INTO key_events
            (event_id,request_id,credential_id,principal_id,event,actor_kind,actor_name,details)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s::jsonb)""",
            (event_id, request_id, credential_id, principal_id, event, kind, name,
             json.dumps(details or {}, default=str)))
        return event_id

    def bootstrap(self, payload, request_id):
        system = ("system", None)
        with self.connect() as conn, conn.cursor() as cur:
            if payload.get("replace") is True:
                # A new scenario replaces every principal and key in one transaction. TRUNCATE
                # does not fire the row-level trigger, which still blocks UPDATE and DELETE.
                cur.execute("TRUNCATE key_events, grants, credentials, principals")
            else:
                cur.execute("SELECT EXISTS (SELECT 1 FROM principals) AS initialized")
                if cur.fetchone()["initialized"]:
                    raise ValueError("already initialized")
            for principal in payload["principals"]:
                cur.execute("INSERT INTO principals VALUES (%s,%s,%s,%s)",
                            (principal["principal_id"], principal["display_name"],
                             principal["kind"], principal["tenant_id"]))
            for credential in payload["credentials"]:
                env = key_env(credential["secret"])
                if env is None or credential.get("env", env) != env:
                    raise ValueError("key prefix does not match its environment")
                cur.execute("""INSERT INTO credentials
                    (credential_id,principal_id,name,env,key_hash,expires_at,state,revoked_at)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,
                            CASE WHEN %s='revoked' THEN now() END)""",
                    (credential["credential_id"], credential["principal_id"], credential["name"],
                     env, key_hash(credential["secret"]), credential.get("expires_at"),
                     credential.get("state", "active"), credential.get("state", "active")))
                for scope in credential["scopes"]:
                    cur.execute("INSERT INTO grants VALUES (%s,%s)",
                                (credential["credential_id"], scope))
                self.record(cur, request_id=request_id, credential_id=credential["credential_id"],
                            principal_id=credential["principal_id"], event="key_created",
                            actor=system, details={"name": credential["name"], "env": env})
            return {"principals": len(payload["principals"]),
                    "credentials": len(payload["credentials"])}

    def verify(self, key, gateway_env):
        """Return Unkey-style (code, identity). Only VALID carries an identity."""
        if not key:
            return "MISSING", None
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("""SELECT c.credential_id,c.principal_id,c.env,c.state,
                c.expires_at IS NOT NULL AND c.expires_at <= now() AS expired,
                p.tenant_id FROM credentials c JOIN principals p USING (principal_id)
                WHERE c.key_hash=%s""", (key_hash(key),))
            row = cur.fetchone()
            if not row:
                return "NOT_FOUND", None
            if row["state"] == "revoked":
                return "REVOKED", None
            if row["expired"]:
                return "EXPIRED", None
            if row["env"] != gateway_env:
                return "WRONG_ENVIRONMENT", None
            cur.execute("UPDATE credentials SET last_used_at=now() WHERE credential_id=%s",
                        (row["credential_id"],))
            cur.execute("SELECT scope FROM grants WHERE credential_id=%s ORDER BY scope",
                        (row["credential_id"],))
            return "VALID", {"principal_id": row["principal_id"], "tenant_id": row["tenant_id"],
                             "env": row["env"], "scopes": [r["scope"] for r in cur.fetchall()]}

    def roster(self, credential_id=None, hashed=None, env=None):
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("""SELECT c.credential_id,c.principal_id,p.display_name,p.kind,p.tenant_id,
                c.name,c.env,c.key_hash,c.created_at,c.last_used_at,c.expires_at,c.state,
                c.replaces_id,c.revoked_at,
                COALESCE(array_agg(g.scope ORDER BY g.scope) FILTER (WHERE g.scope IS NOT NULL),
                         '{}') AS scopes
                FROM credentials c JOIN principals p USING (principal_id)
                LEFT JOIN grants g USING (credential_id)
                WHERE (%(id)s::text IS NULL OR c.credential_id=%(id)s)
                  AND (%(hash)s::text IS NULL OR c.key_hash=%(hash)s)
                  AND (%(env)s::text IS NULL OR c.env=%(env)s)
                GROUP BY c.credential_id,p.principal_id ORDER BY p.display_name,c.name,c.created_at""",
                {"id": credential_id, "hash": hashed, "env": env})
            return cur.fetchall()

    def events(self, credential_id=None, actor_kind=None):
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("""SELECT event_id,occurred_at,request_id,credential_id,principal_id,event,
                actor_kind,actor_name,details FROM key_events
                WHERE (%(id)s::text IS NULL OR credential_id=%(id)s)
                  AND (%(actor)s::text IS NULL OR actor_kind=%(actor)s)
                ORDER BY occurred_at,event_id""", {"id": credential_id, "actor": actor_kind})
            return cur.fetchall()

    def grant(self, credential_id, scope, request_id, actor):
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT principal_id FROM credentials WHERE credential_id=%s", (credential_id,))
            row = cur.fetchone()
            if not row:
                raise KeyError(credential_id)
            cur.execute("INSERT INTO grants VALUES (%s,%s) ON CONFLICT DO NOTHING", (credential_id, scope))
            changed = cur.rowcount > 0
            event_id = self.record(cur, request_id=request_id, credential_id=credential_id,
                                   principal_id=row["principal_id"], actor=actor,
                                   event="scope_granted" if changed else "scope_confirmed",
                                   details={"scope": scope})
            return {"event_id": event_id}

    def roll(self, credential_id, request_id, actor, grace_seconds=None):
        """Issue a replacement with the same owner, environment and scopes.

        With grace_seconds the old key expires that many seconds from now, if it is still
        active; without it the old key stays active until it is revoked. A revoked key can still
        be rolled, which repairs a key that was disabled by mistake.
        """
        if grace_seconds is not None and (type(grace_seconds) is not int or
                                          not 0 <= grace_seconds <= MAX_GRACE_SECONDS):
            raise ValueError("grace_seconds must be an integer from 0 to 86400")
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM credentials WHERE credential_id=%s FOR UPDATE", (credential_id,))
            old = cur.fetchone()
            if not old:
                raise KeyError(credential_id)
            key, replacement_id = new_key(old["env"]), new_id("cred")
            cur.execute("""INSERT INTO credentials
                (credential_id,principal_id,name,env,key_hash,replaces_id)
                VALUES (%s,%s,%s,%s,%s,%s)""",
                (replacement_id, old["principal_id"], old["name"], old["env"], key_hash(key),
                 credential_id))
            cur.execute("INSERT INTO grants SELECT %s,scope FROM grants WHERE credential_id=%s",
                        (replacement_id, credential_id))
            old_expires_at = old["expires_at"]
            if old["state"] == "active" and grace_seconds is not None:
                cur.execute("""UPDATE credentials SET expires_at=LEAST(
                        COALESCE(expires_at, 'infinity'::timestamptz),
                        now() + make_interval(secs => %s))
                    WHERE credential_id=%s RETURNING expires_at""", (grace_seconds, credential_id))
                old_expires_at = cur.fetchone()["expires_at"]
            self.record(cur, request_id=request_id, credential_id=credential_id,
                        principal_id=old["principal_id"], event="key_rolled", actor=actor,
                        details={"replacement_id": replacement_id, "grace_seconds": grace_seconds,
                                 "expires_at": old_expires_at})
            self.record(cur, request_id=request_id, credential_id=replacement_id,
                        principal_id=old["principal_id"], event="key_created", actor=actor,
                        details={"replaces_id": credential_id})
            return {"credential_id": replacement_id, "key": key, "replaces_id": credential_id,
                    "old_expires_at": old_expires_at}

    def revoke(self, credential_id, request_id, actor):
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("""UPDATE credentials SET state='revoked',revoked_at=now()
                WHERE credential_id=%s AND state='active' RETURNING principal_id""", (credential_id,))
            row = cur.fetchone()
            if not row:
                raise KeyError(credential_id)
            event_id = self.record(cur, request_id=request_id, credential_id=credential_id,
                                   principal_id=row["principal_id"], event="key_revoked", actor=actor)
            return {"event_id": event_id, "state": "revoked"}


class Handler(JSONHandler):
    store: Store

    def actor(self):
        kind = self.headers.get("X-Actor-Kind", "")
        name = self.headers.get("X-Actor-Name", "").strip() or None
        if kind not in ACTOR_KINDS:
            raise ValueError("X-Actor-Kind must be system, engineer or learner")
        if kind == "engineer":
            if not name or not re.fullmatch(r"[A-Za-z][A-Za-z .'-]{0,79}", name):
                raise ValueError("an engineer actor needs a name")
            return kind, name
        return kind, None

    def handle_request(self):
        request_id = self.request_id()
        url = urlparse(self.path)
        try:
            if url.path == "/healthz":
                with self.store.connect() as conn, conn.cursor() as cur:
                    cur.execute("SELECT 1")
                return self.respond(200, {"status": "ok"}, request_id)
            if url.path == "/v1/verify":
                return self.verify(request_id)
            if not self.authorized_admin():
                return self.respond(403, {"error": "forbidden"}, request_id)
            return self.handle_admin(url, request_id)
        except KeyError:
            return self.respond(404, {"error": "not_found"}, request_id)
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            return self.respond(400, {"error": str(exc)}, request_id)
        except psycopg.Error:
            emit(stream="service", request_id=request_id, service="auth-api",
                 event="dependency_error", outcome="failed")
            return self.respond(503, {"error": "dependency_unavailable"}, request_id)

    def verify(self, request_id):
        # Called by the gateway's auth_request for every API call. Nothing is logged here.
        gateway_env = self.headers.get("X-Gateway-Env", "")
        if gateway_env not in ENV_PREFIX:
            return self.respond(400, {"error": "unknown gateway environment"}, request_id)
        key = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        code, identity = self.store.verify(key, gateway_env)
        if not identity:
            return self.respond(HTTPStatus.UNAUTHORIZED, {"valid": False, "code": code}, request_id,
                                {"X-Auth-Result": code})
        return self.respond(200, {"valid": True, "code": code}, request_id, {
            "X-Auth-Result": code, "X-Principal-ID": identity["principal_id"],
            "X-Tenant-ID": identity["tenant_id"], "X-Scopes": ",".join(identity["scopes"]),
            "X-Key-Env": identity["env"]})

    def handle_admin(self, url, request_id):
        path, method = url.path, self.command
        if path == "/internal/bootstrap" and method == "POST":
            return self.respond(200, self.store.bootstrap(self.body(), request_id), request_id)
        if path == "/internal/grants" and method == "POST":
            data = self.body()
            return self.respond(200, self.store.grant(data["credential_id"], data["scope"],
                                                      request_id, self.actor()), request_id)
        if path == "/v1/keys" and method == "GET":
            query = parse_qs(url.query)
            hashed = query.get("hash", [None])[0]
            if hashed is not None:
                hashed = hashed.strip().lower()
                if not re.fullmatch(r"[0-9a-f]{64}", hashed):
                    raise ValueError("hash must be 64 hex characters")
            env = query.get("env", [None])[0]
            if env is not None and env not in ENV_PREFIX:
                raise ValueError("env must be prod or test")
            return self.respond(200, {"keys": self.store.roster(hashed=hashed, env=env)}, request_id)
        if path == "/v1/events" and method == "GET":
            # Every key's history by one kind of actor: how the evaluator sees the learner's actions.
            actor_kind = parse_qs(url.query).get("actor_kind", [None])[0]
            if actor_kind is not None and actor_kind not in ACTOR_KINDS:
                raise ValueError("actor_kind must be system, engineer or learner")
            return self.respond(200, {"events": self.store.events(actor_kind=actor_kind)}, request_id)
        match = re.fullmatch(r"/v1/keys/([a-zA-Z0-9_-]+)(?:/(events|roll|revoke))?", path)
        if match:
            credential_id, action = match.groups()
            if action is None and method == "GET":
                rows = self.store.roster(credential_id)
                if not rows:
                    raise KeyError(credential_id)
                return self.respond(200, rows[0], request_id)
            if action == "events" and method == "GET":
                return self.respond(200, {"events": self.store.events(credential_id)}, request_id)
            if action == "roll" and method == "POST":
                grace = self.body().get("grace_seconds")
                return self.respond(200, self.store.roll(credential_id, request_id, self.actor(), grace),
                                    request_id)
            if action == "revoke" and method == "POST":
                return self.respond(200, self.store.revoke(credential_id, request_id, self.actor()),
                                    request_id)
        return self.respond(404, {"error": "not_found"}, request_id)

    do_GET = handle_request
    do_POST = handle_request


def main():
    Handler.store = Store(os.environ["DATABASE_URL"])
    Handler.admin_token = os.environ["LAB_ADMIN_TOKEN"]
    # As a container's PID 1, Python ignores SIGTERM unless it installs a handler.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8001"))), Handler).serve_forever()


if __name__ == "__main__":
    main()
