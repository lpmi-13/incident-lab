import json
import os
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import psycopg
import pytest

from lab.controller import Controller, Handler as RoomHandler, call, make_scenario
from lab.diagnostics import Handler as DiagnosticsHandler
from lab.identity import Handler as IdentityHandler, Store
from lab import keys


def test_service_binding_health_follows_rotation_lineage():
    controller = object.__new__(Controller)
    controller.state = {"bindings": {"export": "old"}}
    roster = {
        "old": {"state": "revoked", "replaces_id": None},
        "replacement": {"state": "revoked", "replaces_id": "old"},
        "current": {"state": "active", "replaces_id": "replacement"},
    }
    services = [{"credential_id": "current", "last_success": datetime.now(timezone.utc).isoformat()}]
    assert controller.bindings_healthy(roster, services)
    assert not controller.bindings_healthy(roster, [])
    roster["current"]["state"] = "revoked"
    assert not controller.bindings_healthy(roster, services)


def test_baseline_grant_and_scheduled_rotation(tmp_path, monkeypatch):
    state = make_scenario(b"m" * 32, "worker_bundle", True)
    maintenance = state["maintenance"]
    assert maintenance["credential_id"] not in state["target_ids"]
    controller = object.__new__(Controller)
    controller.state = state
    controller.app_url = "http://identity.invalid"
    controller.admin_token = "test-admin-token"
    controller.state_path = tmp_path / "private.json"
    state["phase"] = "baseline"
    calls = []

    def fake_call(_base, path, **_kwargs):
        calls.append(path)
        if path == "/internal/grants":
            return 200, {"event_id": "grant-event"}, {}
        if path.endswith("/replacement"):
            return 200, {"credential_id": "cred_replacement", "secret": "cil_replacement"}, {}
        if path.endswith("/revoke"):
            return 200, {"state": "revoked"}, {}
        raise AssertionError(path)

    monkeypatch.setattr("lab.controller.call", fake_call)
    state["started_at"] = (datetime.now(timezone.utc) - timedelta(seconds=35)).isoformat()
    controller.maintain_baseline()
    old = controller.key(maintenance["credential_id"])
    assert maintenance["grant_done"] and "credits:write" in old["scopes"]
    assert not maintenance["rotation_done"]
    assert calls == ["/internal/grants"]

    state["started_at"] = (datetime.now(timezone.utc) - timedelta(seconds=65)).isoformat()
    controller.maintain_baseline()
    assert old["state"] == "revoked" and maintenance["rotation_done"]
    assert controller.key("cred_replacement")["secret"] == "cil_replacement"
    assert controller.key("cred_replacement")["scopes"] == old["scopes"]
    assert len(calls) == 3
    assert json.loads(controller.state_path.read_text())["maintenance"]["rotation_done"]


def serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"


@pytest.mark.parametrize("template,two_key", [
    ("support_export", False), ("worker_bundle", False),
    ("worker_bundle", True), ("release_trace", False), ("release_trace", True),
])
def test_incident_real_replay_and_evidence(tmp_path, monkeypatch, capsys, template, two_key):
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL to a disposable PostgreSQL database")
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute("DROP SCHEMA IF EXISTS public CASCADE")
        conn.execute("CREATE SCHEMA public")
        conn.execute(open("schema.sql", encoding="utf-8").read())
    token = "test-admin-token"
    IdentityHandler.store = Store(dsn, "test-pepper-with-enough-entropy-123")
    IdentityHandler.admin_token = token
    DiagnosticsHandler.directory = tmp_path / "diagnostics"
    DiagnosticsHandler.admin_token = token
    app, app_url = serve(IdentityHandler)
    diag, diag_url = serve(DiagnosticsHandler)

    class Edge(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.forward()

        def do_POST(self):
            self.forward()

        def forward(self):
            base = diag_url if self.path.startswith("/diagnostics/") else app_url
            length = int(self.headers.get("Content-Length", "0"))
            data = self.rfile.read(length) if length else None
            headers = {k: v for k, v in self.headers.items() if k.lower() in
                           ("authorization", "x-request-id", "x-client-label", "content-type")}
            req = Request(base + self.path, data=data, method=self.command, headers=headers)
            try:
                response = urlopen(req, timeout=5)
            except HTTPError as exc:
                response = exc
            with response:
                body = response.read()
                self.send_response(response.status)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Content-Type", "application/json")
                if response.headers.get("X-Event-ID"):
                    self.send_header("X-Event-ID", response.headers["X-Event-ID"])
                self.end_headers()
                self.wfile.write(body)

    edge, edge_url = serve(Edge)
    try:
        controller = Controller(app_url=app_url, edge_url=edge_url, diagnostics_url=diag_url,
                                admin_token=token, state_path=tmp_path / "private.json",
                                baseline_seconds=9999, retry_seconds=9999, stable_seconds=0,
                                template=template, two_key=two_key)
        assert len([c for c in controller.state["credentials"] if c.get("state", "active") == "active" and not c.get("expires_at")]) == 21
        controller.start()
        controller.trigger()
        target_id = controller.state["target_ids"][0]
        target = controller.key(target_id)
        admin_file = tmp_path / "admin-token"
        admin_file.write_text(token)
        monkeypatch.setenv("KEYS_ADMIN_TOKEN_FILE", str(admin_file))
        monkeypatch.setenv("KEYS_API_URL", app_url)
        keys.main(["list"])
        assert target_id in capsys.readouterr().out
        keys.main(["show", target_id])
        assert target_id in capsys.readouterr().out
        keys.main(["history", target_id])
        history_text = capsys.readouterr().out
        assert "scope" in history_text
        if template == "release_trace":
            assert controller.state["source_label"] in history_text
        assert controller.state["evidence"]["action"]
        assert controller.state["evidence"]["leak"]
        assert controller.state["evidence"]["privilege"]
        assert controller.evaluate()["passed"] is False
        submission = {"credential_ids": controller.state["target_ids"], "event_ids": controller.state["evidence"]}
        assert controller.evidence_feedback(submission)["accepted"]
        controller.state["evidence_accepted"] = True
        if template == "support_export":
            wrong_id = controller.state["credentials"][0]["credential_id"]
            keys.main(["revoke", wrong_id])
            wrong_check = controller.evaluate()
            assert "an unaffected key or scope changed" in wrong_check["facts"]
            extra_ids = [c["credential_id"] for c in controller.state["credentials"]
                         if c["credential_id"] not in (wrong_id, *controller.state["target_ids"])
                         and c.get("state", "active") == "active" and not c.get("expires_at")][:2]
            for extra_id in extra_ids:
                keys.main(["revoke", extra_id])
            mass_check = controller.evaluate()
            assert "an unaffected key or scope changed" in mass_check["facts"]
            # Reset this disposable test database to continue the success path.
            with psycopg.connect(dsn, autocommit=True) as conn:
                for restored_id in (wrong_id, *extra_ids):
                    conn.execute("UPDATE credentials SET state='active',revoked_at=NULL WHERE credential_id=%s",
                                 (restored_id,))
        for i, cid in enumerate(controller.state["target_ids"]):
            kind = next(p["kind"] for p in controller.state["principals"]
                        if p["principal_id"] == controller.key(cid)["principal_id"])
            if kind == "service":
                call(app_url, f"/admin/keys/{cid}/replacement", method="POST", token=token)
                assert controller.evaluate()["passed"] is False  # Replacement alone leaves the old key valid.
            keys.main(["revoke", cid])
            if i < len(controller.state["target_ids"]) - 1:
                assert controller.evaluate()["passed"] is False
        assert call(edge_url, "/v1/auth/check", secret=target["secret"])[0] == 401
        privileged_path = "/v1/credits" if template == "release_trace" else "/v1/exports"
        assert call(edge_url, privileged_path, method="POST", secret=target["secret"],
                    data={"tenant_id": controller.state["tenants"][0]["tenant_id"]})[0] == 401
        controller.evaluate()
        final_check = controller.evaluate()
        assert final_check["passed"] is True, final_check
        assert controller.public_status()["debrief"]["seed"] == controller.state["seed"]
        assert os.stat(tmp_path / "private.json").st_mode & 0o777 == 0o600
        RoomHandler.controller = controller
        room, room_url = serve(RoomHandler)
        try:
            with urlopen(room_url + "/") as response:
                html = response.read().decode()
            assert "Incident Lab" in html
            assert target_id not in html
            assert call(room_url, "/api/preflight")[1]["ready"]
        finally:
            room.shutdown()
        controller.stop.set()
        controller.thread.join(timeout=2)
    finally:
        edge.shutdown()
        diag.shutdown()
        app.shutdown()


def test_seed_replay_for_every_template():
    seed = bytes.fromhex("ab" * 32)
    for template in ("support_export", "worker_bundle", "release_trace"):
        for two_key in (False, True):
            first = make_scenario(seed, template, two_key)
            second = make_scenario(seed, template, two_key)
            assert first["target_ids"] == second["target_ids"]
            assert [c["secret"] for c in first["credentials"]] == [c["secret"] for c in second["credentials"]]


def test_release_job_holds_leak_in_selected_secret(monkeypatch):
    resources = []

    def fake_run(command, **kwargs):
        if kwargs.get("input"):
            resources.append(json.loads(kwargs["input"]))
        return None

    monkeypatch.setattr("lab.controller.subprocess.run", fake_run)
    controller = object.__new__(Controller)
    controller.kubeconfig = "/tmp/test-kubeconfig"
    controller.state = {"evidence": {}}
    controller.create_release_job("trace_1234567890", "credential cil_synthetic-secret")
    assert resources[0]["kind"] == "Secret"
    assert resources[0]["stringData"]["trace"] == "credential cil_synthetic-secret"
    assert resources[1]["kind"] == "Job"
    assert "cil_synthetic-secret" not in json.dumps(resources[1])
    script = resources[1]["spec"]["template"]["spec"]["containers"][0]["command"][2]
    compile(script, "release-trace-job", "exec")
    assert controller.state["evidence"]["trace"]
