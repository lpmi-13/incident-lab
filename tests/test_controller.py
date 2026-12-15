import base64
import json
import os
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import psycopg
import pytest

from lab.auth import Handler as AuthHandler, Store as AuthStore, key_hash
from lab.business import Handler as BusinessHandler, Store as BusinessStore
from lab.controller import LEARNER, Controller, Handler as RoomHandler, call, make_scenario
from lab.diagnostics import Handler as DiagnosticsHandler
from lab import controller as controller_module, keys
from tests.helpers import database_url, gateway, reset_database, serve, env_schema_dsn


class EnvTestBusinessHandler(BusinessHandler):
    """The test environment's business API: the same code with its own data."""


def start_stack(dsn, tmp_path, token="test-admin-token"):
    """Real auth, business and diagnostics services behind stand-in gateways for both environments."""
    reset_database(dsn)
    AuthHandler.store, AuthHandler.admin_token = AuthStore(dsn), token
    BusinessHandler.store, BusinessHandler.admin_token = BusinessStore(dsn), token
    EnvTestBusinessHandler.store = BusinessStore(env_schema_dsn(dsn))
    EnvTestBusinessHandler.admin_token = token
    DiagnosticsHandler.directory = tmp_path / "diagnostics"
    DiagnosticsHandler.admin_token = token
    servers = {}
    for name, handler in (("auth", AuthHandler), ("app", BusinessHandler),
                          ("app_test", EnvTestBusinessHandler), ("diag", DiagnosticsHandler)):
        servers[name] = serve(handler)
    servers["edge"] = serve(gateway(servers["auth"][1], servers["app"][1], servers["diag"][1]))
    servers["edge_test"] = serve(gateway(servers["auth"][1], servers["app_test"][1], None, env="test"))
    return {name: url for name, (_, url) in servers.items()}, [server for server, _ in servers.values()]


def stack_controller(urls, tmp_path, token, **kwargs):
    return Controller(app_url=urls["app"], auth_url=urls["auth"], edge_url=urls["edge"],
                      test_app_url=urls["app_test"], test_edge_url=urls["edge_test"],
                      diagnostics_url=urls["diag"], admin_token=token,
                      state_path=tmp_path / "private.json",
                      baseline_seconds=9999, retry_seconds=9999, stable_seconds=0, **kwargs)


def test_service_binding_health_follows_rotation_lineage():
    controller = object.__new__(Controller)
    controller.state = {"bindings": {"prod": {"export": "old"}, "test": {}}}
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


def test_replacement_service_must_have_a_valid_live_binding(monkeypatch):
    controller = object.__new__(Controller)
    controller.edge_url = "http://edge.invalid"
    controller.edge_urls = {"prod": "http://edge.invalid", "test": "http://edge-test.invalid"}
    new_key, owner = "nw_live_" + "N" * 32, "svc_export_abcdef"
    values = {"api_key": new_key, "tenant_id": "t1"}

    controller.kubeconfig = None
    assert not controller.service_binding_uses("export", key_hash(new_key), owner)
    controller.kubeconfig = "/tmp/test-kubeconfig"

    def fake_run(*_args, **_kwargs):
        encoded = {key: base64.b64encode(value.encode()).decode() for key, value in values.items()}
        return type("Result", (), {"stdout": json.dumps({"data": encoded}).encode()})()

    monkeypatch.setattr(controller_module.subprocess, "run", fake_run)
    monkeypatch.setattr(controller_module, "call", lambda _base, path, **kwargs:
                        (200, {"principal_id": owner}, {})
                        if path == "/v1/whoami" and kwargs.get("secret") == new_key else (401, {}, {}))
    assert controller.service_binding_uses("export", key_hash(new_key), owner)
    # The Secret must hold the replacement itself: the binding is matched by the key's hash.
    assert not controller.service_binding_uses("export", key_hash("nw_live_" + "O" * 32), owner)
    assert not controller.service_binding_uses("export", key_hash(new_key), "svc_other")
    values["api_key"] = "nw_live_" + "W" * 32
    assert not controller.service_binding_uses("export", key_hash(new_key), owner)


def test_ready_room_starts_incident_without_a_baseline_wait(monkeypatch):
    controller = object.__new__(Controller)
    controller.state = make_scenario(b"a" * 32)
    controller.lock = threading.RLock()
    controller.baseline_seconds = 0
    controller.retry_seconds = 30
    calls = []

    class OnePass:
        count = 0

        def wait(self, _seconds):
            self.count += 1
            return self.count > 1

    controller.stop = OnePass()
    monkeypatch.setattr(controller, "preflight_checks", lambda: {"ready": True})
    monkeypatch.setattr(controller, "seed_context", lambda: calls.append("context"))

    def start():
        calls.append("start")
        controller.state["phase"] = "baseline"
        controller.state["started_at"] = datetime.now(timezone.utc).isoformat()

    def trigger():
        calls.append("trigger")
        controller.state["phase"] = "incident"

    monkeypatch.setattr(controller, "start", start)
    monkeypatch.setattr(controller, "trigger", trigger)
    monkeypatch.setattr(controller, "background", lambda: None)
    monkeypatch.setattr(controller, "attack", lambda: None)
    monkeypatch.setattr(controller, "evaluate", lambda: None)
    controller._loop()
    assert calls == ["context", "start", "trigger"]


@pytest.mark.parametrize("template,event", [
    ("support_export", "tenant_export"),
    ("worker_bundle", "tenant_export"),
    ("release_trace", "credit_approved"),
])
def test_room_lead_points_to_relevant_log_events(template, event, monkeypatch):
    controller = object.__new__(Controller)
    controller.state = make_scenario(b"b" * 32, template)
    assert not controller.evidence_indexed()
    controller.state["context_event_ids"] = ["routine"]
    controller.state["evidence"] = {"action": "a", "leak": "b", "privilege": ["c"]}
    seen = []
    monkeypatch.setattr(controller, "log_seen", lambda value, field: seen.append((value, field)) or True)
    assert controller.evidence_indexed()
    # The scope grant "c" lives only in the key service's audit, never in the index.
    assert seen == [(value, "event_id") for value in ("routine", "a", "b")]
    controller.state["evidence"]["privilege"] = []
    assert not controller.evidence_indexed()
    status = controller.public_status()
    assert f"event:{event}" in status["lead"]["query"]
    assert controller.state["target_ids"][0] not in json.dumps(status["lead"])


@pytest.mark.parametrize("template,path,field,ordinary", [
    ("support_export", "/v1/exports", "row_count", 1200),
    ("worker_bundle", "/v1/exports", "row_count", 1200),
    ("release_trace", "/v1/credits", "amount_cents", 1000),
])
def test_context_has_routine_events_for_the_lead(tmp_path, monkeypatch, template, path, field, ordinary):
    controller = object.__new__(Controller)
    controller.state = make_scenario(b"c" * 32, template)
    controller.state_path = tmp_path / "private.json"
    controller.edge_url = "http://edge.invalid"
    controller.edge_urls = {"prod": "http://edge.invalid", "test": "http://edge-test.invalid"}
    calls = []

    def fake_call(_base, actual_path, **kwargs):
        calls.append((actual_path, kwargs))
        return 200, {"event_id": f"routine-{len(calls)}"}, {}

    monkeypatch.setattr("lab.controller.call", fake_call)
    controller.seed_context()
    assert controller.state["context_event_ids"] == ["routine-1", "routine-2"]
    assert all(actual_path == path and kwargs["data"][field] == ordinary for actual_path, kwargs in calls)
    target_secrets = {controller.key(cid)["secret"] for cid in controller.state["target_ids"]}
    assert all(kwargs["secret"] not in target_secrets for _, kwargs in calls)


def test_baseline_grant_and_scheduled_rotation(tmp_path, monkeypatch):
    state = make_scenario(b"m" * 32, "worker_bundle", True)
    maintenance = state["maintenance"]
    assert maintenance["credential_id"] not in state["target_ids"]
    controller = object.__new__(Controller)
    controller.state = state
    controller.auth_url = "http://auth.invalid"
    controller.admin_token = "test-admin-token"
    controller.state_path = tmp_path / "private.json"
    state["phase"] = "baseline"
    calls = []
    expires = (datetime.now(timezone.utc) + timedelta(seconds=60)).isoformat()

    def fake_call(base, path, **kwargs):
        assert base == controller.auth_url
        # Routine key changes belong to the seeded colleague, never to the learner.
        assert kwargs.get("actor") == ("engineer", state["engineer"])
        calls.append(path)
        if path == "/internal/grants":
            return 200, {"event_id": "grant-event"}, {}
        if path.endswith("/roll"):
            assert kwargs["data"] == {"grace_seconds": 60}
            return 200, {"credential_id": "cred_replacement", "key": "nw_live_" + "M" * 32,
                         "old_expires_at": expires}, {}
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
    # Rolled with a grace period: the old key expires on its own rather than being revoked.
    assert old.get("state", "active") == "active" and old["expires_at"] == expires
    assert maintenance["rotation_done"]
    assert controller.key("cred_replacement")["secret"] == "nw_live_" + "M" * 32
    assert controller.key("cred_replacement")["scopes"] == old["scopes"]
    assert len(calls) == 2
    controller.maintain_baseline()
    assert len(calls) == 2
    assert json.loads(controller.state_path.read_text())["maintenance"]["rotation_done"]


@pytest.mark.parametrize("template,kind", [("support_export", "human"), ("worker_bundle", "service")])
def test_room_containment_requires_evidence_and_protects_service_keys(tmp_path, monkeypatch, template, kind):
    controller = object.__new__(Controller)
    controller.state = make_scenario(b"u" * 32, template)
    controller.state["phase"] = "incident"
    controller.lock = threading.RLock()
    controller.app_url = "http://business.invalid"
    controller.auth_url = "http://auth.invalid"
    controller.edge_url = "http://edge.invalid"
    controller.edge_urls = {"prod": "http://edge.invalid", "test": "http://edge-test.invalid"}
    controller.admin_token = "private-test-token"
    controller.state_path = tmp_path / "private.json"
    credential_id = controller.state["target_ids"][0]
    owner = controller.key(credential_id)["principal_id"]
    replacement_id = "cred_" + "f" * 16
    replacement_key = "nw_live_" + "R" * 32
    row = {"credential_id": credential_id, "display_name": "Example Owner",
           "kind": kind, "name": "on-call 2", "state": "active",
           "scopes": ["catalog:read", "exports:write"], "key_hash": "0" * 64, "env": "prod"}
    calls = []

    def fake_call(_base, path, **kwargs):
        calls.append((path, kwargs.get("method")))
        if kwargs.get("method") == "POST":
            assert kwargs.get("actor") == LEARNER  # Room actions are the learner's own.
        if path == "/v1/keys/" + credential_id:
            return 200, row, {}
        if path == "/v1/keys/" + replacement_id:
            return 200, {"state": "active"}, {}
        if path == "/v1/keys/" + credential_id + "/roll":
            return 200, {"credential_id": replacement_id, "key": replacement_key}, {}
        if path == "/v1/keys/" + credential_id + "/revoke":
            row["state"] = "revoked"
            return 200, {"state": "revoked"}, {}
        if path == "/v1/whoami":
            if kwargs.get("secret") == replacement_key:
                return 200, {"principal_id": owner}, {}
            return (401 if row["state"] == "revoked" else 200), {"principal_id": owner}, {}
        if path == "/v1/catalog" and kwargs.get("secret") == replacement_key:
            return 200, {}, {}
        raise AssertionError(path)

    monkeypatch.setattr("lab.controller.call", fake_call)
    RoomHandler.controller = controller
    room, room_url = serve(RoomHandler)
    try:
        path = "/api/credentials/" + credential_id
        assert call(room_url, path)[0:2] == (409, {"error": "submit_evidence_first"})
        assert not calls
        controller.state["evidence_accepted"] = True
        wrong = controller.state["credentials"][0]["credential_id"]
        if wrong == credential_id:
            wrong = controller.state["credentials"][1]["credential_id"]
        assert call(room_url, "/api/credentials/" + wrong)[0] == 404
        assert not calls
        status, details, _ = call(room_url, path)
        assert status == 200 and details["kind"] == kind
        assert "key_hash" not in details and "private-test-token" not in json.dumps(details)
        form_post = Request(room_url + path + "/rotate", data=b"", method="POST",
                            headers={"Content-Type": "application/x-www-form-urlencoded"})
        with pytest.raises(HTTPError) as error:
            urlopen(form_post)
        assert error.value.code == 415 and row["state"] == "active"
        status, result, _ = call(room_url, path + "/rotate", method="POST")
        if kind == "human":
            assert status == 200 and result["state"] == "revoked"
            assert result["replacement_id"] == replacement_id
            assert result["replacement_secret"] == replacement_key
            assert row["state"] == "revoked"
            assert call(room_url, path + "/rotate", method="POST")[1] == result
            assert sum(path.endswith("/roll") for path, _ in calls) == 1
        else:
            assert status == 409 and result["error"] == "service_requires_rotation"
            assert row["state"] == "active"
            assert all(not path.endswith("/revoke") for path, _ in calls)
    finally:
        room.shutdown()


@pytest.mark.parametrize("env", ["prod", "test"])
@pytest.mark.parametrize("template,two_key", [
    ("support_export", False), ("worker_bundle", False),
    ("worker_bundle", True), ("release_trace", False), ("release_trace", True),
])
def test_incident_real_replay_and_evidence(tmp_path, monkeypatch, capsys, template, two_key, env):
    dsn = database_url()
    token = "test-admin-token"
    urls, servers = start_stack(dsn, tmp_path, token)
    # The incident runs through its own environment's gateway listener.
    edge_url = urls["edge" if env == "prod" else "edge_test"]
    other_edge = urls["edge_test" if env == "prod" else "edge"]
    try:
        controller = stack_controller(urls, tmp_path, token, template=template, two_key=two_key, env=env)
        # The HTTP integration fixture has no Kubernetes Secret; the dedicated binding test covers it.
        monkeypatch.setattr(controller, "service_binding_uses", lambda *_: True)
        # 21 usable keys in each environment: the same owners and key names in both.
        usable = [c for c in controller.state["credentials"]
                  if c.get("state", "active") == "active" and not c.get("expires_at")]
        assert sum(c["env"] == "prod" for c in usable) == sum(c["env"] == "test" for c in usable) == 21
        controller.start()
        controller.trigger()
        target_id = controller.state["target_ids"][0]
        target = controller.key(target_id)
        assert all(controller.key(cid)["env"] == env for cid in controller.state["target_ids"])
        # The key is rejected by the other environment's gateway, so the attack used this one.
        assert call(other_edge, "/v1/whoami", secret=target["secret"])[0] == 401
        assert call(edge_url, "/v1/whoami", secret=target["secret"])[0] == 200
        with psycopg.connect(dsn if env == "prod" else env_schema_dsn(dsn)) as conn:
            assert conn.execute("SELECT count(*) FROM audit_events WHERE event_id = %s",
                                (controller.state["evidence"]["action"],)).fetchone()[0] == 1
        # The leak holds the full keys but never their IDs: the record is found by its hash.
        leak = call(urls["edge"], "/diagnostics/" + controller.state["artifact_id"])[1]["content"]
        assert all(controller.key(cid)["secret"] in leak for cid in controller.state["target_ids"])
        assert not any(c["credential_id"] in leak for c in controller.state["credentials"])
        admin_file = tmp_path / "admin-token"
        admin_file.write_text(token)
        monkeypatch.setenv("KEYS_ADMIN_TOKEN_FILE", str(admin_file))
        monkeypatch.setenv("KEYS_API_URL", urls["auth"])
        monkeypatch.setenv("KEYS_EDGE_URL", urls["edge"])
        monkeypatch.setenv("KEYS_TEST_EDGE_URL", urls["edge_test"])
        keys.main(["list"])
        listing = capsys.readouterr().out
        target_line = next(line for line in listing.splitlines() if key_hash(target["secret"]) in line)
        assert target_line.startswith(target_id) and target["secret"] not in listing
        assert target_line.split()[3] == env
        keys.main(["show", target_id])
        assert target_id in capsys.readouterr().out
        keys.main(["history", target_id])
        history_text = capsys.readouterr().out
        assert "scope" in history_text and controller.state["engineer"] in history_text
        assert controller.state["evidence"]["action"]
        assert controller.state["evidence"]["leak"]
        assert controller.state["evidence"]["privilege"]
        assert controller.evaluate()["passed"] is False
        submission = {"credential_ids": controller.state["target_ids"], "event_ids": controller.state["evidence"]}
        assert controller.evidence_feedback(submission)["accepted"]
        controller.state["evidence_accepted"] = True
        for i, cid in enumerate(controller.state["target_ids"]):
            kind = next(p["kind"] for p in controller.state["principals"]
                        if p["principal_id"] == controller.key(cid)["principal_id"])
            keys.main(["revoke", cid])
            incomplete = controller.evaluate()
            assert not incomplete["passed"]  # Disabling the exposed key alone is insufficient.
            replacement_status, replacement, _ = call(
                urls["auth"], f"/v1/keys/{cid}/roll", method="POST", token=token, actor=LEARNER, data={})
            assert replacement_status == 200
            assert controller.evaluate()["passed"] is False  # An unused replacement is insufficient.
            if kind == "service":
                principal = next(p for p in controller.state["principals"]
                                 if p["principal_id"] == controller.key(cid)["principal_id"])
                path = "/v1/credits" if "credits:write" in controller.key(cid)["scopes"] else "/v1/exports"
                assert call(edge_url, path, method="POST", secret=replacement["key"],
                            data={"tenant_id": principal["tenant_id"]})[0] == 200
            else:
                assert call(edge_url, "/v1/catalog", secret=replacement["key"])[0] == 200
            if i < len(controller.state["target_ids"]) - 1:
                assert controller.evaluate()["passed"] is False
        assert call(edge_url, "/v1/whoami", secret=target["secret"])[0] == 401
        privileged_path = "/v1/credits" if template == "release_trace" else "/v1/exports"
        assert call(edge_url, privileged_path, method="POST", secret=target["secret"],
                    data={"tenant_id": controller.state["tenants"][0]["tenant_id"]})[0] == 401
        controller.state["evidence_accepted"] = False
        assert controller.evaluate()["passed"] is True
        assert controller.state["phase"] == "incident"  # Investigation evidence is a separate completion gate.
        controller.state["evidence_accepted"] = True
        controller.evaluate()
        final_check = controller.evaluate()
        assert final_check["passed"] is True, final_check
        assert controller.public_status()["debrief"]["seed"] == controller.state["seed"]
        assert controller.public_status()["debrief"]["env"] == env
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
        for server in servers:
            server.shutdown()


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
    assert all(item["metadata"]["labels"] == {controller_module.SCENARIO_LABEL: "true"}
               for item in resources)  # A new scenario deletes both by this label.
    assert resources[0]["stringData"]["trace"] == "credential cil_synthetic-secret"
    assert resources[1]["kind"] == "Job"
    assert "cil_synthetic-secret" not in json.dumps(resources[1])
    script = resources[1]["spec"]["template"]["spec"]["containers"][0]["command"][2]
    compile(script, "release-trace-job", "exec")
    assert controller.state["evidence"]["trace"]


def bare_controller(tmp_path, state):
    controller = object.__new__(Controller)
    controller.state = state
    controller.lock = threading.RLock()
    controller.state_path = tmp_path / "private.json"
    controller.app_url, controller.edge_url = "http://app.invalid", "http://edge.invalid"
    controller.app_urls = {"prod": "http://app.invalid", "test": "http://app-test.invalid"}
    controller.edge_urls = {"prod": "http://edge.invalid", "test": "http://edge-test.invalid"}
    return controller


def test_variant_choice_is_seeded_and_covers_one_and_two_keys():
    variants = {controller_module.choose_variant(bytes([i]) * 32) for i in range(60)}
    assert {template for template, _ in variants} == set(controller_module.TEMPLATES)
    assert ("support_export", True) not in variants  # Support export has one exposed key.
    assert {two_key for template, two_key in variants if template == "worker_bundle"} == {False, True}
    assert controller_module.choose_variant(b"s" * 32) == controller_module.choose_variant(b"s" * 32)


def test_new_scenario_queues_one_fresh_seed(tmp_path):
    controller = bare_controller(tmp_path, make_scenario(b"o" * 32))
    controller.state["phase"] = "incident"
    old_seed = controller.state["seed"]
    status = controller.new_scenario()
    assert status["phase"] == "provisioning" and status["scenario_number"] == 2
    new_seed = controller.state["seed"]
    assert new_seed != old_seed and controller.state["reset"] is True
    template, two_key = controller_module.choose_variant(bytes.fromhex(new_seed))
    assert controller.state["template"] == template
    assert len(controller.state["target_ids"]) == (2 if two_key else 1)
    # A second click while the reset is under way does not replace the queued scenario.
    controller.new_scenario()
    assert controller.state["seed"] == new_seed and controller.state["scenario_number"] == 2
    saved = json.loads(controller.state_path.read_text())
    assert saved["seed"] == new_seed and saved["phase"] == "provisioning"
    assert "debrief" not in controller.public_status()


def test_reset_provisioning_rebuilds_the_world_in_order(tmp_path, monkeypatch):
    controller = bare_controller(tmp_path, make_scenario(b"r" * 32, "worker_bundle", True))
    controller.state.update(phase="provisioning", reset=True, scenario_number=4)
    controller.app_url = "http://business.invalid"
    controller.app_urls = {"prod": "http://business.invalid", "test": "http://business-test.invalid"}
    controller.auth_url = "http://auth.invalid"
    controller.diagnostics_url = "http://diagnostics.invalid"
    controller.admin_token = "private-test-token"
    controller.kubeconfig = "/tmp/test-kubeconfig"
    controller.manifest_dir = tmp_path / "manifests"
    controller.manifest_dir.mkdir()
    controller.log_url = "http://logs.invalid"
    controller.log_storage = str(tmp_path / "var" / "victorialogs")
    controller.log_service = "victoria-logs"
    controller.log_flush_seconds = 0
    storage = Path(controller.log_storage)
    (storage / "partitions" / "20261214").mkdir(parents=True)
    (storage / "partitions" / "20261214" / "data.bin").write_text("old scenario")
    (storage / "flock.lock").write_text("")
    steps = []

    def fake_call(base, path, **kwargs):
        steps.append(("call", kwargs.get("method", "GET"), path))
        if path == "/internal/bootstrap":
            assert kwargs["data"]["replace"] is True
            if base == controller.auth_url:
                assert {c["credential_id"] for c in kwargs["data"]["credentials"]} == \
                    {c["credential_id"] for c in controller.state["credentials"]}
            else:
                assert base in controller.app_urls.values()
                assert kwargs["data"]["tenants"] == controller.state["tenants"]
        return 200, {}, {}

    applied = []

    def fake_run(command, **kwargs):
        steps.append(tuple(command[:3]))
        if command[:2] == ["kubectl", "apply"] and kwargs.get("input"):
            applied.extend(json.loads(kwargs["input"])["items"])
        return type("Result", (), {"stdout": b""})()

    monkeypatch.setattr("lab.controller.call", fake_call)
    monkeypatch.setattr(controller_module.subprocess, "run", fake_run)
    monkeypatch.setattr(controller, "log_store_healthy", lambda: True)
    controller.provision()

    names = [step[2] if step[0] == "call" else " ".join(step) for step in steps]
    assert names.index("/internal/artifacts") < names.index("kubectl -n prod")
    assert names.index("/internal/artifacts") < names.index("kubectl -n test")
    assert names.index("kubectl apply -f") < names.index("/internal/bootstrap")
    assert names[-2:] == ["systemctl stop victoria-logs", "systemctl start victoria-logs"]
    assert ("call", "DELETE", "/internal/artifacts") in steps
    commands = [" ".join(step) for step in steps if step[0] != "call"]
    # Each environment: delete scenario artifacts, one restart, then one status per Deployment.
    for env in ("prod", "test"):
        assert commands.count("kubectl -n " + env) == 2 + len(controller_module.RESTART_ON_RESET[env])
    assert commands.count("kubectl -n platform") == 2  # The key service: restart and status.
    bound = {(item["metadata"]["namespace"], item["metadata"]["name"]): item["stringData"]
             for item in applied}
    assert len(bound) == 8
    for env, services in controller.state["bindings"].items():
        for service, credential_id in services.items():
            # The client's Secret holds its key and tenant only; its key ID would skip the hash step.
            assert controller.key(credential_id)["env"] == env
            assert bound[env, service + "-key"] == {"api_key": controller.key(credential_id)["secret"],
                                                    "tenant_id": bound[env, service + "-key"]["tenant_id"]}
    # One key service for both environments, and each environment's own business API.
    assert sum(step == ("call", "POST", "/internal/bootstrap") for step in steps) == 3
    assert storage.is_dir() and not any(storage.iterdir())
    assert controller.state["phase"] == "ready" and "reset" not in controller.state
    assert json.loads(controller.state_path.read_text())["phase"] == "ready"


def test_log_wipe_refuses_an_unsafe_storage_path(tmp_path, monkeypatch):
    controller = bare_controller(tmp_path, {})
    controller.log_url = "http://logs.invalid"
    controller.log_storage = "/var"
    commands = []
    monkeypatch.setattr(controller_module.subprocess, "run", lambda command, **_: commands.append(command))
    with pytest.raises(RuntimeError):
        controller.wipe_logs()
    assert not commands


def test_failed_reset_stays_queued_and_is_retried(tmp_path):
    controller = bare_controller(tmp_path, make_scenario(b"q" * 32))
    controller.state.update(phase="provisioning", reset=True)
    controller.provision_retry_seconds = 0
    attempts = []

    def provision():
        attempts.append(controller.state["phase"])
        if len(attempts) == 1:
            raise RuntimeError("identity bootstrap failed")
        controller.state["phase"] = "ready"

    class TwoPasses:
        count = 0

        def wait(self, _seconds):
            self.count += 1
            return self.count > 2

    controller.provision = provision
    controller.stop = TwoPasses()
    controller._loop()
    assert attempts == ["provisioning", "provisioning"]
    assert controller.state["phase"] == "ready"


def test_room_starts_a_new_scenario_only_by_json(tmp_path):
    controller = bare_controller(tmp_path, make_scenario(b"n" * 32))
    controller.state["phase"] = "complete"
    RoomHandler.controller = controller
    room, room_url = serve(RoomHandler)
    try:
        form_post = Request(room_url + "/api/scenarios", data=b"", method="POST",
                            headers={"Content-Type": "application/x-www-form-urlencoded"})
        with pytest.raises(HTTPError) as error:
            urlopen(form_post)
        assert error.value.code == 415 and controller.state["phase"] == "complete"
        status, result, _ = call(room_url, "/api/scenarios", method="POST", data={})
        assert status == 202 and result["phase"] == "provisioning" and result["scenario_number"] == 2
        assert call(room_url, "/api/end", method="POST")[0] == 409
        with urlopen(room_url + "/") as response:
            assert "data-new-scenario" in response.read().decode()
    finally:
        room.shutdown()


def test_diagnostics_clear_requires_the_admin_token(tmp_path):
    DiagnosticsHandler.directory = tmp_path / "diagnostics"
    DiagnosticsHandler.admin_token = "private-test-token"
    diag, diag_url = serve(DiagnosticsHandler)
    try:
        assert call(diag_url, "/internal/artifacts/capture_abcdef1234", method="PUT",
                    token="private-test-token",
                    data={"content": "synthetic"})[0] == 200
        assert call(diag_url, "/internal/artifacts", method="DELETE")[0] == 403
        assert call(diag_url, "/diagnostics/capture_abcdef1234")[0] == 200
        status, result, _ = call(diag_url, "/internal/artifacts", method="DELETE",
                                 token="private-test-token")
        assert status == 200 and result["removed"] == 1
        assert call(diag_url, "/diagnostics/capture_abcdef1234")[0] == 404
    finally:
        diag.shutdown()


def seed_for(variant, env=None):
    return next(seed for seed in (bytes([i, j]) * 16 for i in range(256) for j in range(4))
                if controller_module.choose_variant(seed) == variant
                and env in (None, controller_module.choose_env(seed)))


@pytest.mark.parametrize("variant,env", [
    (("support_export", False), "test"), (("worker_bundle", False), "prod"),
    (("worker_bundle", True), "test"), (("release_trace", False), "prod"),
    (("release_trace", True), "test"),
])
def test_new_scenario_replaces_the_real_identity_world(tmp_path, monkeypatch, variant, env):
    dsn = database_url()
    monkeypatch.setattr(controller_module.secrets, "token_bytes", lambda _n: seed_for(variant, env))
    token = "test-admin-token"
    urls, servers = start_stack(dsn, tmp_path, token)
    edge_url = urls["edge"]
    try:
        controller = stack_controller(urls, tmp_path, token, seed="ab" * 32)
        controller.stop.set()  # Drive every phase from the test, not the background loop.
        controller.thread.join(timeout=2)
        controller.start()
        controller.trigger()
        old = controller.state
        old_secret = controller.key(old["target_ids"][0])["secret"]
        old_test_secret = next(c["secret"] for c in old["credentials"] if c["env"] == "test")
        assert call(edge_url, "/v1/whoami", secret=old_secret)[0] == 200
        assert call(urls["edge_test"], "/v1/whoami", secret=old_test_secret)[0] == 200
        assert call(edge_url, "/diagnostics/" + old["artifact_id"])[0] == 200

        controller.new_scenario()
        controller.provision()
        assert controller.state["phase"] == "ready" and controller.state["scenario_number"] == 2
        assert controller.state["seed"] != old["seed"]
        assert controller.state["template"] == variant[0]
        assert controller.state["env"] == env
        assert len(controller.state["target_ids"]) == (2 if variant[1] else 1)
        assert call(edge_url, "/v1/whoami", secret=old_secret)[0] == 401
        assert call(urls["edge_test"], "/v1/whoami", secret=old_test_secret)[0] == 401
        assert call(edge_url, "/diagnostics/" + old["artifact_id"])[0] == 404
        with psycopg.connect(dsn) as conn:
            old_ids = [c["credential_id"] for c in old["credentials"]]
            assert conn.execute("SELECT count(*) FROM key_events WHERE credential_id = ANY(%s)",
                                (old_ids,)).fetchone()[0] == 0
            old_tenants = [t["tenant_id"] for t in old["tenants"]]
            assert conn.execute("SELECT count(*) FROM audit_events WHERE tenant_id = ANY(%s)",
                                (old_tenants,)).fetchone()[0] == 0
            assert conn.execute("SELECT count(*) FROM credentials").fetchone()[0] == \
                len(controller.state["credentials"])
        with psycopg.connect(env_schema_dsn(dsn)) as conn:
            # The test environment's business data was replaced too.
            assert conn.execute("SELECT count(*) FROM audit_events WHERE tenant_id = ANY(%s)",
                                (old_tenants,)).fetchone()[0] == 0
            assert {row[0] for row in conn.execute("SELECT tenant_id FROM tenants")} == \
                {t["tenant_id"] for t in controller.state["tenants"]}

        # The fresh scenario runs end to end on the replaced world.
        controller.seed_context()
        controller.start()
        controller.trigger()
        assert controller.state["phase"] == "incident"
        assert controller.state["evidence"]["action"] and controller.state["evidence"]["leak"]
        with psycopg.connect(dsn if env == "prod" else env_schema_dsn(dsn)) as conn:
            assert conn.execute("SELECT count(*) FROM audit_events WHERE event_id = %s",
                                (controller.state["evidence"]["action"],)).fetchone()[0] == 1
    finally:
        for server in servers:
            server.shutdown()
