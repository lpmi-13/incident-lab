import base64
import json
import os
import re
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
from lab.controller import (CLUES, LEARNER, Controller, Handler as RoomHandler, call, choose_clue, hint,
                            make_scenario)
from lab.edge_agent import Handler as AgentHandler
from lab import controller as controller_module
from lab.ci import WORKFLOW_TITLE
from tests.helpers import (FakeCI, FakeDaemon, database_url, gateway, reset_database, serve,
                           env_schema_dsn)


class EnvTestBusinessHandler(BusinessHandler):
    """The test environment's business API: the same code with its own data."""


gateway_handlers = {}  # The latest stack's gateways by environment; .lines is their access log.


def start_stack(dsn, tmp_path, token="test-admin-token"):
    """Real auth, business and edge agent services behind stand-in gateways for both environments."""
    reset_database(dsn)
    AuthHandler.store, AuthHandler.admin_token = AuthStore(dsn), token
    BusinessHandler.store, BusinessHandler.admin_token = BusinessStore(dsn), token
    EnvTestBusinessHandler.store = BusinessStore(env_schema_dsn(dsn))
    EnvTestBusinessHandler.admin_token = token
    AgentHandler.admin_token = token
    # The daemon's environment files go here; "restarting" its unit is the test's job.
    AgentHandler.binding_dir = tmp_path / "etc"
    AgentHandler.restart = ("true",)
    servers = {}
    for name, handler in (("auth", AuthHandler), ("app", BusinessHandler),
                          ("app_test", EnvTestBusinessHandler), ("agent", AgentHandler)):
        servers[name] = serve(handler)
    gateway_handlers["prod"] = gateway(servers["auth"][1], servers["app"][1])
    gateway_handlers["test"] = gateway(servers["auth"][1], servers["app_test"][1], env="test")
    servers["edge"] = serve(gateway_handlers["prod"])
    servers["edge_test"] = serve(gateway_handlers["test"])
    return {name: url for name, (_, url) in servers.items()}, [server for server, _ in servers.values()]


def stack_controller(urls, tmp_path, token, **kwargs):
    return Controller(app_url=urls["app"], auth_url=urls["auth"], edge_url=urls["edge"],
                      test_app_url=urls["app_test"], test_edge_url=urls["edge_test"],
                      edge_agent_url=urls["agent"], admin_token=token,
                      state_path=tmp_path / "private.json",
                      baseline_seconds=9999, retry_seconds=9999, stable_seconds=0, **kwargs)


def test_service_binding_health_follows_rotation_lineage():
    controller = object.__new__(Controller)
    controller.kubeconfig = "/tmp/test-kubeconfig"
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


def test_replacement_service_must_be_in_its_binding(monkeypatch):
    controller = object.__new__(Controller)
    new_key = "nw_live_" + "N" * 32
    values = {"api_key": new_key, "tenant_id": "t1"}

    controller.kubeconfig = None
    assert not controller.service_binding_uses("export", key_hash(new_key))
    controller.kubeconfig = "/tmp/test-kubeconfig"
    commands = []

    def fake_run(command, **_kwargs):
        commands.append(command)
        encoded = {key: base64.b64encode(value.encode()).decode() for key, value in values.items()}
        return type("Result", (), {"stdout": json.dumps({"data": encoded}).encode()})()

    monkeypatch.setattr(controller_module.subprocess, "run", fake_run)
    # The check reads the Secret and compares hashes; it never uses the key, which would count
    # as the replacement's use.
    monkeypatch.setattr(controller_module, "call", lambda *_a, **_k: pytest.fail("key sent"))
    assert controller.service_binding_uses("export", key_hash(new_key), "test")
    assert commands[-1][:6] == ["kubectl", "-n", "test", "get", "secret", "export-key"]
    assert not controller.service_binding_uses("export", key_hash("nw_live_" + "O" * 32))
    values["api_key"] = "nw_live_" + "W" * 32
    assert not controller.service_binding_uses("export", key_hash(new_key))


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
    controller.state = make_scenario(b"b" * 32, template, two_key=template == "worker_bundle")
    assert not controller.evidence_indexed()
    controller.state["context_event_ids"] = ["routine"]
    # The pipeline's leak and the second key's first use are logged where the scenario has them.
    extra = {"support_export": None, "worker_bundle": "second_action", "release_trace": "leak"}[template]
    controller.state["evidence"] = {"action": "a", "privilege": ["c"]}
    if extra:
        assert not controller.evidence_indexed()
        controller.state["evidence"][extra] = "b"
    seen = []
    monkeypatch.setattr(controller, "log_seen", lambda value, field: seen.append((value, field)) or True)
    assert controller.evidence_indexed()
    # The scope grant "c" lives only in the key service's audit, never in the index.
    assert seen == [(value, "event_id") for value in ("routine", "a", *(["b"] if extra else []))]
    controller.state["evidence"]["privilege"] = []
    assert not controller.evidence_indexed()
    status = controller.public_status()
    assert f"event:{event}" in status["lead"]["query"]
    assert controller.state["target_ids"][0] not in json.dumps(status["lead"])


@pytest.mark.parametrize("template", ["support_export", "worker_bundle", "release_trace"])
def test_five_hints_never_name_the_caller_or_the_environment(template):
    for clue in CLUES[template]:
        hints = [hint(template, tier, clue) for tier in range(1, 6)]
        assert len(set(hints)) == 5 and hints[0] == CLUES[template][clue]["hint"]
        assert hint(template, 0, clue) == hints[0] and hint(template, 9, clue) == hints[4]
        assert not re.search(r"partner-sync|billing-reconcile|svc_|\b(prod|production|test)\b",
                             " ".join(hints), re.I)


@pytest.mark.parametrize("template", ["support_export", "worker_bundle", "release_trace"])
def test_the_seed_picks_one_clue_and_the_report_gives_only_that(template):
    seeds = [f"{i:064x}" for i in range(600)]
    picks = [choose_clue(seed, template, True) for seed in seeds]
    assert picks == [choose_clue(seed, template, True) for seed in seeds]
    assert set(picks) == set(CLUES[template])
    assert all(picks.count(kind) > 150 for kind in CLUES[template])  # About 200 each.
    # With no successful first request there is no ID to quote.
    assert "object" not in {choose_clue(seed, template, False) for seed in seeds}

    controller = object.__new__(Controller)
    controller.state = make_scenario(b"b" * 32, template)
    controller.state.update(incident_at="2026-12-23T21:45:00+00:00", first_attack={
        "object_id": "0b1c2d3e-0000-4000-8000-000000000001", "at": "2026-12-23T21:43:59+00:00"})
    tenant_id = controller.tenant_of(controller.state["target_ids"][0])
    details = {"account": [tenant_id], "object": ["0b1c2d3e-0000-4000-8000-000000000001"],
               "time": ["21:43 UTC"], "account_time": [tenant_id, "21:43 UTC"],
               "size": ["50,000 rows" if template == "worker_bundle" else "$2,000.00"]}
    for kind in CLUES[template]:
        controller.state["clue"] = kind
        notice = controller.notice()
        shown = notice["body"] + (notice["subject"] or "")
        assert "{" not in shown and notice["customer"] in shown + notice["role"]
        for detail in {detail for values in details.values() for detail in values}:
            assert (detail in shown) == (detail in details[kind]), (kind, detail)


def test_routine_exports_and_credits_cover_every_customer_in_both_environments(monkeypatch):
    controller = object.__new__(Controller)
    controller.state = make_scenario(b"b" * 32)
    controller.edge_urls = {"prod": "http://prod", "test": "http://test"}
    keys = {c["secret"]: c for c in controller.state["credentials"]}
    seen = {"/v1/exports": set(), "/v1/credits": set()}

    def record(base, path, **kwargs):
        if path in seen:
            key = keys[kwargs["secret"]]
            own = controller.tenant_of(key["credential_id"])
            tenant_id = kwargs["data"].get("tenant_id", own)
            # The business API would accept each one: the scope, and the caller's own tenant or any.
            assert {"/v1/exports": "exports:write", "/v1/credits": "credits:write"}[path] in key["scopes"]
            assert tenant_id == own or "tenant:any" in key["scopes"]
            assert kwargs["data"].get("amount_cents", 0) < 200000
            seen[path].add((base, tenant_id))
        return 200, {}, {}

    monkeypatch.setattr(controller_module, "call", record)
    for second in range(3000):
        monkeypatch.setattr(controller_module.time, "time", lambda s=second: 1_800_000_000 + s)
        controller.background()
    # The invoice service credits its own tenant; staff credit the others.
    for env, base in controller.edge_urls.items():
        seen["/v1/credits"].add((base, controller.tenant_of(controller.state["bindings"][env]["invoice"])))
    everywhere = {(base, tenant["tenant_id"]) for base in controller.edge_urls.values()
                  for tenant in controller.state["tenants"]}
    assert seen == {"/v1/exports": everywhere, "/v1/credits": everywhere}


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


def console_controller(tmp_path, template="support_export"):
    controller = bare_controller(tmp_path, make_scenario(b"u" * 32, template))
    controller.auth_url = "http://auth.invalid"
    controller.admin_token = "private-test-token"
    return controller


def fake_key_service(controller, rows, calls):
    """A key service for console tests: rows by ID, rolls and revocations recorded in calls."""
    def fake_call(base, path, **kwargs):
        assert base == controller.auth_url and kwargs.get("token") == "private-test-token"
        calls.append((kwargs.get("method", "GET"), path, kwargs.get("actor"), kwargs.get("data")))
        if kwargs.get("method") == "POST":
            assert kwargs.get("actor") == LEARNER  # Console actions are the learner's own.
        if path == "/v1/keys":
            return 200, {"keys": list(rows.values())}, {}
        parts = path.split("/")
        row = rows.get(parts[3])
        if row is None:
            return 404, {"error": "not_found"}, {}
        if len(parts) == 4:
            return 200, row, {}
        if parts[4] == "events":
            return 200, {"events": [{"event_id": "e1", "occurred_at": "2026-12-15 09:00:00.5+00:00",
                                     "request_id": "r", "credential_id": row["credential_id"],
                                     "principal_id": "p", "event": "scope_confirmed",
                                     "actor_kind": "engineer", "actor_name": "Casey Chen",
                                     "details": {"scope": "exports:write"}}]}, {}
        if parts[4] == "roll":
            return 200, {"credential_id": "cred_" + "f" * 16, "key": "nw_live_" + "R" * 32,
                         "replaces_id": row["credential_id"],
                         "old_expires_at": "2026-12-15 09:05:00+00:00"}, {}
        if parts[4] == "revoke":
            row["state"] = "revoked"
            return 200, {"state": "revoked"}, {}
        raise AssertionError(path)
    return fake_call


def roster_row(credential, kind, **extra):
    return {"credential_id": credential["credential_id"], "display_name": "Example Owner",
            "kind": kind, "tenant_id": "t", "name": credential["name"], "env": credential["env"],
            "key_hash": key_hash(credential["secret"]), "created_at": "2026-12-15 08:00:00+00:00",
            "last_used_at": None, "expires_at": None, "state": "active", "replaces_id": None,
            "revoked_at": None, "scopes": credential["scopes"], "principal_id": credential["principal_id"],
            **extra}


def test_console_status_shows_expiry_as_a_state():
    now = datetime.now(timezone.utc)
    row = {"state": "active", "expires_at": None}
    assert controller_module.key_status(row) == "active"
    row["expires_at"] = (now + timedelta(minutes=5)).isoformat()
    assert controller_module.key_status(row) == "expiring"
    row["expires_at"] = (now - timedelta(days=1)).isoformat()
    assert controller_module.key_status(row) == "expired"  # Not "active", as the old list said.
    row["state"] = "revoked"
    assert controller_module.key_status(row) == "revoked"
    assert controller_module.iso("2026-12-15 09:00:00.123456+00:00") == "2026-12-15T09:00:00.123Z"


def test_console_lists_key_ids_and_acts_as_the_learner(tmp_path, monkeypatch):
    controller = console_controller(tmp_path)
    target = controller.key(controller.state["target_ids"][0])
    service_id = controller.state["bindings"]["prod"]["export"]
    rows = {target["credential_id"]: roster_row(target, "human"),
            service_id: roster_row(controller.key(service_id), "service")}
    calls = []
    monkeypatch.setattr("lab.controller.call", fake_key_service(controller, rows, calls))
    (tmp_path / "ui" / "assets").mkdir(parents=True)
    (tmp_path / "ui" / "index.html").write_text("<title>Key console</title>")
    (tmp_path / "ui" / "favicon.svg").write_text('<svg xmlns="http://www.w3.org/2000/svg"/>')
    (tmp_path / "ui" / "assets" / "index-Ab12.js").write_text("console.log(1)")
    RoomHandler.controller = controller
    RoomHandler.ui_dir = str(tmp_path / "ui")
    room, room_url = serve(RoomHandler)
    try:
        status, listing, _ = call(room_url, "/api/console/keys")
        assert status == 200 and not listing["actions_enabled"]
        assert listing["grace_choices"] == [0, 300, 900, 3600, None]
        shown = {row["credential_id"]: row for row in listing["keys"]}
        assert shown[target["credential_id"]]["status"] == "active"
        assert shown[target["credential_id"]]["owner"] == "Example Owner"
        assert shown[target["credential_id"]]["created_at"] == "2026-12-15T08:00:00.000Z"
        # The console never shows a key, nor its hash or any of its characters.
        assert "key_hash" not in json.dumps(listing) and key_hash(target["secret"]) not in json.dumps(listing)
        assert all(c["secret"] not in json.dumps(listing) and c["secret"][-4:] not in json.dumps(listing)
                   for c in (target, controller.key(service_id)))
        status, detail, _ = call(room_url, "/api/console/keys/" + target["credential_id"])
        assert status == 200 and detail["events"][0]["actor_name"] == "Casey Chen"
        assert detail["events"][0]["occurred_at"] == "2026-12-15T09:00:00.500Z"
        assert call(room_url, "/api/console/keys/cred_" + "0" * 16)[0] == 404

        roll = "/api/console/keys/" + target["credential_id"] + "/roll"
        # Before the incident nothing changes keys.
        assert call(room_url, roll, method="POST", data={"grace_seconds": 300})[1] == \
            {"error": "no_active_incident"}
        controller.state["phase"] = "incident"
        form_post = Request(room_url + roll, data=b"", method="POST",
                            headers={"Content-Type": "application/x-www-form-urlencoded"})
        with pytest.raises(HTTPError) as error:
            urlopen(form_post)
        assert error.value.code == 415
        for grace in (45, "300", True, 300.0):
            assert call(room_url, roll, method="POST", data={"grace_seconds": grace})[0] == 400
        assert not any(method == "POST" for method, *_ in calls)
        status, rolled, _ = call(room_url, roll, method="POST", data={"grace_seconds": 300})
        assert status == 200 and rolled["key"] == "nw_live_" + "R" * 32
        assert rolled["old_expires_at"] == "2026-12-15T09:05:00.000Z"
        assert ("POST", "/v1/keys/" + target["credential_id"] + "/roll", LEARNER,
                {"grace_seconds": 300}) in calls
        # "Until revoked" sends no grace period: the old key stays active.
        call(room_url, "/api/console/keys/" + service_id + "/roll", method="POST", data={"grace_seconds": None})
        assert ("POST", "/v1/keys/" + service_id + "/roll", LEARNER, {}) in calls
        assert [r["replacement_id"] for r in controller.state["learner_rolls"]] == ["cred_" + "f" * 16] * 2

        revoke = "/api/console/keys/" + target["credential_id"] + "/revoke"
        assert call(room_url, revoke, method="POST", data={})[0] == 200
        assert call(room_url, revoke, method="POST", data={})[1] == {"error": "already_revoked"}

        with urlopen(room_url + "/console/") as response:
            assert "Key console" in response.read().decode()
        with urlopen(room_url + "/assets/index-Ab12.js") as response:
            assert response.headers["Content-Type"].startswith("application/javascript")
        with urlopen(room_url + "/favicon.svg") as response:
            assert response.headers["Content-Type"] == "image/svg+xml"
            assert response.read().startswith(b"<svg")
        for path in ("/assets/../private.json", "/assets/%2e%2e/private.json", "/assets/missing.js"):
            with pytest.raises(HTTPError) as error:
                urlopen(room_url + path)
            assert error.value.code == 404
    finally:
        room.shutdown()


def test_a_rolled_human_key_moves_its_owner_to_the_replacement(tmp_path, monkeypatch):
    controller = console_controller(tmp_path)
    # Exposed keys are never people's, but a learner can still roll one (and fail the run).
    humans = {p["principal_id"] for p in controller.state["principals"] if p["kind"] == "human"}
    target = next(c for c in controller.state["credentials"] if c["principal_id"] in humans
                  and c["env"] == "prod" and c.get("state", "active") == "active" and not c.get("expires_at"))
    controller.record_learner_roll(target["credential_id"],
                                   {"credential_id": "cred_" + "e" * 16, "key": "nw_live_" + "E" * 32}, 300)
    replacement = controller.key("cred_" + "e" * 16)
    assert replacement["replaces_id"] == target["credential_id"]
    assert replacement["principal_id"] == target["principal_id"] and replacement["env"] == target["env"]
    used = []
    controller.state["phase"] = "incident"
    monkeypatch.setattr("lab.controller.call",
                        lambda _base, path, **kwargs: used.append(kwargs.get("secret")) or (200, {}, {}))
    for second in range(60):
        monkeypatch.setattr(controller_module.time, "time", lambda s=second: 1_800_000_000 + s)
        controller.background()
    monkeypatch.undo()
    assert replacement["secret"] in used and target["secret"] not in used
    # A service key is not handed over: its client waits for its Secret.
    service_id = controller.state["bindings"]["prod"]["export"]
    controller.record_learner_roll(service_id, {"credential_id": "cred_" + "d" * 16,
                                                "key": "nw_live_" + "D" * 32}, None)
    assert not any(c["credential_id"] == "cred_" + "d" * 16 for c in controller.state["credentials"])


def give_workload_its_key(controller, tmp_path, ci, daemon, cid, new_key, env):
    """What the learner does after a roll: hand the new key to whatever uses the old one."""
    workload = controller.binding_of(cid)[1]
    kind = controller_module.WORKLOADS[workload]
    if kind == "systemd":
        path = tmp_path / "etc" / "partner-sync" / (env + ".env")
        path.write_text(path.read_text().replace(controller.key(cid)["secret"], new_key))
        daemon.restart(env)
    elif kind == "ci":
        ci.set_secret(env, new_key)
    return kind


def use_workload_key(controller, ci, daemon, cid, new_key, env, edge_url):
    """The workload's own next request, with whatever key it now holds."""
    workload = controller.binding_of(cid)[1]
    kind = controller_module.WORKLOADS[workload]
    if kind == "systemd":
        return daemon.tick(env)
    if kind == "ci":
        return 200 if ci.run(env)["status"] == "success" else 401
    # A Kubernetes pod reads its patched Secret; this fixture has no cluster, so call as it would.
    principal = next(p for p in controller.state["principals"]
                     if p["principal_id"] == controller.key(cid)["principal_id"])
    path = "/v1/credits" if "credits:write" in controller.key(cid)["scopes"] else "/v1/exports"
    return call(edge_url, path, method="POST", secret=new_key, data={"tenant_id": principal["tenant_id"]})[0]


@pytest.mark.parametrize("env", ["prod", "test"])
@pytest.mark.parametrize("template,two_key", [
    ("support_export", False), ("worker_bundle", False), ("worker_bundle", True), ("release_trace", False),
])
def test_incident_resolves_through_the_console(tmp_path, monkeypatch, template, two_key, env):
    dsn = database_url()
    token = "test-admin-token"
    urls, servers = start_stack(dsn, tmp_path, token)
    # The incident runs through its own environment's gateway listener.
    edge_url = urls["edge" if env == "prod" else "edge_test"]
    other_edge = urls["edge_test" if env == "prod" else "edge"]
    gateways = {"prod": urls["edge"], "test": urls["edge_test"]}
    ci = FakeCI(gateways)
    try:
        controller = stack_controller(urls, tmp_path, token, template=template, two_key=two_key, env=env,
                                      ci=ci, daemons=True)
        controller.stop.set()  # Drive every evaluation from the test, not the background loop.
        controller.thread.join(timeout=2)
        # The HTTP integration fixture has no Kubernetes Secret; the dedicated binding test covers it.
        monkeypatch.setattr(controller, "service_binding_uses", lambda *_: True)
        # Provisioning wrote the daemon's files on "edge-01" and set up the pipeline, whose first
        # runs used each environment's bound key.
        daemon = FakeDaemon(tmp_path / "etc", gateways)
        assert all(daemon.tick(e) == 200 for e in gateways)
        assert ci.resets == 1 and [r["status"] for r in ci.runs()] == ["success", "success"]
        for e in ("prod", "test"):
            bound = controller.key(controller.state["bindings"][e]["partner-sync"])["secret"]
            assert daemon.keys[e] == bound and bound not in json.dumps(controller.public_status())
            assert ci.secrets[e] == controller.key(controller.state["bindings"][e]["billing-reconcile"])["secret"]
        # 25 usable keys in each environment: the same owners and key names in both.
        usable = [c for c in controller.state["credentials"]
                  if c.get("state", "active") == "active" and not c.get("expires_at")]
        assert sum(c["env"] == "prod" for c in usable) == sum(c["env"] == "test" for c in usable) == 25
        controller.start()
        if template == "release_trace":
            # The colleague's debug run comes first; the incident starts once its log is taken.
            with pytest.raises(RuntimeError, match="debug run requested"):
                controller.trigger()
            assert controller.state["phase"] == "baseline"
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
        leak_record = controller.state.get("leak")
        if template == "release_trace":
            run = next(r for r in ci.runs(env) if r["number"] == leak_record["run"])
            assert run["by"] == "." .join(controller.state["engineer"].lower().split())
            leak = ci.log(run["number"])[1]
            assert base64.b64encode(target["secret"].encode()).decode() in leak
            assert target["secret"] not in leak  # Masked in plain form; not in base64.
            assert leak_record["kind"] == "ci_run" and leak_record["workflow"] == WORKFLOW_TITLE[env]
        else:
            assert leak_record is None  # Nothing shows how the key got out.
        # The gateway's lines lead from the reported request to its source, and from there to every
        # exposed key and nothing else.
        source = controller.state["source_label"]
        lines = gateway_handlers[env].lines
        used = {line["key_id"] for line in lines if line["source_label"] == source}
        assert used == set(controller.state["target_ids"])
        assert not any(line["source_label"] == source
                       for line in gateway_handlers["test" if env == "prod" else "prod"].lines)
        assert not any(c["secret"] in json.dumps(lines) for c in controller.state["credentials"])
        if template != "worker_bundle":  # This fixture runs no Kubernetes clients.
            # The key's own client is still using it, from somewhere else.
            assert any(line["key_id"] == target_id and line["source_label"] != source
                       and line["path"] == "/v1/catalog" for line in lines)
        RoomHandler.controller = controller
        RoomHandler.ui_dir = str(tmp_path / "ui")
        room, room_url = serve(RoomHandler)
        servers.append(room)
        listing = call(room_url, "/api/console/keys")[1]["keys"]
        # The key ID in the gateway's log finds one record; the twin in the other environment differs.
        matches = [row for row in listing if row["credential_id"] == target_id]
        assert len(matches) == 1
        assert matches[0]["env"] == env and matches[0]["status"] == "active"
        assert matches[0]["kind"] == "service"
        assert target["secret"] not in json.dumps(listing)
        history = call(room_url, "/api/console/keys/" + target_id)[1]["events"]
        assert any(event["event"].startswith("scope") and event["actor_name"] == controller.state["engineer"]
                   for event in history)
        assert controller.state["evidence"]["action"]
        assert bool(controller.state["evidence"].get("leak")) == (template == "release_trace")
        assert bool(controller.state["evidence"].get("second_action")) == two_key
        assert controller.state["evidence"]["privilege"]
        assert controller.evaluate()["passed"] is False
        kinds = []
        for cid in controller.state["target_ids"]:
            status, replacement, _ = call(room_url, f"/api/console/keys/{cid}/roll", method="POST",
                                          data={"grace_seconds": None})
            assert status == 200 and replacement["key"].startswith(controller_module.ENV_PREFIX[env])
            kinds.append(give_workload_its_key(controller, tmp_path, ci, daemon, cid, replacement["key"], env))
            assert use_workload_key(controller, ci, daemon, cid, replacement["key"], env, edge_url) == 200
            verdict = controller.evaluate()
            assert verdict["passed"] is False  # The old key still works.
            assert "an exposed key is still accepted" in verdict["facts"]
            assert call(room_url, f"/api/console/keys/{cid}/revoke", method="POST", data={})[0] == 200
            verdict = controller.evaluate()
            assert verdict["passed"] is False  # Not yet used since the old key stopped working.
            assert any(fact.startswith("a replacement is not yet in use") for fact in verdict["facts"])
            assert use_workload_key(controller, ci, daemon, cid, replacement["key"], env, edge_url) == 200
        expected_kind = {"support_export": "systemd", "worker_bundle": "kubernetes", "release_trace": "ci"}[template]
        assert set(kinds) == {expected_kind}
        events = call(urls["auth"], "/v1/keys/" + target_id + "/events", token=token)[1]["events"]
        assert [e["actor_kind"] for e in events if e["event"] in ("key_rolled", "key_revoked")] == \
            ["learner", "learner"]
        assert call(edge_url, "/v1/whoami", secret=target["secret"])[0] == 401
        privileged_path = "/v1/credits" if template == "release_trace" else "/v1/exports"
        assert call(edge_url, privileged_path, method="POST", secret=target["secret"],
                    data={"tenant_id": controller.state["tenants"][0]["tenant_id"]})[0] == 401
        # The attacker keeps trying, and the log still names the keys they try.
        lines.clear()
        controller.attack()
        assert {(line["key_id"], line["auth_result"]) for line in lines} == \
            {(cid, "REVOKED") for cid in controller.state["target_ids"]}
        # The first passing check opens the stable window; the next one, after it, resolves the run.
        assert controller.evaluate()["passed"] is True and controller.state["phase"] == "incident"
        assert controller.evaluate()["passed"] is True and controller.state["phase"] == "complete"
        debrief = controller.public_status()["debrief"]
        assert debrief["outcome"] == {"result": "resolved", "reason": None, "detail": None}
        assert debrief["seed"] == controller.state["seed"] and debrief["env"] == env
        assert [k["credential_id"] for k in debrief["compromised_keys"]] == controller.state["target_ids"]
        assert all(k["env"] == env and k["owner"] for k in debrief["compromised_keys"])
        assert sorted(a["action"] for a in debrief["actions"]) == \
            sorted(["rolled", "revoked"] * len(controller.state["target_ids"]))
        assert all(a["on_compromised_key"] for a in debrief["actions"]) and debrief["disruption"] == []
        if template == "release_trace":
            assert debrief["leak"]["kind"] == "ci_run" and debrief["leak"]["rerun_printed_key"] is False
        else:
            assert debrief["leak"] is None
        # The scenario is over: the console no longer changes keys.
        assert call(room_url, f"/api/console/keys/{target_id}/roll", method="POST", data={})[1] == \
            {"error": "no_active_incident"}
        assert os.stat(tmp_path / "private.json").st_mode & 0o777 == 0o600
        # The same browser app serves the Room at / and the console at /console/.
        (tmp_path / "ui").mkdir(exist_ok=True)
        (tmp_path / "ui" / "index.html").write_text('<title>Incident Lab</title><div id="root"></div>')
        for page in ("/", "/room", "/?from=tab", "/console/"):
            with urlopen(room_url + page) as response:
                assert 'id="root"' in response.read().decode()
        # The report opens the incident without naming its environment, the keys or their owners.
        status = call(room_url, "/api/status")[1]
        notice = status["notice"]
        assert status["ci_url"] == "/ci/platform/billing-jobs"
        assert notice["channel"] == controller_module.NOTICES[template]["channel"]
        assert notice["body"] and notice["author"] and notice["role"] and notice["place"]
        assert notice["customer"] in notice["body"] + notice["role"]  # Which customer was touched.
        # The report's clue leads to the attacker's first request, and the debrief says which it was.
        clue = status["debrief"]["clue"]
        assert clue == controller.state["clue"] and clue in CLUES[template]
        first = controller.state["first_attack"]["object_id"]
        with psycopg.connect(dsn if env == "prod" else env_schema_dsn(dsn)) as conn:
            assert conn.execute("SELECT details->>'object_id' FROM audit_events WHERE event_id = %s",
                                (controller.state["evidence"]["action"],)).fetchone()[0] == first
        assert (first in notice["body"]) == (clue == "object")
        assert not any("{" in (notice[field] or "") for field in ("subject", "body", "role"))  # All filled in.
        shown = json.dumps(notice).lower()
        assert not any(word in shown for word in ("prod", "test", "nw_live", "nw_test"))
        assert not any(c["credential_id"] in shown for c in controller.state["credentials"])
        assert notice["author"] not in {p["display_name"] for p in controller.state["principals"]}
        # Every workload is healthy again on its new key.
        assert all(daemon.tick(e) == 200 for e in gateways)
        ci.run("prod"), ci.run("test")
        assert call(room_url, "/api/preflight")[1]["ready"]
    finally:
        for server in servers:
            server.shutdown()


def test_each_scenario_is_reported_through_its_own_channel():
    # A customer's ticket, an engineer's message in an internal channel, a manager's email.
    channels = {template: notice["channel"] for template, notice in controller_module.NOTICES.items()}
    assert set(channels) == set(controller_module.TEMPLATES)
    assert sorted(channels.values()) == ["chat", "email", "ticket"]
    assert controller_module.NOTICES["support_export"]["role"] is None  # A customer, not staff.
    assert "Engineer" in controller_module.NOTICES["worker_bundle"]["role"].title()
    assert "Manager" in controller_module.NOTICES["release_trace"]["role"].title()


def test_seed_replay_for_every_template():
    seed = bytes.fromhex("ab" * 32)
    for template in ("support_export", "worker_bundle", "release_trace"):
        for two_key in (False, True):
            first = make_scenario(seed, template, two_key)
            second = make_scenario(seed, template, two_key)
            assert first["target_ids"] == second["target_ids"]
            assert [c["secret"] for c in first["credentials"]] == [c["secret"] for c in second["credentials"]]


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
    controller.edge_agent_url = "http://agent.invalid"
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
    assert names.index("kubectl apply -f") < names.index("/internal/bootstrap")
    assert names[-2:] == ["systemctl stop victoria-logs", "systemctl start victoria-logs"]
    commands = [" ".join(step) for step in steps if step[0] != "call"]
    # Each environment: one restart, then one status per Deployment.
    for env in ("prod", "test"):
        assert commands.count("kubectl -n " + env) == 1 + len(controller_module.RESTART_ON_RESET[env])
    assert commands.count("kubectl -n platform") == 2  # The key service: restart and status.
    bound = {(item["metadata"]["namespace"], item["metadata"]["name"]): item["stringData"]
             for item in applied}
    assert len(bound) == 8  # Only the Kubernetes services have Secrets.
    for env, service, credential_id in controller.bound({"kubernetes"}):
        # The client's Secret holds its key and tenant only.
        assert controller.key(credential_id)["env"] == env
        assert bound[env, service + "-key"] == {"api_key": controller.key(credential_id)["secret"],
                                                "tenant_id": bound[env, service + "-key"]["tenant_id"]}
    # One key service for both environments, and each environment's own business API.
    assert sum(step == ("call", "POST", "/internal/bootstrap") for step in steps) == 3
    assert storage.is_dir() and not any(storage.iterdir())
    assert controller.state["phase"] == "ready" and "reset" not in controller.state
    assert json.loads(controller.state_path.read_text())["phase"] == "ready"


def test_first_provisioning_restarts_only_the_idle_clients(tmp_path, monkeypatch):
    # The build's client Secrets hold no key, so the clients have sent nothing since boot. Installing
    # the first scenario binds their keys and restarts them at once, instead of waiting a minute or
    # more for the kubelet to refresh the mounted Secrets. The APIs have just started and nothing
    # from an earlier scenario exists, so they are not restarted and the index is not wiped.
    controller = bare_controller(tmp_path, make_scenario(b"f" * 32, "worker_bundle", True))
    controller.state.update(phase="provisioning", scenario_number=1)
    controller.auth_url = "http://auth.invalid"
    controller.edge_agent_url = "http://agent.invalid"
    controller.admin_token = "private-test-token"
    controller.kubeconfig = "/tmp/test-kubeconfig"
    controller.manifest_dir = tmp_path / "manifests"
    controller.manifest_dir.mkdir()
    controller.log_url, controller.log_storage = "http://logs.invalid", str(tmp_path / "victorialogs")
    steps = []

    def fake_call(_base, path, **kwargs):
        steps.append(kwargs.get("method", "GET") + " " + path)
        return 200, {}, {}

    def fake_run(command, **kwargs):
        steps.append(" ".join(command))
        return type("Result", (), {"stdout": b""})()

    monkeypatch.setattr("lab.controller.call", fake_call)
    monkeypatch.setattr(controller_module.subprocess, "run", fake_run)
    controller.provision()

    services = controller_module.SERVICES
    restarts = [step for step in steps if " rollout restart " in step]
    assert restarts == ["kubectl -n " + env + " rollout restart " + " ".join("deployment/" + s for s in services)
                        for env in ("prod", "test")]
    statuses = [step for step in steps if " rollout status " in step]
    assert len(statuses) == 2 * len(services)
    assert steps.index("kubectl apply -f -") < steps.index(restarts[0])  # Keys first, then restarts.
    assert not any("platform-api" in step or "auth-api" in step or "-n platform" in step for step in steps)
    assert not any(step.startswith("systemctl") for step in steps)  # No wipe.
    assert "kubectl apply -f " + str(controller.manifest_dir) not in steps
    assert controller.state["phase"] == "ready"


def test_a_finished_run_is_never_shown_without_its_debrief(tmp_path, monkeypatch):
    # /api/status reads the state without the lock. Summarizing calls the key service and the CI,
    # so a phase that says the run is over before the summary exists showed an empty debrief
    # (seen once in the local stack: no compromised keys in a resolved run's debrief).
    controller = bare_controller(tmp_path, make_scenario(b"s" * 32))
    phases_while_summarizing = []

    def summarize():
        phases_while_summarizing.append(controller.state["phase"])
        controller.state["summary"] = {"compromised_keys": controller.state["target_ids"]}

    monkeypatch.setattr(controller, "summarize", summarize)
    for finish in (lambda: controller.finish("resolved"), lambda: controller.finish("failed", "outage"),
                   controller.end):
        controller.state["phase"] = "incident"
        finish()
        assert controller.public_status()["debrief"]["compromised_keys"] == controller.state["target_ids"]
    assert phases_while_summarizing == ["incident"] * 3
    assert controller.state["phase"] == "ended"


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
        # Nothing of the old scenario is shown while the new one is prepared.
        assert call(room_url, "/api/status")[1]["notice"] is None
    finally:
        room.shutdown()


def seed_for(variant, env=None):
    return next(seed for seed in (bytes([i, j]) * 16 for i in range(256) for j in range(4))
                if controller_module.choose_variant(seed) == variant
                and env in (None, controller_module.choose_env(seed)))


def trigger_incident(controller):
    """Trigger, coming back while the pipeline's debug run is still pending, as the loop does."""
    for _ in range(3):
        try:
            return controller.trigger()
        except RuntimeError as exc:
            if "debug run" not in str(exc):
                raise
    raise AssertionError("the incident did not start")


@pytest.mark.parametrize("variant,env", [
    (("support_export", False), "test"), (("worker_bundle", False), "prod"),
    (("worker_bundle", True), "test"), (("release_trace", False), "prod"),
    (("release_trace", False), "test"),
])
def test_new_scenario_replaces_the_real_identity_world(tmp_path, monkeypatch, variant, env):
    dsn = database_url()
    monkeypatch.setattr(controller_module.secrets, "token_bytes", lambda _n: seed_for(variant, env))
    token = "test-admin-token"
    urls, servers = start_stack(dsn, tmp_path, token)
    edge_url = urls["edge"]
    ci = FakeCI({"prod": urls["edge"], "test": urls["edge_test"]})
    try:
        controller = stack_controller(urls, tmp_path, token, seed="ab" * 32, ci=ci, daemons=True)
        controller.stop.set()  # Drive every phase from the test, not the background loop.
        controller.thread.join(timeout=2)
        controller.start()
        trigger_incident(controller)
        old = controller.state
        old_secret = controller.key(old["target_ids"][0])["secret"]
        old_test_secret = next(c["secret"] for c in old["credentials"] if c["env"] == "test")
        assert call(edge_url, "/v1/whoami", secret=old_secret)[0] == 200
        assert call(urls["edge_test"], "/v1/whoami", secret=old_test_secret)[0] == 200

        old_daemon_file = (tmp_path / "etc" / "partner-sync" / "prod.env").read_text()
        ci.run("prod")
        controller.new_scenario()
        controller.provision()
        assert controller.state["phase"] == "ready" and controller.state["scenario_number"] == 2
        # The daemon has new keys on edge-01, and the pipeline's repository was recreated: new
        # secrets and only the two setup runs.
        new_daemon_file = (tmp_path / "etc" / "partner-sync" / "prod.env").read_text()
        assert new_daemon_file != old_daemon_file
        assert controller.key(controller.state["bindings"]["prod"]["partner-sync"])["secret"] in new_daemon_file
        assert ci.resets == 2 and len(ci.runs()) == 2
        assert ci.secrets["test"] == controller.key(controller.state["bindings"]["test"]["billing-reconcile"])["secret"]
        assert controller.state["seed"] != old["seed"]
        assert controller.state["template"] == variant[0]
        assert controller.state["env"] == env
        assert len(controller.state["target_ids"]) == (2 if variant[1] else 1)
        assert call(edge_url, "/v1/whoami", secret=old_secret)[0] == 401
        assert call(urls["edge_test"], "/v1/whoami", secret=old_test_secret)[0] == 401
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
        trigger_incident(controller)
        assert controller.state["phase"] == "incident"
        assert controller.state["evidence"]["action"]
        assert bool(controller.state["evidence"].get("leak")) == (variant[0] == "release_trace")
        with psycopg.connect(dsn if env == "prod" else env_schema_dsn(dsn)) as conn:
            assert conn.execute("SELECT count(*) FROM audit_events WHERE event_id = %s",
                                (controller.state["evidence"]["action"],)).fetchone()[0] == 1
    finally:
        for server in servers:
            server.shutdown()
