"""Redesign phase 4: outcomes come from system state and the learner's audited actions."""

import io
import json
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse

import pytest

from lab import controller as controller_module
from lab.auth import key_hash
from lab.controller import (Controller, Handler as RoomHandler, call, fold_observations, longest_outage,
                            make_scenario)
from tests.helpers import database_url, serve
from tests.test_controller import bare_controller, start_stack, stack_controller

NOW = datetime(2026, 12, 15, 10, 0, tzinfo=timezone.utc)


def at(seconds):
    return NOW + timedelta(seconds=seconds)


def test_a_key_is_rejected_once_revoked_or_past_its_expiry():
    now = datetime.now(timezone.utc)
    past, future = (now - timedelta(seconds=30)).isoformat(), (now + timedelta(minutes=5)).isoformat()
    assert Controller.rejected_since({"state": "active", "expires_at": None}) is None
    assert Controller.rejected_since({"state": "active", "expires_at": future}) is None  # Still in grace.
    assert Controller.rejected_since({"state": "active", "expires_at": past}) == datetime.fromisoformat(past)
    assert Controller.rejected_since({"state": "revoked", "revoked_at": past, "expires_at": future}) == \
        datetime.fromisoformat(past)


class Clock:
    def __init__(self, monkeypatch, seconds):
        self.now = at(seconds)
        monkeypatch.setattr(controller_module, "utcnow", lambda: self.now)


def watching(clients):
    controller = object.__new__(Controller)
    controller.state = {"clients": clients}
    return controller


def test_outage_spans_and_the_allowance_per_environment(monkeypatch):
    clock = Clock(monkeypatch, 60)
    clients = {}
    fold_observations(clients, [("prod/export", "prod", "export service", at(0), True),
                                ("prod/export", "prod", "export service", at(3), False),
                                ("prod/export", "prod", "export service", at(6), False),
                                ("prod/export", "prod", "export service", at(9), True),
                                # A re-read of overlapping log lines changes nothing.
                                ("prod/export", "prod", "export service", at(6), False)])
    assert clients["prod/export"]["spans"] == [[at(3).isoformat(), at(9).isoformat()]]
    assert clients["prod/export"]["down_since"] is None
    assert longest_outage(clients["prod/export"], clock.now) == 6
    # Production allows no outage at all.
    assert watching(clients).outage() == {"client": "export service", "env": "prod", "seconds": 6}

    test_clients = {}
    fold_observations(test_clients, [("test/invoice", "test", "invoice service", at(0), False),
                                     ("test/invoice", "test", "invoice service", at(30), True)])
    assert watching(test_clients).outage() is None  # Under a minute in test is allowed.
    fold_observations(test_clients, [("test/invoice", "test", "invoice service", at(40), False)])
    clock.now = at(90)
    assert watching(test_clients).outage() is None  # Still down, for 50 seconds so far.
    clock.now = at(101)
    assert watching(test_clients).outage() == {"client": "invoice service", "env": "test", "seconds": 61}


def test_service_outages_come_from_the_clients_own_log_lines(tmp_path, monkeypatch):
    controller = bare_controller(tmp_path, make_scenario(b"w" * 32, "worker_bundle"))
    controller.log_url = "http://logs.invalid"
    acted = datetime.now(timezone.utc) - timedelta(seconds=40)
    rows = [
        {"_time": (acted - timedelta(seconds=5)).isoformat(), "env": "prod", "service": "export",
         "outcome": "failed", "status": "401"},  # Before the learner acted: never counted.
        {"_time": (acted + timedelta(seconds=1)).isoformat(), "env": "prod", "service": "export",
         "outcome": "success"},
        {"_time": (acted + timedelta(seconds=4)).isoformat(), "env": "prod", "service": "export",
         "outcome": "failed", "status": "401"},
        {"_time": (acted + timedelta(seconds=5)).isoformat(), "env": "test", "service": "catalog",
         "outcome": "failed", "error_type": "URLError"},  # Not the key's doing.
        {"_time": (acted + timedelta(seconds=7)).isoformat(), "env": "prod", "service": "export",
         "outcome": "success"},
    ]
    queries = []

    def fake_urlopen(url, timeout):
        queries.append(parse_qs(urlparse(url).query))
        return io.BytesIO("\n".join(json.dumps(row) for row in rows).encode())

    monkeypatch.setattr(controller_module, "urlopen", fake_urlopen)
    controller.observe_services()
    assert not queries  # Nothing to watch before the learner changes a key.
    controller.state["learner_acted_at"] = acted.isoformat()
    controller.observe_services()
    assert "stream:client" in queries[0]["query"][0]
    record = controller.state["clients"]["prod/export"]
    assert len(record["spans"]) == 1 and record["down_since"] is None
    assert "test/catalog" not in controller.state["clients"]
    assert controller.outage()["client"] == "export service"
    controller.observe_services()  # The overlapping second read folds nothing twice.
    assert len(controller.state["clients"]["prod/export"]["spans"]) == 1


def test_a_person_rejected_after_a_key_change_is_an_outage(tmp_path):
    controller = bare_controller(tmp_path, make_scenario(b"h" * 32))
    target = controller.key(controller.state["target_ids"][0])
    controller.observe_person(target, 401)
    assert "clients" not in controller.state  # No learner action yet: nothing to attribute.
    controller.note_learner_action()
    controller.observe_person(target, 401)
    assert controller.outage()["env"] == "prod"
    # A rolled key keeps its owner's identity as a client, so its success ends the span.
    controller.record_learner_roll(target["credential_id"],
                                   {"credential_id": "cred_" + "e" * 16, "key": "nw_live_" + "E" * 32}, None)
    controller.observe_person(controller.key("cred_" + "e" * 16), 200)
    record = controller.state["clients"][target["credential_id"]]
    assert record["down_since"] is None and len(record["spans"]) == 1


def fake_world(controller, events, rows):
    calls = []

    def fake_call(base, path, **kwargs):
        calls.append((path, kwargs))
        assert "secret" not in kwargs, "the evaluator sent a key"
        if path == "/v1/keys":
            return 200, {"keys": list(rows.values())}, {}
        if path == "/v1/events?actor_kind=learner":
            return 200, {"events": events}, {}
        raise AssertionError(path)
    return calls, fake_call


def roster(controller, **changes):
    rows = {}
    for credential in controller.state["credentials"]:
        principal = next(p for p in controller.state["principals"] if p["principal_id"] == credential["principal_id"])
        rows[credential["credential_id"]] = {
            "credential_id": credential["credential_id"], "principal_id": credential["principal_id"],
            "display_name": principal["display_name"], "kind": principal["kind"], "name": credential["name"],
            "env": credential["env"], "key_hash": key_hash(credential["secret"]), "scopes": credential["scopes"],
            "state": credential.get("state", "active"), "expires_at": credential.get("expires_at"),
            "revoked_at": None, "replaces_id": None, "last_used_at": None}
    for cid, change in changes.items():
        rows.setdefault(cid, {}).update(change)
    return rows


def event(cid, name, seconds_ago=30):
    return {"event_id": cid + name, "credential_id": cid, "event": name, "actor_kind": "learner",
            "occurred_at": (datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)).isoformat(),
            "details": {}}


def evaluating_controller(tmp_path, monkeypatch):
    controller = bare_controller(tmp_path, make_scenario(b"e" * 32, "support_export"))
    controller.state["phase"] = "incident"
    controller.auth_url = "http://auth.invalid"
    controller.admin_token = "private-test-token"
    controller.kubeconfig = None
    controller.log_url = None
    controller.stable_seconds = 0
    controller.state.update(stable_since=None, completed_at=None)
    return controller


def test_resolved_needs_the_old_key_rejected_and_the_replacement_in_use(tmp_path, monkeypatch):
    controller = evaluating_controller(tmp_path, monkeypatch)
    target_id = controller.state["target_ids"][0]
    now = datetime.now(timezone.utc)
    replacement = dict(roster(controller)[target_id], credential_id="cred_" + "a" * 16, replaces_id=target_id,
                       key_hash="a" * 64, last_used_at=None)
    rows = roster(controller, **{target_id: {"state": "revoked",
                                             "revoked_at": (now - timedelta(seconds=20)).isoformat()},
                                 replacement["credential_id"]: replacement})
    calls, fake = fake_world(controller, [event(target_id, "key_rolled", 40), event(target_id, "key_revoked", 20)], rows)
    monkeypatch.setattr("lab.controller.call", fake)
    result = controller.evaluate()
    assert not result["passed"] and "a replacement is not yet in use by its owner" in result["facts"]
    rows[replacement["credential_id"]]["last_used_at"] = (now - timedelta(seconds=5)).isoformat()
    assert controller.evaluate()["passed"] and controller.state["phase"] == "incident"
    controller.evaluate()
    assert controller.state["phase"] == "complete"
    assert controller.state["outcome"]["result"] == "resolved"
    assert calls and all("secret" not in kwargs for _, kwargs in calls)


def test_an_expired_grace_period_counts_as_rejected(tmp_path, monkeypatch):
    controller = evaluating_controller(tmp_path, monkeypatch)
    target_id = controller.state["target_ids"][0]
    now = datetime.now(timezone.utc)
    replacement = dict(roster(controller)[target_id], credential_id="cred_" + "b" * 16, replaces_id=target_id,
                       key_hash="b" * 64, last_used_at=(now - timedelta(seconds=2)).isoformat())
    rows = roster(controller, **{target_id: {"expires_at": (now - timedelta(seconds=10)).isoformat()},
                                 replacement["credential_id"]: replacement})
    monkeypatch.setattr("lab.controller.call", fake_world(controller, [event(target_id, "key_rolled", 70)], rows)[1])
    assert controller.evaluate()["passed"]


@pytest.mark.parametrize("decoy", ["twin", "same_owner"])
def test_changing_a_key_that_was_not_exposed_fails_the_run(tmp_path, monkeypatch, decoy):
    controller = evaluating_controller(tmp_path, monkeypatch)
    target = controller.key(controller.state["target_ids"][0])
    if decoy == "twin":  # Same owner and name, other environment.
        wrong = next(c for c in controller.state["credentials"] if c["principal_id"] == target["principal_id"]
                     and c["name"] == target["name"] and c["env"] != target["env"])
    else:
        wrong = next(c for c in controller.state["credentials"] if c["principal_id"] == target["principal_id"]
                     and c["credential_id"] != target["credential_id"] and c["env"] == target["env"])
    rows = roster(controller)
    monkeypatch.setattr("lab.controller.call",
                        fake_world(controller, [event(wrong["credential_id"], "key_revoked")], rows)[1])
    result = controller.evaluate()
    assert not result["passed"] and controller.state["phase"] == "failed"
    outcome = controller.state["outcome"]
    assert outcome["result"] == "failed" and outcome["reason"] == "wrong_key"
    assert outcome["detail"]["credential_id"] == wrong["credential_id"]
    assert outcome["detail"]["env"] == wrong["env"] and outcome["detail"]["action"] == "revoked"
    debrief = controller.public_status()["debrief"]
    assert debrief["actions"][0]["on_compromised_key"] is False
    assert controller.evaluate()["passed"] is False  # A failed run stays failed.


def test_ending_reveals_the_debrief_once(tmp_path, monkeypatch):
    controller = evaluating_controller(tmp_path, monkeypatch)
    monkeypatch.setattr("lab.controller.call", fake_world(controller, [], roster(controller))[1])
    RoomHandler.controller = controller
    room, room_url = serve(RoomHandler)
    try:
        status, result, _ = call(room_url, "/api/end", method="POST")
        assert status == 200 and result["phase"] == "ended" and result["outcome"]["result"] == "ended"
        assert [k["credential_id"] for k in result["debrief"]["compromised_keys"]] == controller.state["target_ids"]
        assert call(room_url, "/api/end", method="POST")[0] == 409
        assert call(room_url, "/api/submit", method="POST", data={})[0] == 404  # No evidence form.
    finally:
        room.shutdown()


@pytest.mark.parametrize("env", ["prod", "test"])
def test_rolling_the_targets_twin_fails_on_the_real_stack(tmp_path, monkeypatch, env):
    dsn = database_url()
    token = "test-admin-token"
    urls, servers = start_stack(dsn, tmp_path, token)
    try:
        controller = stack_controller(urls, tmp_path, token, env=env)
        controller.stop.set()
        controller.thread.join(timeout=2)
        controller.start()
        controller.trigger()
        target = controller.key(controller.state["target_ids"][0])
        twin = next(c for c in controller.state["credentials"] if c["principal_id"] == target["principal_id"]
                    and c["name"] == target["name"] and c["env"] != env)
        RoomHandler.controller = controller
        room, room_url = serve(RoomHandler)
        servers.append(room)
        assert call(room_url, f"/api/console/keys/{twin['credential_id']}/roll", method="POST",
                    data={"grace_seconds": 300})[0] == 200
        assert controller.evaluate()["passed"] is False
        status = call(room_url, "/api/status")[1]
        assert status["phase"] == "failed" and status["outcome"]["reason"] == "wrong_key"
        assert status["outcome"]["detail"]["env"] != env
        assert status["debrief"]["actions"][0]["owner"] and not status["debrief"]["actions"][0]["on_compromised_key"]
        assert call(room_url, f"/api/console/keys/{target['credential_id']}/revoke", method="POST",
                    data={})[1] == {"error": "no_active_incident"}
    finally:
        for server in servers:
            server.shutdown()
