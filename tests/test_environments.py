"""The production and test environments: scenario world, routing, logs and artifacts."""

import json
import threading

import pytest

from lab import controller as controller_module, log_forwarder
from lab.controller import (ENV_PREFIX, ENVS, TEMPLATE_WORKLOAD, WORKLOADS, Controller, call,
                            make_scenario)
from lab.diagnostics import Handler as DiagnosticsHandler
from tests.helpers import serve


VARIANTS = [("support_export", False), ("worker_bundle", False), ("worker_bundle", True),
            ("release_trace", False)]


@pytest.mark.parametrize("env", ENVS)
@pytest.mark.parametrize("template,two_key", VARIANTS)
def test_world_mirrors_both_environments_and_targets_one(template, two_key, env):
    state = make_scenario(b"w" * 32, template, two_key, env)
    assert state["env"] == env
    credentials = state["credentials"]
    assert all(c["secret"].startswith(ENV_PREFIX[c["env"]]) for c in credentials)
    assert len({c["credential_id"] for c in credentials}) == len(credentials)
    # Every owner holds the same named keys in both environments.
    mirrored = [c for c in credentials if c["name"] not in ("old diagnostic", "retired backup")]
    by_env = {e: sorted((c["principal_id"], c["name"]) for c in mirrored if c["env"] == e) for e in ENVS}
    assert by_env["prod"] == by_env["test"] and len(by_env["prod"]) == 25
    # The retired samples sit in the incident's environment, beside the leaked keys.
    assert {c["env"] for c in credentials if c["name"] in ("old diagnostic", "retired backup")} == {env}
    assert len(state["target_ids"]) == (2 if two_key else 1)
    # Only a workload's key is ever exposed: the one this template's workload uses in the
    # incident's environment (and the invoice service's too, in a two-key worker bundle).
    assert state["target_ids"][0] == state["bindings"][env][TEMPLATE_WORKLOAD[template]]
    service_ids = {p["principal_id"] for p in state["principals"] if p["kind"] == "service"}
    for target_id in state["target_ids"]:
        target = next(c for c in credentials if c["credential_id"] == target_id)
        assert target["env"] == env and target["principal_id"] in service_ids
        # Its twin in the other environment is the decoy: same owner and name, another key.
        twin = [c for c in credentials if c["principal_id"] == target["principal_id"]
                and c["name"] == target["name"] and c["env"] != env]
        assert len(twin) == 1 and twin[0]["secret"] != target["secret"]
    for binding_env, services in state["bindings"].items():
        assert set(services) == set(WORKLOADS)
        assert all(next(c for c in credentials if c["credential_id"] == cid)["env"] == binding_env
                   for cid in services.values())
    maintenance = next(c for c in credentials if c["credential_id"] == state["maintenance"]["credential_id"])
    assert maintenance["env"] == env


def test_production_world_keeps_its_single_environment_ids():
    # Production labels are unchanged, so a seed's production key IDs do not depend on test keys.
    prod = [c["credential_id"] for c in make_scenario(b"p" * 32)["credentials"] if c["env"] == "prod"]
    test = [c["credential_id"] for c in make_scenario(b"p" * 32, env="test")["credentials"] if c["env"] == "prod"]
    assert prod[:25] == test[:25]


def test_environment_draw_is_seeded_and_about_a_third_test():
    draws = [controller_module.choose_env(i.to_bytes(32, "big")) for i in range(900)]
    assert set(draws) == {"prod", "test"}
    assert 0.27 < draws.count("test") / len(draws) < 0.40
    seed = b"e" * 32
    assert controller_module.choose_env(seed) == controller_module.choose_env(seed)


def test_new_scenario_takes_its_environment_from_the_seed(tmp_path, monkeypatch):
    controller = object.__new__(Controller)
    controller.state = make_scenario(b"o" * 32)
    controller.state_path = tmp_path / "private.json"
    controller.lock = threading.RLock()
    monkeypatch.setattr(controller, "public_status", lambda: {})
    seeds = iter([bytes([i]) * 32 for i in range(256)])
    seen = set()
    while seen != {"prod", "test"}:
        seed = next(seeds)
        monkeypatch.setattr(controller_module.secrets, "token_bytes", lambda _n, s=seed: s)
        controller.state["phase"] = "incident"
        controller.new_scenario()
        assert controller.state["env"] == controller_module.choose_env(seed)
        seen.add(controller.state["env"])


def test_each_key_calls_its_own_environment_gateway():
    controller = object.__new__(Controller)
    controller.edge_urls = {"prod": "http://edge-01", "test": "http://edge-01:8080"}
    assert controller.edge_for("nw_live_" + "a" * 32) == "http://edge-01"
    assert controller.edge_for("nw_test_" + "a" * 32) == "http://edge-01:8080"


@pytest.mark.parametrize("path,line,expected", [
    ("/var/log/pods/prod_export-abc_123/export/0.log",
     '2026-12-15T10:00:00Z stdout F {"stream":"client","env":"test"}', "prod"),
    ("/var/log/pods/test_export-abc_123/export/0.log",
     '2026-12-15T10:00:00Z stdout F {"stream":"client"}', "test"),
    ("/var/log/pods/platform_auth-api-abc_123/auth/0.log",
     '2026-12-15T10:00:00Z stdout F {"stream":"service"}', "shared"),
    ("/var/log/nginx/access.log", '{"stream":"gateway-access","env":"test"}', "test"),
    ("/var/log/incident-lab/diagnostics.jsonl", '{"stream":"edge-diagnostics"}', "shared"),
    ("/var/log/incident-lab/diagnostics.jsonl", '{"stream":"edge-diagnostics","env":"staging"}', "shared"),
    ("/var/log/incident-lab/partner-sync-test.jsonl", '{"stream":"client","service":"partner-sync","env":"test"}', "test"),
])
def test_every_forwarded_event_carries_an_environment(path, line, expected):
    # A pod's namespace decides its environment, whatever the line claims; edge lines keep theirs.
    assert log_forwarder.parse(line, path, "node")["env"] == expected


def test_a_forwarded_event_is_summarized_by_its_own_message():
    path = "/var/log/nginx/access.log"
    event = log_forwarder.parse('{"event":"gateway_request","message":"GET /v1/catalog 200"}', path, "node")
    assert event["_msg"] == "GET /v1/catalog 200" and "message" not in event
    assert log_forwarder.parse('{"event":"gateway_request"}', path, "node")["_msg"] == "gateway_request"


def test_diagnostics_access_events_name_the_artifact_environment(tmp_path, capfd):
    DiagnosticsHandler.directory = tmp_path / "diagnostics"
    DiagnosticsHandler.admin_token = "private-test-token"
    diag, diag_url = serve(DiagnosticsHandler)
    try:
        assert call(diag_url, "/internal/artifacts/capture_testenv01", method="PUT",
                    token="private-test-token", data={"content": "synthetic", "env": "test"})[0] == 200
        assert call(diag_url, "/internal/artifacts/capture_unknown01", method="PUT",
                    token="private-test-token", data={"content": "synthetic", "env": "staging"})[0] == 400
        capfd.readouterr()
        assert call(diag_url, "/diagnostics/capture_testenv01")[0] == 200
        event = json.loads(capfd.readouterr().out.strip().splitlines()[-1])
        assert event["event"] == "artifact_accessed" and event["env"] == "test"
    finally:
        diag.shutdown()
