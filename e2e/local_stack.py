#!/usr/bin/env python3
"""Run one scenario through local built images, the Nginx gateway's two listeners, the Room
and the key console.

Pass --env test to put the first incident in the test environment (port 8080 listener).

This uses host networking for the five application processes; it does not emulate k3s or VM
resource limits. It starts only disposable Docker containers and stops them in a finally block.
"""

import argparse
import hashlib
import json
import subprocess
import time
import uuid
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

import psycopg


ROOT = Path(__file__).resolve().parents[1]
CREDS = json.loads((ROOT / ".build/credentials.json").read_text())
PREFIX = "cil-local-"
NETWORK = PREFIX + uuid.uuid4().hex[:8]
containers = []


def docker(*args, capture=True):
    result = subprocess.run(["docker", *args], check=False, text=True,
                            capture_output=capture)
    if result.returncode:
        raise RuntimeError("Docker " + args[0] + " failed: " + (result.stderr or "").strip()[:500])
    return result.stdout.strip() if capture else ""


def start(name, *args):
    docker("run", "--rm", "-d", "--name", PREFIX + name, *args)
    containers.append(PREFIX + name)


def get(url, method="GET", payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = Request(url, data=data, method=method, headers={"Content-Type": "application/json"})
    with urlopen(req, timeout=5) as response:
        return response.status, json.loads(response.read() or b"{}")


EDGE = {"prod": "http://127.0.0.1:58080", "test": "http://127.0.0.1:58088"}
PREFIX_BY_ENV = {"prod": "nw_live_", "test": "nw_test_"}


def edge_status(path, secret=None, env="prod"):
    headers = {"Authorization": "Bearer " + secret} if secret else {}
    try:
        with urlopen(Request(EDGE[env] + path, headers=headers), timeout=5) as response:
            return response.status
    except HTTPError as exc:
        return exc.code


def wait_for(url, seconds=40):
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            with urlopen(url, timeout=3) as response:
                if response.status == 200:
                    return
        except (URLError, OSError):
            time.sleep(0.3)
    raise RuntimeError("service did not become ready: " + url)


def check_gateway_log(state):
    """The real Nginx gateway logs a redacted key and the auth verdict, never a full key."""
    lines = [json.loads(line) for line in
             docker("exec", PREFIX + "edge", "cat", "/var/log/nginx/access.log").splitlines()]
    target = next(c for c in state["credentials"] if c["credential_id"] == state["target_ids"][0])
    hint = PREFIX_BY_ENV[state["env"]] + "..." + target["secret"][-4:]
    attack = [line for line in lines if line["source_label"] == state["source_label"]]
    assert attack and all(line["key_hint"] == hint for line in attack), attack[:2]
    # The attacker used the incident's own environment listener.
    assert {line["env"] for line in attack} == {state["env"]}
    assert any(line["key_hint"] == hint and line["auth_result"] == "REVOKED" for line in lines)
    # Both environments carry traffic, and each line's key prefix matches its listener.
    assert {line["env"] for line in lines} == {"prod", "test"}
    assert all(line["key_hint"].startswith(PREFIX_BY_ENV[line["env"]])
               for line in lines if line["auth_result"] in ("VALID", "REVOKED"))
    secrets = [c["secret"] for c in state["credentials"]]
    raw = json.dumps(lines)
    assert not any(secret in raw for secret in secrets)
    assert not any(c["credential_id"] in raw for c in state["credentials"])
    # Neither service puts a key, or the key ID behind a business call, on its own output.
    app_output = docker("logs", PREFIX + "app")
    assert not any(secret in app_output for secret in secrets)
    assert '"credential_id"' not in app_output


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--env", choices=("prod", "test"), default="prod",
                        help="environment of the first incident")
    target_env = parser.parse_args().env
    dsn = "postgresql://postgres:labtest@127.0.0.1:55433/labtest"
    test_dsn = "postgresql://postgres:labtest@127.0.0.1:55433/labtest_test"
    success = False
    try:
        docker("network", "create", NETWORK)
        start("pg", "-e", "POSTGRES_PASSWORD=labtest", "-e", "POSTGRES_DB=labtest",
              "--network", NETWORK, "--network-alias", "data-01",
              "-p", "127.0.0.1:55433:5432", "postgres:18")
        deadline = time.time() + 30
        while time.time() < deadline:
            try:
                with psycopg.connect(dsn, autocommit=True) as conn:
                    conn.execute((ROOT / "schema.sql").read_text())
                    conn.execute("CREATE DATABASE labtest_test")
                with psycopg.connect(test_dsn, autocommit=True) as conn:
                    conn.execute((ROOT / "schema.sql").read_text())
                break
            except psycopg.OperationalError:
                time.sleep(0.3)
        else:
            raise RuntimeError("PostgreSQL did not become ready")
        # One container plays app-01's three NodePorts: the key service and each environment's
        # business API, the test one with its own database.
        app_command = ("PORT=30081 python -m lab.auth & "
                       "PORT=30082 DATABASE_URL=postgresql://postgres:labtest@data-01:5432/labtest_test "
                       "python -m lab.business & PORT=30080 exec python -m lab.business")
        start("app", "--network", NETWORK, "--network-alias", "app-01",
              "-p", "127.0.0.1:53080:30080", "-p", "127.0.0.1:53081:30081",
              "-e", "DATABASE_URL=postgresql://postgres:labtest@data-01:5432/labtest",
              "-e", "LAB_ADMIN_TOKEN=" + CREDS["admin_token"],
              "--entrypoint", "/bin/sh", "registry.incident.internal/api:1.0.0", "-c", app_command)
        wait_for("http://127.0.0.1:53080/healthz")
        wait_for("http://127.0.0.1:53081/healthz")
        edge_command = ("export PYTHONPATH=/opt/incident-lab; "
                        "python3 -m lab.diagnostics & exec nginx -g 'daemon off;'")
        start("edge", "--network", NETWORK, "--network-alias", "edge-01",
              "-p", "127.0.0.1:58080:80", "-p", "127.0.0.1:58088:8080", "--user", "root",
              "-e", "LAB_ADMIN_TOKEN=" + CREDS["admin_token"],
              "-e", "ARTIFACT_DIR=/tmp/cil-diagnostics",
              "--entrypoint", "/bin/bash",
              "ghcr.io/lpmi-13/incident-lab-edge-rootfs:dev", "-lc", edge_command)
        wait_for("http://127.0.0.1:58080/healthz")
        wait_for("http://127.0.0.1:58088/healthz")
        ops_command = ("export PYTHONPATH=/opt/incident-lab; "
                       "victoria-logs-prod -storageDataPath=/tmp/cil-vl >/tmp/cil-vl.log 2>&1 & "
                       "python3 -m lab.controller >/tmp/cil-controller.log 2>&1 & "
                       "exec nginx -g 'daemon off;'")
        start("ops", "--network", NETWORK, "--network-alias", "ops-01",
              "-p", "127.0.0.1:58081:8080", "--user", "root",
              "-e", "APP_URL=http://app-01:30080", "-e", "AUTH_URL=http://app-01:30081",
              "-e", "EDGE_URL=http://edge-01",
              "-e", "TEST_APP_URL=http://app-01:30082", "-e", "TEST_EDGE_URL=http://edge-01:8080",
              "-e", "TARGET_ENV=" + target_env,
              "-e", "DIAGNOSTICS_URL=http://edge-01:8090",
              "-e", "LAB_ADMIN_TOKEN=" + CREDS["admin_token"], "-e", "KUBECONFIG=",
              "-e", "LOG_URL=", "-e", "LOG_STORAGE_PATH=", "-e", "MANIFEST_DIR=",
              "-e", "PORT=8081", "-e", "STATE_PATH=/tmp/cil-private.json",
              "-e", "BASELINE_SECONDS=0", "-e", "STABLE_SECONDS=2",
              "--entrypoint", "/bin/bash",
              "ghcr.io/lpmi-13/incident-lab-ops-rootfs:dev", "-lc", ops_command)
        wait_for("http://127.0.0.1:58081/healthz")
        assert get("http://127.0.0.1:58081/api/preflight")[1]["ready"]
        with closing(HTTPConnection("127.0.0.1", 58081, timeout=5)) as connection:
            connection.request("GET", "/logs/")
            response = connection.getresponse()
            assert response.status == 302 and response.getheader("Location") == "/select/vmui/"
            response.read()
        with urlopen("http://127.0.0.1:58081/logs/", timeout=5) as response:
            assert response.status == 200 and "vmui" in response.url
        get("http://127.0.0.1:58081/api/start", method="POST")
        deadline = time.time() + 40
        while time.time() < deadline:
            status = get("http://127.0.0.1:58081/api/status")[1]
            if status["phase"] == "incident":
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("incident did not start")
        state = json.loads(docker("exec", PREFIX + "ops", "cat", "/tmp/cil-private.json"))
        assert state["env"] == target_env
        assert state["evidence"]["action"] and state["evidence"]["leak"]
        # The diagnostics endpoint exists on the production listener only.
        assert edge_status("/diagnostics/" + state["artifact_id"], env="test") == 404
        try:  # The evidence form is gone: the outcome comes from what the learner changes.
            get("http://127.0.0.1:58081/api/submit", method="POST", payload={})
            raise AssertionError("the evidence form still answers")
        except HTTPError as error:
            assert error.code == 404
        # The Room and the key console are one browser app, served at / and /console/.
        for page in ("/", "/console/"):
            with urlopen("http://127.0.0.1:58081" + page, timeout=5) as response:
                assert response.status == 200 and b'id="root"' in response.read()
        # The report that opens the incident never names its environment.
        notice = get("http://127.0.0.1:58081/api/status")[1]["notice"]
        assert notice["channel"] in ("ticket", "chat", "email") and notice["body"] and notice["customer"]
        assert not any(word in json.dumps(notice).lower() for word in ("prod", "test"))
        # The key console finds the leaked key's record by its hash and acts as the learner.
        target = next(c for c in state["credentials"] if c["credential_id"] == state["target_ids"][0])
        listing = get("http://127.0.0.1:58081/api/console/keys")[1]
        assert target["secret"] not in json.dumps(listing)
        record = next(row for row in listing["keys"]
                      if row["key_hash"] == hashlib.sha256(target["secret"].encode()).hexdigest())
        assert record["credential_id"] == target["credential_id"] and record["env"] == target_env
        assert record["kind"] == "human" and record["status"] == "active"
        key_path = "http://127.0.0.1:58081/api/console/keys/" + record["credential_id"]
        rolled = get(key_path + "/roll", method="POST", payload={"grace_seconds": 300})[1]
        assert rolled["key"].startswith(PREFIX_BY_ENV[target_env]) and rolled["old_expires_at"]
        assert get(key_path + "/revoke", method="POST", payload={})[1]["status"] == "revoked"
        assert edge_status("/v1/whoami", rolled["key"], target_env) == 200
        # The other environment's gateway rejects the replacement.
        other = "prod" if target_env == "test" else "test"
        assert edge_status("/v1/whoami", rolled["key"], other) == 401
        audit = get(key_path)[1]["events"]
        assert [e["actor_kind"] for e in audit if e["event"] in ("key_rolled", "key_revoked")] == \
            ["learner", "learner"]
        deadline = time.time() + 15
        while time.time() < deadline:
            status = get("http://127.0.0.1:58081/api/status")[1]
            if status["phase"] in ("complete", "failed"):
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("remediation did not pass")
        assert status["outcome"]["result"] == "resolved", status["outcome"]
        debrief = status["debrief"]
        assert [k["credential_id"] for k in debrief["compromised_keys"]] == state["target_ids"]
        assert sorted(a["action"] for a in debrief["actions"]) == ["revoked", "rolled"]
        assert all(a["on_compromised_key"] for a in debrief["actions"]) and debrief["disruption"] == []
        # The evaluator never sends a key; this call, like a learner's check, logs the rejection.
        assert edge_status("/v1/whoami", target["secret"], target_env) == 401
        time.sleep(1)
        check_gateway_log(state)

        # Infinite play: a new scenario replaces the identity world and artifacts in place.
        bystanders = {env: next(c for c in state["credentials"] if c["env"] == env
                                and c["credential_id"] not in state["target_ids"]
                                and c.get("state", "active") == "active" and not c.get("expires_at"))
                      for env in ("prod", "test")}
        for env, bystander in bystanders.items():
            assert edge_status("/v1/whoami", bystander["secret"], env) == 200
        assert edge_status("/diagnostics/" + state["artifact_id"]) == 200
        status, queued = get("http://127.0.0.1:58081/api/scenarios", method="POST", payload={})
        assert status == 202 and queued["phase"] == "provisioning" and queued["scenario_number"] == 2
        deadline = time.time() + 40
        while time.time() < deadline:
            status = get("http://127.0.0.1:58081/api/status")[1]
            if status["phase"] == "incident":
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("the new scenario did not reach its incident")
        fresh = json.loads(docker("exec", PREFIX + "ops", "cat", "/tmp/cil-private.json"))
        assert fresh["seed"] != state["seed"] and fresh["scenario_number"] == 2
        for env, bystander in bystanders.items():
            assert edge_status("/v1/whoami", bystander["secret"], env) == 401
        assert edge_status("/diagnostics/" + state["artifact_id"]) == 404
        assert edge_status("/diagnostics/" + fresh["artifact_id"]) == 200
        assert get("http://127.0.0.1:58081/api/preflight")[1]["ready"]
        # Changing a key that was not exposed, here the target's twin in the other environment,
        # fails the run with a debrief that names it.
        fresh_target = next(c for c in fresh["credentials"] if c["credential_id"] == fresh["target_ids"][0])
        twin = next(c for c in fresh["credentials"] if c["principal_id"] == fresh_target["principal_id"]
                    and c["name"] == fresh_target["name"] and c["env"] != fresh_target["env"])
        assert get("http://127.0.0.1:58081/api/console/keys/" + twin["credential_id"] + "/revoke",
                   method="POST", payload={})[1]["status"] == "revoked"
        deadline = time.time() + 15
        while time.time() < deadline:
            status = get("http://127.0.0.1:58081/api/status")[1]
            if status["phase"] == "failed":
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("revoking a key that was not exposed did not fail the run")
        assert status["outcome"]["reason"] == "wrong_key"
        assert status["outcome"]["detail"]["credential_id"] == twin["credential_id"]
        assert status["debrief"]["actions"][0]["on_compromised_key"] is False
        print("Local stack passed: Room, both gateway listeners and their redacted log, artifact, "
              "real attack in " + target_env + ", key console roll and revoke, resolved debrief, and a new " +
              fresh["env"] + " " + fresh["template"] + " scenario in place that fails on a wrong key")
        success = True
    finally:
        if not success:
            for name in containers:
                try:
                    print(name + " logs:\n" + docker("logs", "--tail", "12", name))
                except RuntimeError:
                    pass
        for name in reversed(containers):
            try:
                docker("stop", name)
            except RuntimeError:
                pass
        try:
            docker("network", "rm", NETWORK)
        except RuntimeError:
            pass


if __name__ == "__main__":
    main()
