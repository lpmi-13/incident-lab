#!/usr/bin/env python3
"""Run one scenario through local built images, the Nginx gateway's two listeners, the Room,
the key console and the platform CI.

Pass --env test to put the first incident in the test environment (port 8080 listener), and
--template to choose it: support_export (the partner-sync daemon on edge-01) or release_trace
(the pipeline in Forgejo). The worker bundle's Kubernetes services need the live cluster.

This runs the application processes in containers on one Docker network; it does not emulate
k3s, systemd or VM resource limits. A small stand-in plays systemctl for the daemon. It starts
only disposable Docker containers and stops them in a finally block.
"""

import argparse
import base64
import hashlib
import json
import re
import subprocess
import time
import uuid
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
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
    attacker = [line for line in lines if line["source_label"] == state["source_label"]]
    attack = [line for line in attacker if line["path"].startswith("/v1/")]
    assert attack and all(line["key_hint"] == hint for line in attack), attack[:2]
    if state.get("artifact_id"):  # The attacker's download of the leak, under the same label.
        assert any(line["path"] == "/diagnostics/" + state["artifact_id"] for line in attacker)
    # Each line sums itself up for the log browser, source included.
    assert all(line["message"] == f"{line['method']} {line['path']} {line['outcome']} from {line['source_label']}"
               for line in lines)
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


ROOM = "http://127.0.0.1:58081"


def wait_until(check, seconds, what):
    deadline = time.time() + seconds
    while time.time() < deadline:
        result = check()
        if result:
            return result
        time.sleep(1)
    raise RuntimeError(what)


def console_row(credential_id):
    return get(ROOM + "/api/console/keys/" + credential_id)[1]["key"]


def ci_page(path, method="GET", form=None):
    """A page of the CI through the Room's nginx, as the learner's browser sees it."""
    data = urlencode(form).encode() if form is not None else None
    request = Request(ROOM + "/ci" + path, data=data, method=method)
    if data:
        request.add_header("Content-Type", "application/x-www-form-urlencoded")
    with urlopen(request, timeout=10) as response:
        return response.read().decode(errors="replace")


def ci_runs(env):
    runs = get(ROOM + "/ci/api/v1/repos/platform/billing-jobs/actions/runs?limit=50")[1]["workflow_runs"]
    return [r for r in runs if r["workflow_id"] == "reconcile-" + env + ".yml"]


def rerun_latest(env, leak_run):
    """The learner's re-run: the newest finished run, never the colleague's debug run, whose
    re-run would print the new key."""
    run = wait_until(lambda: next((r for r in ci_runs(env) if r["index_in_repo"] != leak_run
                                   and r["status"] in ("success", "failure")), None),
                     60, "no finished run to re-run")
    ci_page(f"/platform/billing-jobs/actions/runs/{run['index_in_repo']}/rerun", "POST", {})
    return run["index_in_repo"]


def remediate_daemon(state, record, env):
    """Edit the daemon's environment file on edge-01, restart it and read its journal."""
    rolled = get(ROOM + "/api/console/keys/" + record["credential_id"] + "/roll", method="POST",
                 payload={"grace_seconds": 300})[1]
    unit = "partner-sync@" + env
    unit_text = docker("exec", PREFIX + "edge", "cat", "/etc/systemd/system/partner-sync@.service")
    path = re.search(r"EnvironmentFile=(\S+)", unit_text).group(1).replace("%i", env)
    docker("exec", PREFIX + "edge", "sed", "-i", f"s|^API_KEY=.*|API_KEY={rolled['key']}|", path)
    docker("exec", PREFIX + "edge", "systemctl", "restart", unit)
    wait_until(lambda: console_row(rolled["credential_id"])["last_used_at"], 20,
               "the restarted daemon did not use its new key")
    journal = docker("exec", PREFIX + "edge", "cat", f"/var/log/partner-sync-{env}.journal")
    assert "catalog synced" in journal and rolled["key"] not in journal
    return rolled


def remediate_pipeline(state, record, env):
    """Decode the key from the public run log, roll it, edit the repository secret in the CI's
    web UI and re-run a scheduled run, as the learner would."""
    leak = state["leak"]
    log = ci_page(f"/platform/billing-jobs/actions/runs/{leak['run']}/jobs/0/attempt/1/logs")
    encoded = re.search(r"API key fingerprint: (\S+)", log).group(1)
    leaked = base64.b64decode(encoded).decode()
    assert hashlib.sha256(leaked.encode()).hexdigest() == record["key_hash"] and leaked not in log
    rolled = get(ROOM + "/api/console/keys/" + record["credential_id"] + "/roll", method="POST",
                 payload={"grace_seconds": 300})[1]
    secrets_page = ci_page("/platform/billing-jobs/settings/actions/secrets")
    name = {"prod": "PROD_API_KEY", "test": "TEST_API_KEY"}[env]
    action = re.search(r'data-modal-form\.action="/ci(/platform/billing-jobs/settings/actions/secrets/\d+/edit)"'
                       r'\s+data-modal-header="Edit secret &#34;' + name, secrets_page).group(1)
    ci_page(action, "POST", {"name": name, "data": rolled["key"]})
    rerun_latest(env, leak["run"])
    wait_until(lambda: console_row(rolled["credential_id"])["last_used_at"], 60,
               "the pipeline's re-run did not use its new key")
    return rolled


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--env", choices=("prod", "test"), default="prod",
                        help="environment of the first incident")
    parser.add_argument("--template", choices=("support_export", "release_trace"), default="support_export",
                        help="the first incident's scenario")
    args = parser.parse_args()
    target_env, template = args.env, args.template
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
              "-v", str(ROOT / "e2e/systemctl-shim.sh") + ":/usr/local/bin/systemctl:ro",
              "--entrypoint", "/bin/bash",
              "ghcr.io/lpmi-13/incident-lab-edge-rootfs:dev", "-lc", edge_command)
        wait_for("http://127.0.0.1:58080/healthz")
        wait_for("http://127.0.0.1:58088/healthz")
        # Forgejo starts first: the controller's first provisioning recreates its repository.
        ops_command = ("export PYTHONPATH=/opt/incident-lab; "
                       "victoria-logs-prod -storageDataPath=/tmp/cil-vl >/tmp/cil-vl.log 2>&1 & "
                       "/usr/local/libexec/forgejo-setup && "
                       "(cd /var/lib/forgejo && runuser -u forgejo -- env HOME=/var/lib/forgejo USER=forgejo "
                       "forgejo web --config /etc/forgejo/app.ini --work-path /var/lib/forgejo "
                       ">/tmp/cil-forgejo.log 2>&1 &) && "
                       "until curl -fsS -o /dev/null http://127.0.0.1:3000/api/healthz; do sleep 0.5; done; "
                       "python3 -m lab.controller >/tmp/cil-controller.log 2>&1 & "
                       "exec nginx -g 'daemon off;'")
        start("ops", "--network", NETWORK, "--network-alias", "ops-01",
              "-p", "127.0.0.1:58081:8080", "--user", "root",
              "-e", "APP_URL=http://app-01:30080", "-e", "AUTH_URL=http://app-01:30081",
              "-e", "EDGE_URL=http://edge-01",
              "-e", "TEST_APP_URL=http://app-01:30082", "-e", "TEST_EDGE_URL=http://edge-01:8080",
              "-e", "TARGET_ENV=" + target_env, "-e", "TEMPLATE=" + template,
              "-e", "DIAGNOSTICS_URL=http://edge-01:8090",
              "-e", "LAB_ADMIN_TOKEN=" + CREDS["admin_token"], "-e", "KUBECONFIG=",
              "-e", "LOG_URL=", "-e", "LOG_STORAGE_PATH=", "-e", "MANIFEST_DIR=",
              "-e", "PORT=8081", "-e", "STATE_PATH=/tmp/cil-private.json",
              "-e", "BASELINE_SECONDS=0", "-e", "STABLE_SECONDS=2",
              "--entrypoint", "/bin/bash",
              "ghcr.io/lpmi-13/incident-lab-ops-rootfs:dev", "-lc", ops_command)
        wait_for("http://127.0.0.1:58081/healthz", seconds=90)
        # The runner on edge-01 registers with Forgejo on ops-01 using the secret both images hold.
        docker("exec", "-d", PREFIX + "edge", "/bin/bash", "-c",
               ". /etc/incident-lab/ci-runner.env && cd /var/lib/forgejo-runner && "
               "runuser -u ci-runner -- forgejo-runner create-runner-file --instance http://ops-01:3000 "
               "--secret \"$CI_RUNNER_SECRET\" --name edge-01 >/dev/null && "
               "exec runuser -u ci-runner -- forgejo-runner daemon --config /etc/forgejo-runner/config.yml "
               ">/tmp/cil-runner.log 2>&1")
        # The pipeline's setup runs and the daemon's syncs make every workload healthy.
        wait_until(lambda: get(ROOM + "/api/preflight")[1]["ready"], 90, "preflight did not pass")
        assert get(ROOM + "/api/status")[1]["ci_url"] == "/ci/platform/billing-jobs"
        # nginx signs every browser in as the on-call engineer, whatever header it sends.
        with urlopen(Request(ROOM + "/ci/api/v1/user", headers={"X-WEBAUTH-USER": "lab-admin"}), timeout=5) as response:
            assert json.loads(response.read())["login"] == "oncall"
        with closing(HTTPConnection("127.0.0.1", 58081, timeout=5)) as connection:
            connection.request("GET", "/logs/")
            response = connection.getresponse()
            assert response.status == 302 and response.getheader("Location") == "/select/vmui/"
            response.read()
        with urlopen("http://127.0.0.1:58081/logs/", timeout=5) as response:
            assert response.status == 200 and "vmui" in response.url
        get("http://127.0.0.1:58081/api/start", method="POST")
        deadline = time.time() + 90
        while time.time() < deadline:
            status = get("http://127.0.0.1:58081/api/status")[1]
            if status["phase"] == "incident":
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("incident did not start")
        state = json.loads(docker("exec", PREFIX + "ops", "cat", "/tmp/cil-private.json"))
        assert state["env"] == target_env and state["template"] == template
        assert state["evidence"]["action"] and state["evidence"]["leak"]
        if template == "support_export":
            # The diagnostics endpoint exists on the production listener only.
            assert edge_status("/diagnostics/" + state["artifact_id"], env="test") == 404
        else:
            assert state["leak"]["kind"] == "ci_run" and state["leak"]["env"] == target_env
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
        # Its clue is the seed's pick; an ID it quotes is the attacker's first export or credit.
        assert state["clue"] and state["first_attack"]["object_id"]
        assert (state["first_attack"]["object_id"] in notice["body"]) == (state["clue"] == "object")
        # The key console finds the leaked key's record by its hash and acts as the learner.
        target = next(c for c in state["credentials"] if c["credential_id"] == state["target_ids"][0])
        listing = get("http://127.0.0.1:58081/api/console/keys")[1]
        assert target["secret"] not in json.dumps(listing)
        record = next(row for row in listing["keys"]
                      if row["key_hash"] == hashlib.sha256(target["secret"].encode()).hexdigest())
        assert record["credential_id"] == target["credential_id"] and record["env"] == target_env
        assert record["kind"] == "service" and record["status"] == "active"
        key_path = "http://127.0.0.1:58081/api/console/keys/" + record["credential_id"]
        remediate = remediate_daemon if template == "support_export" else remediate_pipeline
        rolled = remediate(state, record, target_env)
        assert rolled["key"].startswith(PREFIX_BY_ENV[target_env]) and rolled["old_expires_at"]
        assert get(key_path + "/revoke", method="POST", payload={})[1]["status"] == "revoked"
        if template == "release_trace":
            # A run that starts after the old key stopped working proves the secret holds the new one.
            rerun_latest(target_env, state["leak"]["run"])
        assert edge_status("/v1/whoami", rolled["key"], target_env) == 200
        # The other environment's gateway rejects the replacement.
        other = "prod" if target_env == "test" else "test"
        assert edge_status("/v1/whoami", rolled["key"], other) == 401
        audit = get(key_path)[1]["events"]
        assert [e["actor_kind"] for e in audit if e["event"] in ("key_rolled", "key_revoked")] == \
            ["learner", "learner"]
        deadline = time.time() + 60
        while time.time() < deadline:
            status = get("http://127.0.0.1:58081/api/status")[1]
            if status["phase"] in ("complete", "failed"):
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("remediation did not pass: " + json.dumps(status.get("verification")))
        assert status["outcome"]["result"] == "resolved", status["outcome"]
        debrief = status["debrief"]
        compromised = [k["credential_id"] for k in debrief["compromised_keys"]]
        assert compromised == state["target_ids"], (compromised, state["target_ids"])
        assert sorted(a["action"] for a in debrief["actions"]) == ["revoked", "rolled"]
        assert all(a["on_compromised_key"] for a in debrief["actions"]) and debrief["disruption"] == []
        assert debrief["clue"] == state["clue"]
        assert debrief["leak"]["kind"] == ("capture" if template == "support_export" else "ci_run")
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
        if state.get("artifact_id"):
            assert edge_status("/diagnostics/" + state["artifact_id"]) == 200
        daemon_file = docker("exec", PREFIX + "edge", "cat", "/etc/partner-sync/prod.env")
        status, queued = get("http://127.0.0.1:58081/api/scenarios", method="POST", payload={})
        assert status == 202 and queued["phase"] == "provisioning" and queued["scenario_number"] == 2
        deadline = time.time() + 120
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
        if state.get("artifact_id"):
            assert edge_status("/diagnostics/" + state["artifact_id"]) == 404
        if fresh.get("artifact_id"):
            assert edge_status("/diagnostics/" + fresh["artifact_id"]) == 200
        # The daemon has its new keys, and the pipeline's repository starts again from nothing.
        assert docker("exec", PREFIX + "edge", "cat", "/etc/partner-sync/prod.env") != daemon_file
        if fresh["template"] != "release_trace":
            assert len(get(ROOM + "/ci/api/v1/repos/platform/billing-jobs/actions/runs")[1]["workflow_runs"]) <= 4
        wait_until(lambda: get(ROOM + "/api/preflight")[1]["ready"], 90, "preflight failed after the reset")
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
        print("Local stack passed: Room, both gateway listeners and their redacted log, the " + template +
              " leak, real attack in " + target_env + ", key console roll and revoke, the " +
              ("daemon's file and restart" if template == "support_export" else "pipeline's secret and re-run") +
              ", resolved debrief, and a new " + fresh["env"] + " " + fresh["template"] +
              " scenario in place that fails on a wrong key")
        success = True
    finally:
        if not success:
            for name in containers:
                try:
                    print(name + " logs:\n" + docker("logs", "--tail", "12", name))
                except RuntimeError:
                    pass
        if not success:
            for path in ("/tmp/cil-controller.log", "/tmp/cil-forgejo.log"):
                try:
                    print(path + ":\n" + docker("exec", PREFIX + "ops", "tail", "-20", path))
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
