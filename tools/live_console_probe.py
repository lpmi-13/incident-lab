#!/usr/bin/env python3
"""Work the current scenario of a published run the way a learner would, through the key console.

Copy this to edge-01 and run it as root. Add --static the first time for the gateway, index,
binding and page checks. Modes:

  resolve    (default) find the exposed keys by the IDs in the gateway log, roll each with a grace period, give each
             workload its new key the way it reads it (a Kubernetes Secret and a rollout, the
             partner-sync environment file and a systemctl restart, or the CI repository secret
             edited through the CI's web pages and a re-run), revoke the old keys, and expect
             "resolved" with no disruption.
  wrong-key  revoke the target's twin in the other environment and expect "failed: wrong_key".
  outage     roll a target with no grace and do not move its client, and expect "failed: outage"
             (at once in production; in test after a minute, or a pipeline's second failed run).

It prints IDs and timings, never key values.
"""

import argparse
import base64
import hashlib
import json
import re
import subprocess
import time
from urllib.parse import urlencode, urlparse
from urllib.request import Request, urlopen

ROOM = "http://ops-01:8080"
LOGS = "http://ops-01:9428"
FULL_KEY = re.compile(r"nw_(?:live|test)_[A-Za-z0-9]{32}")
SERVICES = ("checkout", "invoice", "catalog", "export")
ENVS = ("prod", "test")
DAEMON_FILE = "/etc/partner-sync/{env}.env"
REPO = "/platform/billing-jobs"
CI_SECRET = {"prod": "PROD_API_KEY", "test": "TEST_API_KEY"}
FINGERPRINT = re.compile(r"API key fingerprint: (\S+)")


def room(path, payload=None):
    body = json.dumps(payload).encode() if payload is not None else None
    request = Request(ROOM + path, data=body, headers={"Content-Type": "application/json"},
                      method="POST" if body is not None else "GET")
    with urlopen(request, timeout=30) as response:
        return json.load(response)


def page(path, form=None):
    """A Room or CI page, as the learner's browser gets it through the Room's nginx."""
    data = urlencode(form).encode() if form is not None else None
    request = Request(ROOM + path, data=data, method="POST" if data is not None else "GET")
    if data is not None:
        request.add_header("Content-Type", "application/x-www-form-urlencoded")
    with urlopen(request, timeout=15) as response:
        return response.read().decode(errors="replace")


def run_log(number):
    """A run's log as its page offers it. Forgejo keeps logs per attempt; the job page
    redirects to the latest one."""
    with urlopen(ROOM + f"/ci{REPO}/actions/runs/{number}/jobs/0", timeout=15) as response:
        attempt = urlparse(response.url).path
    assert re.search(r"/attempt/\d+$", attempt), "the job page did not redirect to an attempt"
    return page(attempt + "/logs")


def ci_runs(env=None):
    runs = room("/ci/api/v1/repos" + REPO + "/actions/runs?limit=50")["workflow_runs"]
    return [r for r in runs if env is None or r["workflow_id"] == "reconcile-" + env + ".yml"]


def query(expression, limit=5000, window="30m"):
    url = LOGS + "/select/logsql/query?" + urlencode({"query": f"_time:{window} " + expression, "limit": limit})
    with urlopen(url, timeout=20) as response:
        return [json.loads(line) for line in response if line.strip()]


def run(*args, stdin=None):
    try:
        return subprocess.run(args, check=True, capture_output=True, text=True, timeout=180,
                              input=stdin).stdout
    except subprocess.CalledProcessError as error:
        # Never echo the command: a patch carries a key.
        raise RuntimeError(f"{args[0]} {args[1] if len(args) > 1 else ''} failed ({error.returncode})") from None


def wait_for(predicate, timeout, description):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        time.sleep(2)
    raise RuntimeError("timed out waiting for " + description)


def sha(value):
    return hashlib.sha256(value.encode()).hexdigest()


def keys():
    return {row["credential_id"]: row for row in room("/api/console/keys")["keys"]}


def secret_hash(env, service):
    encoded = run("kubectl", "-n", env, "get", "secret", service + "-key", "-o", "jsonpath={.data.api_key}")
    return hashlib.sha256(base64.b64decode(encoded)).hexdigest()


def daemon_hash(env):
    with open(DAEMON_FILE.format(env=env), encoding="utf-8") as handle:
        value = next(line.split("=", 1)[1].strip() for line in handle if line.startswith("API_KEY="))
    return sha(value)


def static_checks(report):
    gateway = query("stream:gateway-access", window="10m")
    assert gateway, "no gateway-access lines indexed"
    assert "nw_" not in json.dumps(gateway), "part of a key appears in the indexed gateway log"
    assert all({"env", "key_id", "auth_result"} <= row.keys() for row in gateway), "gateway field missing"
    audit = query("stream:platform-audit", limit=500, window="10m")
    assert audit and not any("credential_id" in row for row in audit), "platform-audit carries credential_id"
    with open("/var/log/nginx/access.log", encoding="utf-8") as handle:
        assert not FULL_KEY.search(handle.read()), "a full key appears in the raw gateway log"
    fields = {env + "/" + service: sorted(json.loads(run("kubectl", "-n", env, "get", "secret", service + "-key",
                                                         "-o", "jsonpath={.data}")))
              for env in ENVS for service in SERVICES}
    assert all(value == ["api_key", "tenant_id"] for value in fields.values()), fields
    # The daemon: its key only in its root-only environment file, never in its output or journal.
    for env in ENVS:
        info = run("stat", "-c", "%a %U", DAEMON_FILE.format(env=env)).split()
        assert info == ["600", "root"], (env, info)
        assert "active" in run("systemctl", "is-active", "partner-sync@" + env)
        assert not FULL_KEY.search(run("journalctl", "-u", "partner-sync@" + env, "-n", "200", "--no-pager"))
        with open(f"/var/log/incident-lab/partner-sync-{env}.jsonl", encoding="utf-8") as handle:
            assert not FULL_KEY.search(handle.read()), "a full key appears in the daemon's output"
    # The pipeline: its runs' logs mask the key; only a debug run prints it, encoded.
    runs = ci_runs()
    assert {r["workflow_id"] for r in runs} >= {"reconcile-prod.yml", "reconcile-test.yml"}, "no pipeline runs"
    for row in runs[:6]:
        log = run_log(row["index_in_repo"])
        assert not FULL_KEY.search(log), "a pipeline log shows a full key"
    assert room("/ci/api/v1/user")["login"] == "oncall", "the CI does not sign the browser in as on-call"
    assert room("/api/status")["ci_url"] == "/ci" + REPO
    # The Room and the key console are one app; neither API shows a key.
    for path in ("/", "/console/"):
        assert 'id="root"' in page(path), path + " does not serve the app"
    listing = json.dumps(room("/api/console/keys"))
    assert not FULL_KEY.search(listing) and "key_hash" not in listing, "the console listing shows a key or hash"
    report["static"] = {"gateway_lines": len(gateway), "audit_lines": len(audit),
                        "auth_results": sorted({row["auth_result"] for row in gateway}),
                        "envs": sorted({row["env"] for row in gateway}),
                        "client_envs": sorted({row["env"] for row in query("stream:client", limit=200, window="5m")}),
                        "client_services": sorted({row.get("service", "?") for row in
                                                   query("stream:client", limit=500, window="5m")}),
                        "pipeline_runs": len(runs),
                        "pipeline_statuses": sorted({r["status"] for r in runs})}


def investigate():
    """Follow the attacker's gateway lines to every key they used, and look those up in the console."""
    status = room("/api/status")
    assert status["phase"] == "incident" and status["logs_ready"], status["phase"]
    notice = status["notice"]
    assert notice and not re.search(r"\b(prod|production|test)\b", json.dumps(notice), re.I), \
        "the report names an environment"
    attacks = wait_for(lambda: query("stream:gateway-access source_label:simulated-client-*"),
                       120, "attacker gateway lines")
    attack_env = {row["env"] for row in attacks}
    assert len(attack_env) == 1, attack_env
    attack_env = attack_env.pop()
    listing = keys()
    targets = {row["key_id"]: listing[row["key_id"]] for row in attacks if row["auth_result"] == "VALID"}
    assert targets and all(row["status"] == "active" for row in targets.values()), "no active key to trace"
    assert {row["env"] for row in targets.values()} == {attack_env}, "the targets are not in the attack's environment"
    # Each key's own client uses it too, from another source: revoking it at once would be an outage.
    for key_id in targets:
        assert query(f'stream:gateway-access key_id:"{key_id}" !source_label:simulated-client-*', limit=1), \
            "no legitimate use of " + key_id
    # Only the pipeline's leak is in the logs: a public run log, with the key encoded.
    run_logs = sorted(query("stream:ci-access event:run_log_downloaded"), key=lambda r: r["_time"])
    leak = None
    if run_logs:
        # VictoriaLogs returns every field as a string; the CI's API numbers runs as integers.
        leak = {"kind": "ci_run", "run": int(run_logs[0]["run"]), "path": run_logs[0]["path"]}
        assert FINGERPRINT.search(page(run_logs[0]["path"])), "the leaking run's log shows no encoded key"
    return status, attack_env, targets, listing, leak


def workload_of(env, row):
    """Where a service key lives, from its owner's name in the console."""
    name, kind = row["owner"].rsplit(" ", 1)
    return {"pipeline": ("ci", CI_SECRET[env]), "daemon": ("systemd", name + "@" + env),
            "worker": ("kubernetes", name)}[kind]


def give_kubernetes(env, service, key):
    patch = json.dumps({"stringData": {"api_key": key}})
    run("kubectl", "-n", env, "patch", "secret", service + "-key", "--type", "merge",
        "--patch-file", "/dev/stdin", stdin=patch)
    run("kubectl", "-n", env, "rollout", "restart", "deployment/" + service)
    run("kubectl", "-n", env, "rollout", "status", "deployment/" + service, "--timeout=120s")
    assert secret_hash(env, service) == sha(key)


def give_daemon(env, unit, key):
    path = DAEMON_FILE.format(env=env)
    with open(path, encoding="utf-8") as handle:
        lines = [("API_KEY=" + key + "\n") if line.startswith("API_KEY=") else line for line in handle]
    with open(path, "w", encoding="utf-8") as handle:
        handle.writelines(lines)
    run("systemctl", "restart", unit)
    assert daemon_hash(env) == sha(key)
    wait_for(lambda: "catalog synced" in run("journalctl", "-u", unit, "-n", "5", "--no-pager", "--since", "-30s"),
             30, "the daemon's journal to show a sync")


def rerun_pipeline(env, leak_run):
    """Re-run the newest finished run, never the colleague's debug run: its re-run prints the new key."""
    row = wait_for(lambda: next((r for r in ci_runs(env) if r["index_in_repo"] != leak_run
                                 and r["status"] in ("success", "failure")), None), 90, "a finished run")
    page(f"/ci{REPO}/actions/runs/{row['index_in_repo']}/rerun", {})
    return row["index_in_repo"]


def give_pipeline(env, name, key, leak_run):
    secrets = page(f"/ci{REPO}/settings/actions/secrets")
    action = re.search(r'data-modal-form\.action="/ci(' + REPO + r'/settings/actions/secrets/\d+/edit)"'
                       r'\s+data-modal-header="Edit secret &#34;' + name, secrets)
    assert action, "the secrets page has no edit form for " + name
    page("/ci" + action.group(1), {"name": name, "data": key})
    return rerun_pipeline(env, leak_run)


def outcome(timeout=150):
    return wait_for(lambda: (s if (s := room("/api/status"))["phase"] in ("complete", "failed", "ended") else None),
                    timeout, "the scenario's outcome")


def resolve(report):
    status, env, targets, _, leak = investigate()
    started = time.monotonic()
    steps = []
    for key_id, row in targets.items():
        assert row["kind"] == "service", row
        rolled = room(f"/api/console/keys/{key_id}/roll", {"grace_seconds": 300})
        kind, name = workload_of(env, row)
        rerun = None
        if kind == "kubernetes":
            give_kubernetes(env, name, rolled["key"])
        elif kind == "systemd":
            give_daemon(env, name, rolled["key"])
        elif kind == "ci":
            rerun = give_pipeline(env, name, rolled["key"], leak["run"])
        new_id = rolled["credential_id"]
        wait_for(lambda: keys()[new_id]["last_used_at"], 90, "the replacement to be used")
        steps.append({"old": key_id, "new": new_id, "kind": row["kind"], "workload": kind,
                      "name": name, "rerun": rerun,
                      "used_after_seconds": round(time.monotonic() - started, 1)})
    time.sleep(10)  # Let any old pod or running pipeline step finish before the old keys stop working.
    for key_id in targets:
        assert room(f"/api/console/keys/{key_id}/revoke", {})["status"] == "revoked"
    # The attacker keeps trying every key, about twice a minute, and the gateway names each one.
    for key_id in targets:
        wait_for(lambda: query(f'stream:gateway-access key_id:"{key_id}" auth_result:REVOKED', limit=1),
                 90, "the gateway to reject " + key_id)
    # A pipeline counts as moved once a run after the revocation succeeds: wait for the schedule.
    final = outcome(240 if leak else 150)
    debrief = final["debrief"]
    assert final["phase"] == "complete" and final["outcome"]["result"] == "resolved", final.get("outcome")
    assert bool(debrief["leak"]) == bool(leak), debrief["leak"]
    if leak:
        assert debrief["leak"]["env"] == env and debrief["leak"]["rerun_printed_key"] is False
    assert {k["credential_id"] for k in debrief["compromised_keys"]} == set(targets)
    assert all(action["on_compromised_key"] for action in debrief["actions"])
    report.setdefault("scenarios", []).append({
        "mode": "resolve", "scenario_number": status["scenario_number"], "template": debrief["template"],
        "reported_by": status["notice"]["channel"],
        "env": env, "steps": steps,
        "leak": {key: value for key, value in debrief["leak"].items() if key != "path"} if leak else None,
        "disruption": debrief["disruption"], "resolve_seconds": round(time.monotonic() - started, 1),
        "preflight_ready": room("/api/preflight")["ready"]})


def wrong_key(report):
    status, env, targets, listing, _ = investigate()
    target = next(iter(targets.values()))
    twin = next(row for row in listing.values() if row["owner"] == target["owner"]
                and row["name"] == target["name"] and row["env"] != env)
    started = time.monotonic()
    assert room(f"/api/console/keys/{twin['credential_id']}/revoke", {})["status"] == "revoked"
    final = outcome(60)
    assert final["phase"] == "failed" and final["outcome"]["reason"] == "wrong_key", final.get("outcome")
    assert final["outcome"]["detail"]["credential_id"] == twin["credential_id"]
    report.setdefault("scenarios", []).append({
        "mode": "wrong-key", "scenario_number": status["scenario_number"], "env": env,
        "twin": twin["credential_id"], "twin_env": twin["env"],
        "failed_after_seconds": round(time.monotonic() - started, 1)})


def outage(report):
    status, env, targets, _, leak = investigate()
    target = next(iter(targets.values()))
    started = time.monotonic()
    if target["kind"] == "service":
        room(f"/api/console/keys/{target['credential_id']}/roll", {"grace_seconds": 0})
    else:
        # A person's key moves to its owner on a roll; revoking it outright cuts the owner off.
        room(f"/api/console/keys/{target['credential_id']}/revoke", {})
    pipeline = bool(leak)
    final = outcome((240 if pipeline else 150) if env == "test" else (150 if pipeline else 120))
    assert final["phase"] == "failed" and final["outcome"]["reason"] == "outage", final.get("outcome")
    detail = final["outcome"]["detail"]
    allowed = detail.get("failed_runs", 0) >= 2 if pipeline else detail.get("seconds", 0) >= 60
    assert detail["env"] == env and (env == "prod" or allowed), detail
    report.setdefault("scenarios", []).append({
        "mode": "outage", "scenario_number": status["scenario_number"], "env": env, "kind": target["kind"],
        "leak": leak["kind"] if leak else None,
        "detail": detail, "failed_after_seconds": round(time.monotonic() - started, 1),
        "disruption": final["debrief"]["disruption"]})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--static", action="store_true")
    parser.add_argument("--mode", choices=("resolve", "wrong-key", "outage"), default="resolve")
    args = parser.parse_args()
    report = {}
    if args.static:
        static_checks(report)
    {"resolve": resolve, "wrong-key": wrong_key, "outage": outage}[args.mode](report)
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
