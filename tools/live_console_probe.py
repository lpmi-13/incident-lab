#!/usr/bin/env python3
"""Work the current scenario of a published run the way a learner would, through the key console.

Copy this to edge-01 and run it as root. Add --static the first time for the gateway, index,
binding and page checks. Modes:

  resolve    (default) find the leaked keys by hash, roll each with a grace period, give each
             service its new key with kubectl, revoke the old keys, and expect "resolved" with no
             disruption.
  wrong-key  revoke the target's twin in the other environment and expect "failed: wrong_key".
  outage     roll a target with no grace and do not move its client, and expect "failed: outage"
             (at once in production, after a minute in test).

It prints IDs, hash prefixes and timings, never key values.
"""

import argparse
import base64
import hashlib
import json
import re
import subprocess
import time
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

ROOM = "http://ops-01:8080"
LOGS = "http://ops-01:9428"
EDGE = {"prod": "http://127.0.0.1:80", "test": "http://127.0.0.1:8080"}
FULL_KEY = re.compile(r"nw_(?:live|test)_[A-Za-z0-9]{32}")
SERVICES = ("checkout", "invoice", "catalog", "export")
ENVS = ("prod", "test")


def room(path, payload=None):
    body = json.dumps(payload).encode() if payload is not None else None
    request = Request(ROOM + path, data=body, headers={"Content-Type": "application/json"},
                      method="POST" if body is not None else "GET")
    with urlopen(request, timeout=30) as response:
        return json.load(response)


def page(path):
    with urlopen(ROOM + path, timeout=10) as response:
        return response.read().decode()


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


def gateway_status(env, secret):
    request = Request(EDGE[env] + "/v1/whoami", headers={"Authorization": "Bearer " + secret})
    try:
        with urlopen(request, timeout=10) as response:
            return response.status
    except HTTPError as error:
        return error.code


def secret_hash(env, service):
    encoded = run("kubectl", "-n", env, "get", "secret", service + "-key", "-o", "jsonpath={.data.api_key}")
    return hashlib.sha256(base64.b64decode(encoded)).hexdigest()


def static_checks(report):
    gateway = query("stream:gateway-access", window="10m")
    assert gateway, "no gateway-access lines indexed"
    assert not FULL_KEY.search(json.dumps(gateway)), "a full key appears in the indexed gateway log"
    assert all({"env", "key_hint", "auth_result"} <= row.keys() for row in gateway), "gateway field missing"
    audit = query("stream:platform-audit", limit=500, window="10m")
    assert audit and not any("credential_id" in row for row in audit), "platform-audit carries credential_id"
    with open("/var/log/nginx/access.log", encoding="utf-8") as handle:
        assert not FULL_KEY.search(handle.read()), "a full key appears in the raw gateway log"
    fields = {env + "/" + service: sorted(json.loads(run("kubectl", "-n", env, "get", "secret", service + "-key",
                                                         "-o", "jsonpath={.data}")))
              for env in ENVS for service in SERVICES}
    assert all(value == ["api_key", "tenant_id"] for value in fields.values()), fields
    # The Room and the key console are one app; neither API shows a key.
    for path in ("/", "/console/"):
        assert 'id="root"' in page(path), path + " does not serve the app"
    listing = json.dumps(room("/api/console/keys"))
    assert not FULL_KEY.search(listing), "the console listing shows a key"
    report["static"] = {"gateway_lines": len(gateway), "audit_lines": len(audit),
                        "auth_results": sorted({row["auth_result"] for row in gateway}),
                        "envs": sorted({row["env"] for row in gateway}),
                        "client_envs": sorted({row["env"] for row in query("stream:client", limit=200, window="5m")})}


def investigate():
    """Follow the attacker's gateway lines to the leak, and the leak's hashes to the console."""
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
    leaks = sorted(query("stream:edge-diagnostics event:artifact_accessed"), key=lambda r: r["_time"])
    assert leaks, "no artifact access indexed"
    with urlopen("http://127.0.0.1/diagnostics/" + leaks[0]["artifact_id"], timeout=10) as response:
        content = json.load(response)["content"]
    for row in query("stream:release-trace event:verbose_trace"):
        content += "\n" + row.get("content", "")
    leaked = {sha(key): key for key in set(FULL_KEY.findall(content))}
    listing = keys()
    by_hash = {row["key_hash"]: row for row in listing.values()}
    matched = {h: by_hash[h] for h in leaked if h in by_hash}
    targets = {h: row for h, row in matched.items() if row["status"] == "active"}
    assert targets, "no leaked key matches an active key in the console"
    assert {row["env"] for row in targets.values()} == {attack_env}, "the targets are not in the attack's environment"
    hints = {row["key_hint"] for row in attacks}
    assert any(hint.endswith(leaked[h][-4:]) for h in targets for hint in hints), "no attacker hint matches a target"
    return status, attack_env, leaked, targets, matched, listing


def service_of(env, key_hash):
    return next((service for service in SERVICES if secret_hash(env, service) == key_hash), None)


def outcome(timeout=150):
    return wait_for(lambda: (s if (s := room("/api/status"))["phase"] in ("complete", "failed", "ended") else None),
                    timeout, "the scenario's outcome")


def resolve(report):
    status, env, leaked, targets, matched, _ = investigate()
    started = time.monotonic()
    steps = []
    services = {h: service_of(env, h) for h, row in targets.items() if row["kind"] == "service"}
    for h, row in targets.items():
        rolled = room(f"/api/console/keys/{row['credential_id']}/roll", {"grace_seconds": 300})
        if row["kind"] == "service":
            service = services[h]
            assert service, "no Secret holds the target service key"
            patch = json.dumps({"stringData": {"api_key": rolled["key"]}})
            run("kubectl", "-n", env, "patch", "secret", service + "-key", "--type", "merge",
                "--patch-file", "/dev/stdin", stdin=patch)
            run("kubectl", "-n", env, "rollout", "restart", "deployment/" + service)
            run("kubectl", "-n", env, "rollout", "status", "deployment/" + service, "--timeout=120s")
            assert secret_hash(env, service) == sha(rolled["key"])
        new_id = rolled["credential_id"]
        wait_for(lambda: keys()[new_id]["last_used_at"], 90, "the replacement to be used")
        steps.append({"old": row["credential_id"], "new": new_id, "kind": row["kind"],
                      "service": services.get(h), "hash_prefix": h[:12],
                      "used_after_seconds": round(time.monotonic() - started, 1)})
    time.sleep(10)  # Let any old pod finish before the old keys stop working.
    for h, row in targets.items():
        assert room(f"/api/console/keys/{row['credential_id']}/revoke", {})["status"] == "revoked"
        assert gateway_status(env, leaked[h]) == 401, "the old key still works at the gateway"
    final = outcome()
    debrief = final["debrief"]
    assert final["phase"] == "complete" and final["outcome"]["result"] == "resolved", final.get("outcome")
    assert {k["credential_id"] for k in debrief["compromised_keys"]} == {r["credential_id"] for r in targets.values()}
    assert all(action["on_compromised_key"] for action in debrief["actions"])
    report.setdefault("scenarios", []).append({
        "mode": "resolve", "scenario_number": status["scenario_number"], "template": debrief["template"],
        "reported_by": status["notice"]["channel"],
        "env": env, "steps": steps, "decoys_in_artifact": [{"id": r["credential_id"], "status": r["status"]}
                                                            for h, r in matched.items() if h not in targets],
        "disruption": debrief["disruption"], "resolve_seconds": round(time.monotonic() - started, 1),
        "preflight_ready": room("/api/preflight")["ready"]})


def wrong_key(report):
    status, env, _, targets, _, listing = investigate()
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
    status, env, _, targets, _, _ = investigate()
    target = next(iter(targets.values()))
    started = time.monotonic()
    if target["kind"] == "service":
        room(f"/api/console/keys/{target['credential_id']}/roll", {"grace_seconds": 0})
    else:
        # A person's key moves to its owner on a roll; revoking it outright cuts the owner off.
        room(f"/api/console/keys/{target['credential_id']}/revoke", {})
    final = outcome(150 if env == "test" else 120)
    assert final["phase"] == "failed" and final["outcome"]["reason"] == "outage", final.get("outcome")
    detail = final["outcome"]["detail"]
    assert detail["env"] == env and (env == "prod" or detail["seconds"] >= 60), detail
    report.setdefault("scenarios", []).append({
        "mode": "outage", "scenario_number": status["scenario_number"], "env": env, "kind": target["kind"],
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
