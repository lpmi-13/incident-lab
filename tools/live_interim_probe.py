#!/usr/bin/env python3
"""Interim v6+ learner-path check (until redesign phases 3-6 replace the keys CLI and evidence form).

Copy this to edge-01 and run it as root, with --static the first time for the gateway, index and
binding checks. It follows attacker gateway lines to the action, hashes the leaked keys to find
their records in `keys list`, submits evidence, rotates human keys in the Room and service keys
with `keys rotate`, then waits for completion. It prints IDs, hash prefixes and hints, never key values.
"""

import base64
import hashlib
import json
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from urllib.parse import urlencode
from urllib.request import Request, urlopen

ROOM = "http://ops-01:8080"
LOGS = "http://ops-01:9428"
FULL_KEY = re.compile(r"nw_(?:live|test)_[A-Za-z0-9]{32}")
SERVICES = ("checkout", "invoice", "catalog", "export")


def room(path, payload=None):
    body = json.dumps(payload).encode() if payload is not None else None
    request = Request(ROOM + path, data=body, headers={"Content-Type": "application/json"},
                      method="POST" if body is not None else "GET")
    with urlopen(request, timeout=30) as response:
        return json.load(response)


def query(expression, limit=5000, window="30m"):
    url = LOGS + "/select/logsql/query?" + urlencode({"query": f"_time:{window} " + expression, "limit": limit})
    with urlopen(url, timeout=20) as response:
        return [json.loads(line) for line in response if line.strip()]


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=180).stdout


def wait_for(predicate, timeout, description):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        time.sleep(2)
    raise RuntimeError("timed out waiting for " + description)


def roster():
    rows = {}
    for line in run("keys", "list").splitlines():
        found = re.search(r"\b([0-9a-f]{64})\b", line)
        if found:
            parts = line.split()
            rows[found.group(1)] = {"id": parts[0], "state": parts[1], "kind": parts[2]}
    return rows


def static_checks(report):
    gateway = query("stream:gateway-access", window="10m")
    assert gateway, "no gateway-access lines indexed"
    raw = json.dumps(gateway)
    assert not FULL_KEY.search(raw), "a full key appears in the indexed gateway log"
    assert all({"env", "key_hint", "auth_result"} <= row.keys() for row in gateway), "gateway field missing"
    assert all(re.fullmatch(r"nw_(live|test)_\.\.\.[A-Za-z0-9]{4}|unrecognized|-|", row["key_hint"])
               for row in gateway), "unexpected key_hint form"
    audit = query("stream:platform-audit", limit=500, window="10m")
    assert audit and not any("credential_id" in row for row in audit), "platform-audit carries credential_id"
    assert all(row.get("principal_id") and row.get("tenant_id") for row in audit), "audit lacks principal/tenant"
    assert not query("event:authentication", limit=5), "authentication events are indexed"
    assert not query("stream:identity-audit", limit=5), "identity-audit stream still indexed"
    with open("/var/log/nginx/access.log", encoding="utf-8") as handle:
        assert not FULL_KEY.search(handle.read()), "a full key appears in the raw gateway log"
    fields = {}
    for env in ("prod", "test"):
        for service in SERVICES:
            data = json.loads(run("kubectl", "-n", env, "get", "secret", service + "-key",
                                  "-o", "jsonpath={.data}"))
            fields[env + "/" + service] = sorted(data)
    assert all(value == ["api_key", "tenant_id"] for value in fields.values()), fields
    report["static"] = {"gateway_lines": len(gateway), "audit_lines": len(audit),
                        "auth_results": sorted({row["auth_result"] for row in gateway}),
                        "envs": sorted({row["env"] for row in gateway}),
                        "binding_fields": fields["prod/export"]}


def scenario(report):
    status = room("/api/status")
    assert status["phase"] == "incident", status["phase"]
    attacks = wait_for(lambda: query("stream:gateway-access source_label:simulated-client-*"),
                       120, "attacker gateway lines")
    attack_rids = {row["request_id"] for row in attacks}
    hints = {row["key_hint"] for row in attacks}
    actions = [row for row in query("stream:platform-audit") if row.get("request_id") in attack_rids]
    assert actions, "no business event for the attacker's requests"
    leaks = sorted(query("stream:edge-diagnostics event:artifact_accessed"), key=lambda r: r["_time"])
    assert leaks, "no artifact access indexed"
    leak = leaks[0]
    with urlopen("http://edge-01/diagnostics/" + leak["artifact_id"], timeout=10) as response:
        content = json.load(response)["content"]
    traces = query("stream:release-trace event:verbose_trace")
    for row in traces:
        content += "\n" + row.get("content", "")
    found = set(FULL_KEY.findall(content))
    hashes = {hashlib.sha256(key.encode()).hexdigest(): key for key in found}
    rows = roster()
    matched = {h: rows[h] for h in hashes if h in rows}
    now = datetime.now(timezone.utc)
    for record in matched.values():
        expires = json.loads(run("keys", "show", record["id"])).get("expires_at")
        record["expired"] = bool(expires) and datetime.fromisoformat(expires) <= now
    targets = {h: r for h, r in matched.items() if r["state"] == "active" and not r["expired"]}
    assert targets, "no leaked key matches an active roster record"
    hint_matches = [h for h in targets if any(hint.endswith(hashes[h][-4:]) for hint in hints)]
    assert hint_matches, "attacker key_hint matches no leaked target"
    privilege = []
    for record in targets.values():
        history = json.loads(run("keys", "history", record["id"]))["events"]
        privilege += [e["event_id"] for e in history
                      if e["event"].startswith("scope_") and e.get("actor_kind") == "engineer"]
    submission = {"credential_ids": [r["id"] for r in targets.values()],
                  "event_ids": {"action": [row["event_id"] for row in actions],
                                "leak": [row["event_id"] for row in leaks],
                                "privilege": privilege,
                                "trace": [row["event_id"] for row in traces]}}
    submitted = room("/api/submit", submission)
    assert submitted["accepted"], submitted
    rotated = []
    for record in targets.values():
        if record["kind"] == "human":
            result = room("/api/credentials/" + record["id"] + "/rotate", {})
            assert result["state"] == "revoked", {k: v for k, v in result.items() if k != "key"}
            rotated.append((record["id"], "room", result["replacement_id"]))
        else:
            output = run("keys", "rotate", record["id"])
            assert "Rotated" in output, "service rotation did not report success"
            rotated.append((record["id"], "keys rotate", output.split()[-1]))
    finished = wait_for(lambda: (s if (s := room("/api/status"))["phase"] == "complete" else None),
                        120, "the evaluator to complete")
    for record in targets.values():
        assert json.loads(run("keys", "show", record["id"]))["state"] == "revoked", record["id"]
    # The attacker only retries while the phase is "incident", so a REVOKED line appears only if
    # an attack landed between revocation and completion. Record it; do not require it.
    revoked = [row for row in query("stream:gateway-access source_label:simulated-client-*", window="5m")
               if row["auth_result"] == "REVOKED"]
    report.setdefault("scenarios", []).append({
        "scenario_number": status["scenario_number"], "template": finished["debrief"]["template"],
        "logs_ready_at_start": status["logs_ready"],
        "targets": [{"id": r["id"], "kind": r["kind"], "hash_prefix": h[:12]} for h, r in targets.items()],
        "decoys_in_artifact": [{"id": r["id"], "state": r["state"], "expired": r["expired"]}
                               for h, r in matched.items() if h not in targets],
        "attacker_hints": sorted(hints), "rotated": rotated, "privilege_events": len(privilege),
        "revoked_attacker_lines": len(revoked), "preflight_ready": room("/api/preflight")["ready"]})


def main():
    report = {}
    if "--static" in sys.argv:
        static_checks(report)
    scenario(report)
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
