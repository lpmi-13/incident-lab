#!/usr/bin/env python3
"""Run the published Support scenario using only learner-visible evidence.

Copy this to edge-01 and run it as root. It never reads controller state or
prints credential values from the diagnostic artifact.
"""

import argparse
import json
import re
import subprocess
import time
from datetime import datetime, timezone
from urllib.parse import urlencode
from urllib.request import Request, urlopen


ROOM = "http://ops-01:8080"
LOGS = "http://ops-01:9428"


def room(path, payload=None):
    body = json.dumps(payload).encode() if payload is not None else None
    request = Request(ROOM + path, data=body,
                      headers={"Content-Type": "application/json"},
                      method="POST" if body is not None else "GET")
    with urlopen(request, timeout=10) as response:
        return json.load(response)


def query(expression):
    url = LOGS + "/select/logsql/query?" + urlencode({"query": "_time:15m " + expression, "limit": 5000})
    with urlopen(url, timeout=10) as response:
        return [json.loads(line) for line in response if line.strip()]


def keys(command, credential_id=None):
    args = ["keys", command]
    if credential_id:
        args.append(credential_id)
    result = subprocess.run(args, check=True, capture_output=True, text=True, timeout=120)
    return json.loads(result.stdout) if command != "list" else result.stdout


def wait_for(predicate, timeout, description):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        time.sleep(2)
    raise RuntimeError("timed out waiting for " + description)


def evidence_from_logs():
    authentications = query("stream:identity-audit event:authentication")
    attacks = sorted((row for row in authentications
                      if row.get("outcome") == "success" and
                      str(row.get("client_label", "")).startswith("simulated-client-")),
                     key=lambda row: row.get("_time", ""))
    leaks = sorted(query("stream:edge-diagnostics event:artifact_accessed"),
                   key=lambda row: row.get("_time", ""))
    exports = query("stream:identity-audit event:tenant_export outcome:success")
    privileges = query("stream:identity-audit event:grant_changed")
    privileges += query("stream:identity-audit event:effective_scope")
    for attack in attacks:
        credential_id = attack.get("credential_id")
        matching_leaks = [row for row in leaks if row.get("credential_id") == credential_id]
        matching_exports = [row for row in exports
                            if row.get("request_id") == attack.get("request_id") and
                            row.get("credential_id") == credential_id]
        matching_scopes = [row for row in privileges
                           if row.get("credential_id") == credential_id and
                           row.get("scope") == "exports:write"]
        if matching_leaks and matching_exports and matching_scopes:
            return {"credential_id": credential_id,
                    "action_id": matching_exports[0]["event_id"],
                    "leak_id": matching_leaks[0]["event_id"],
                    "privilege_id": matching_scopes[0]["event_id"],
                    "artifact_id": matching_leaks[0]["artifact_id"]}
    return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--resume", action="store_true", help="resume an incident after a failed probe")
    args = parser.parse_args()
    started = time.monotonic()
    with urlopen(ROOM + "/", timeout=10) as response:
        assert b"Incident Lab" in response.read()
    with urlopen(ROOM + "/logs/", timeout=10) as response:
        assert response.status == 200 and "vmui" in response.url
    assert room("/api/preflight")["ready"], "preflight failed"
    phase = room("/api/status")["phase"]
    if args.resume:
        assert phase == "incident", "incident required for resume"
    else:
        assert phase in ("ready", "baseline", "incident"), "active exercise required"
    status = wait_for(lambda: (s if (s := room("/api/status"))["phase"] == "incident" and s["logs_ready"] else None),
                      210, "indexed incident lead")
    assert status["lead"]["query"], "log lead missing"
    evidence = wait_for(evidence_from_logs, 60, "indexed action, leak and privilege evidence")
    credential_id = evidence["credential_id"]

    # The exact key matters: the same owner holds several other active keys.
    target = keys("show", credential_id)
    assert target["kind"] == "human" and target["state"] == "active"
    roster_ids = re.findall(r"^cred_[a-f0-9]+", keys("list"), flags=re.MULTILINE)
    same_owner = [keys("show", item) for item in roster_ids if item != credential_id]
    unaffected = [item for item in same_owner
                  if item["principal_id"] == target["principal_id"] and item["state"] == "active"
                  and (not item.get("expires_at") or
                       datetime.fromisoformat(item["expires_at"]) > datetime.now(timezone.utc))]
    assert unaffected, "no same-owner key to distinguish"
    history = keys("history", credential_id)["events"]
    assert any(item["event_id"] == evidence["privilege_id"] for item in history)

    with urlopen("http://edge-01/diagnostics/" + evidence["artifact_id"], timeout=10) as response:
        assert response.status == 200
        response.read()  # Deliberately do not display the synthetic secret.
    submitted = room("/api/submit", {"credential_ids": [credential_id],
                                     "event_ids": {"action": [evidence["action_id"]],
                                                   "leak": [evidence["leak_id"]],
                                                   "privilege": [evidence["privilege_id"]]}})
    assert submitted["accepted"], submitted["missing_categories"]
    inspected = room("/api/credentials/" + credential_id)
    assert inspected["kind"] == "human" and inspected["state"] == "active"
    rotated = room("/api/credentials/" + credential_id + "/rotate", {})
    assert rotated["state"] == "revoked" and rotated["replacement_id"] != credential_id
    assert keys("show", credential_id)["state"] == "revoked"
    assert keys("show", rotated["replacement_id"])["state"] == "active"
    assert all(keys("show", item["credential_id"])["state"] == "active" for item in unaffected)

    finished = wait_for(lambda: (status if (status := room("/api/status"))["phase"] == "complete" else None),
                        60, "successful remediation")
    assert room("/api/preflight")["ready"], "services did not remain healthy"
    debrief = finished["debrief"]
    assert debrief["affected_credential_ids"] == [credential_id]
    assert debrief["evidence"]["action"] == evidence["action_id"]
    assert debrief["evidence"]["leak"] == evidence["leak_id"]
    assert evidence["privilege_id"] in debrief["evidence"]["privilege"]
    exercise_seconds = (datetime.now(timezone.utc) -
                        datetime.fromisoformat(finished["started_at"])).total_seconds()
    print(json.dumps({"result": "passed", "template": debrief["template"],
                      "credential_id": credential_id, "action_id": evidence["action_id"],
                      "leak_id": evidence["leak_id"], "privilege_id": evidence["privilege_id"],
                      "same_owner_keys_preserved": len(unaffected),
                      "exercise_seconds": round(exercise_seconds, 1),
                      "script_seconds": round(time.monotonic() - started, 1)}))


if __name__ == "__main__":
    main()
