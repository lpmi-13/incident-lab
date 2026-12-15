#!/usr/bin/env python3
"""Start a new scenario in a published run and check that it replaced the old one in place.

Copy this to edge-01 and run it as root. It presses the Room's new-scenario control, waits
for the next incident, then checks the log index, the key console's roster, Kubernetes bindings and
release-trace Jobs from the learner side. It prints IDs and timings, never key values.
"""

import base64
import hashlib
import json
import subprocess
import time
from urllib.parse import urlencode
from urllib.request import Request, urlopen


ROOM = "http://ops-01:8080"
LOGS = "http://ops-01:9428"
SERVICES = ("checkout", "invoice", "catalog", "export")
ENVS = ("prod", "test")
LABEL = "incident-lab/scenario-artifact=true"


def room(path, payload=None):
    body = json.dumps(payload).encode() if payload is not None else None
    request = Request(ROOM + path, data=body, headers={"Content-Type": "application/json"},
                      method="POST" if body is not None else "GET")
    with urlopen(request, timeout=10) as response:
        return json.load(response)


def logs(expression, limit=20):
    url = LOGS + "/select/logsql/query?" + urlencode({"query": expression, "limit": limit})
    with urlopen(url, timeout=10) as response:
        return [json.loads(line) for line in response if line.strip()]


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=60).stdout


def bound_credentials():
    found = {}
    for env in ENVS:
        for service in SERVICES:
            encoded = run("kubectl", "-n", env, "get", "secret", service + "-key",
                          "-o", "jsonpath={.data.api_key}")
            found[env, service] = hashlib.sha256(base64.b64decode(encoded)).hexdigest()
    return found  # SHA-256 of each bound key; the key values are never kept or printed.


def roster():
    # The key console's view: IDs and hashes, never key values.
    return {row["credential_id"]: row["key_hash"] for row in room("/api/console/keys")["keys"]}


def wait_for(predicate, timeout, description):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        time.sleep(2)
    raise RuntimeError("timed out waiting for " + description)


def main():
    before = room("/api/status")
    assert before["phase"] != "provisioning", "a new scenario is already being prepared"
    old_events = logs("_time:2h event_id:*", limit=5)
    assert old_events, "the current scenario has no indexed events to compare against"
    old_roster, old_bindings = set(roster()), bound_credentials()

    started = time.monotonic()
    queued = room("/api/scenarios", {})
    assert queued["phase"] == "provisioning"
    assert queued["scenario_number"] == before["scenario_number"] + 1
    ready_at = wait_for(lambda: time.monotonic() if room("/api/status")["phase"] != "provisioning" else None,
                        300, "provisioning to finish")
    status = wait_for(lambda: (s if (s := room("/api/status"))["phase"] == "incident" and s["logs_ready"]
                               else None), 300, "the new incident's indexed evidence")

    assert all(not logs('event_id:"' + event["event_id"] + '"') for event in old_events), \
        "events from the previous scenario are still indexed"
    current = roster()
    new_roster = set(current)
    assert new_roster and not new_roster & old_roster, "credentials from the previous scenario remain"
    new_bindings = bound_credentials()
    assert all(new_bindings[name] != old_bindings[name] for name in new_bindings), \
        "a service binding still holds the previous scenario's key"
    assert set(new_bindings.values()) <= set(current.values()), \
        "a service binding's key hash is not in the roster"
    jobs = [job for env in ENVS for job in
            json.loads(run("kubectl", "-n", env, "get", "jobs", "-l", LABEL, "-o", "json"))["items"]]
    assert len(jobs) <= 1, "release-trace Jobs from the previous scenario remain"
    assert room("/api/preflight")["ready"], "services are not healthy in the new scenario"
    print(json.dumps({"result": "passed", "scenario_number": status["scenario_number"],
                      "provisioning_seconds": round(ready_at - started, 1),
                      "incident_seconds": round(time.monotonic() - started, 1),
                      "credentials": len(new_roster), "release_jobs": len(jobs)}))


if __name__ == "__main__":
    main()
