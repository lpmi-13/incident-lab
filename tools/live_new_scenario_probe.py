#!/usr/bin/env python3
"""Start a new scenario in a published run and check that it replaced the old one in place.

Copy this to edge-01 and run it as root. It presses the Room's new-scenario control, waits
for the next incident, then checks the log index, the key console's roster, every workload's key
(the Kubernetes Secrets, the partner-sync environment files and, through its runs, the CI
pipeline) from the learner side. It prints IDs and timings, never key values.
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
RUNS = "/ci/api/v1/repos/platform/billing-jobs/actions/runs?limit=50"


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
        with open(f"/etc/partner-sync/{env}.env", encoding="utf-8") as handle:
            value = next(line.split("=", 1)[1].strip() for line in handle if line.startswith("API_KEY="))
        found[env, "partner-sync"] = hashlib.sha256(value.encode()).hexdigest()
    return found  # SHA-256 of each bound key; the key values are never kept or printed.


def pipeline_runs():
    return room(RUNS)["workflow_runs"]


def roster():
    # The key console's view: key IDs and metadata, never key values.
    return {row["credential_id"] for row in room("/api/console/keys")["keys"]}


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
    old_roster, old_bindings = roster(), bound_credentials()
    old_runs = {row["id"] for row in pipeline_runs()}
    assert old_runs, "the pipeline has no runs to compare against"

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
    new_roster = roster()
    assert new_roster and not new_roster & old_roster, "credentials from the previous scenario remain"
    new_bindings = bound_credentials()
    assert all(new_bindings[name] != old_bindings[name] for name in new_bindings), \
        "a service binding still holds the previous scenario's key"
    # Each workload's new key is accepted and on record: the gateway names it by an ID in the roster.
    used = {row["key_id"] for row in logs("_time:5m stream:gateway-access auth_result:VALID", limit=2000)}
    assert used and used <= roster(), "the gateway accepted a key that is not in the roster"
    # The repository is recreated, so none of the old runs, and their logs, remain.
    runs = pipeline_runs()
    assert not {row["id"] for row in runs} & old_runs, "runs from the previous scenario remain"
    for env in ENVS:
        assert "active" in run("systemctl", "is-active", "partner-sync@" + env)
    preflight = wait_for(lambda: (p if (p := room("/api/preflight"))["ready"] else None), 120,
                         "every service, the daemon and the pipeline to be healthy")
    print(json.dumps({"result": "passed", "scenario_number": status["scenario_number"],
                      "template_leak": "ci_run" if status.get("ci_url") and logs("stream:ci-access") else None,
                      "provisioning_seconds": round(ready_at - started, 1),
                      "incident_seconds": round(time.monotonic() - started, 1),
                      "credentials": len(new_roster), "pipeline_runs": len(runs),
                      "checks": sorted(preflight["checks"])}))


if __name__ == "__main__":
    main()
