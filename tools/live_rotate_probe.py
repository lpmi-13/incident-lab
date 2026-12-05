#!/usr/bin/env python3
"""Private VM probe: rotate one bound service without printing its raw values."""

import base64
import json
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen


API = "http://app-01:30080"
EDGE = "http://edge-01"


def binding(service):
    raw = subprocess.run(["kubectl", "-n", "incident-lab", "get", "secret", service + "-key",
                          "-o", "json"], capture_output=True, check=True).stdout
    values = json.loads(raw)["data"]
    return {key: base64.b64decode(values[key]).decode() for key in
            ("secret", "credential_id", "tenant_id")}


def request(url, secret=None, data=None, admin=False):
    headers = {"Content-Type": "application/json"}
    if secret:
        headers["Authorization"] = "Bearer " + secret
    if admin:
        headers["X-Lab-Admin"] = Path("/etc/incident-lab/admin-token").read_text().strip()
    body = json.dumps(data).encode() if data is not None else None
    req = Request(url, data=body, headers=headers, method="POST" if body else "GET")
    try:
        with urlopen(req, timeout=5) as response:
            return response.status, json.load(response)
    except HTTPError as exc:
        return exc.code, {}


def main():
    if len(sys.argv) not in (2, 3) or sys.argv[1] not in ("checkout", "invoice", "catalog", "export") \
            or (len(sys.argv) == 3 and sys.argv[2] != "--delete-first"):
        raise SystemExit("usage: live_rotate_probe.py checkout|invoice|catalog|export [--delete-first]")
    service = sys.argv[1]
    old = binding(service)
    assert request(EDGE + "/v1/auth/check", old["secret"])[0] == 200
    deleted_first = len(sys.argv) == 3
    if deleted_first:
        subprocess.run(["keys", "delete", old["credential_id"]], check=True, capture_output=True)
        assert request(EDGE + "/v1/auth/check", old["secret"])[0] == 401
    subprocess.run(["keys", "rotate", old["credential_id"]], check=True, capture_output=True)
    new = binding(service)
    assert new["credential_id"] != old["credential_id"]
    assert request(EDGE + "/v1/auth/check", old["secret"])[0] == 401
    assert request(EDGE + "/v1/exports", old["secret"],
                   {"tenant_id": old["tenant_id"]})[0] == 401
    assert request(EDGE + "/v1/auth/check", new["secret"])[0] == 200
    healthy = False
    for _ in range(20):
        status, data = request(API + "/admin/service-health", admin=True)
        recent = {row["credential_id"]: row["last_success"] for row in data.get("services", [])}
        stamp = recent.get(new["credential_id"])
        if status == 200 and stamp and (datetime.now(timezone.utc) -
                                         datetime.fromisoformat(stamp)).total_seconds() < 20:
            healthy = True
            break
        time.sleep(2)
    assert healthy, "replacement service traffic did not resume"
    print(json.dumps({"service": service, "old_id": old["credential_id"],
                      "new_id": new["credential_id"], "old_auth": 401,
                      "old_privileged_action": 401, "replacement_workflow": "healthy",
                      "deleted_first": deleted_first}))


if __name__ == "__main__":
    main()
