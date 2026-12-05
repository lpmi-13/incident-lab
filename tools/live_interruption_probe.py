#!/usr/bin/env python3
"""Private VM probe: failed service binding update must leave old key usable."""

import base64
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from live_rotate_probe import EDGE, binding, request


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("checkout", "invoice", "catalog", "export"):
        raise SystemExit("usage: live_interruption_probe.py SERVICE")
    service = sys.argv[1]
    old = binding(service)
    fake_dir = Path("/tmp/incident-lab-fail-bin")
    fake_dir.mkdir(exist_ok=True)
    fake_kubectl = fake_dir / "kubectl"
    fake_kubectl.write_text("#!/bin/sh\nexit 9\n")
    fake_kubectl.chmod(0o755)
    env = {**os.environ, "PATH": str(fake_dir) + ":" + os.environ["PATH"]}
    result = subprocess.run(["/usr/local/bin/keys", "rotate", old["credential_id"]], env=env,
                            capture_output=True, text=True)
    assert result.returncode != 0, "rotation unexpectedly succeeded"
    assert "old key remains active" in result.stderr
    assert old["secret"] not in result.stderr
    assert base64.b64encode(old["secret"].encode()).decode() not in result.stderr
    assert binding(service)["credential_id"] == old["credential_id"]
    assert request(EDGE + "/v1/auth/check", old["secret"])[0] == 200
    match = re.search(r"Replacement (cred_[a-z0-9]+) is active", result.stderr)
    assert match, "replacement ID missing from repair message"
    stranded_id = match.group(1)
    subprocess.run(["keys", "revoke", stranded_id], check=True, capture_output=True)
    print(json.dumps({"service": service, "bound_id": old["credential_id"],
                      "stranded_replacement_id": stranded_id,
                      "old_auth_after_failure": 200, "stranded_replacement": "revoked"}))


if __name__ == "__main__":
    main()
