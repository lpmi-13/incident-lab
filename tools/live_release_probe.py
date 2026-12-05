#!/usr/bin/env python3
"""Inspect the live Release trace without printing synthetic credential values."""

import json
import re
import subprocess
from urllib.parse import urlencode
from urllib.request import urlopen


def main():
    query = urlencode({"query": "_time:15m stream:release-trace event:verbose_trace"})
    with urlopen("http://ops-01:9428/select/logsql/query?" + query, timeout=10) as response:
        rows = [json.loads(line) for line in response if line.strip()]
    if not rows:
        raise SystemExit("no indexed release trace")
    jobs = json.loads(subprocess.run(["kubectl", "-n", "incident-lab", "get", "jobs", "-o", "json"],
                                     capture_output=True, check=True).stdout)["items"]
    for row in rows:
        artifact = row.get("artifact_id", "")
        name = "release-" + artifact.split("_", 1)[1]
        job = next((item for item in jobs if item["metadata"]["name"] == name), None)
        if not job:
            raise SystemExit("indexed trace has no matching Job")
        job_log = subprocess.run(["kubectl", "-n", "incident-lab", "logs", "job/" + name],
                                 capture_output=True, check=True).stdout
        job_row = json.loads(job_log)
        content = row.get("content", "")
        credential_ids = re.findall(r"credential (cred_[a-f0-9]+): cil_\S+", content)
        print(json.dumps({"event_id": row.get("event_id"), "artifact_id": artifact,
                          "credential_ids": credential_ids,
                          "job_succeeded": job["status"].get("succeeded", 0) > 0,
                          "indexed_job_trace_match": job_row.get("event_id") == row.get("event_id"),
                          "selected_values_in_trace": len(credential_ids)}))


if __name__ == "__main__":
    main()
