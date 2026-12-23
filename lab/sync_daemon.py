#!/usr/bin/python3
"""partner-sync: a long-running service on edge-01 that keeps a partner's catalog in step.

One instance runs per environment (`partner-sync@prod`, `partner-sync@test`). systemd reads the
key from the instance's EnvironmentFile when it starts the service, so a changed key takes a
restart. Readable status lines go to stderr, which is the journal; JSON client lines go to
stdout, which the unit appends to a file that the log forwarder ships to the index.
"""

import json
import os
import signal
import sys
import time
import uuid
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


SERVICE = "partner-sync"


def sync_once(api_url, key, env):
    """One sync: (client line, journal line)."""
    request_id = uuid.uuid4().hex
    line = {"timestamp": datetime.now(timezone.utc).isoformat(), "stream": "client",
            "service": SERVICE, "env": env, "event": "legitimate_work", "request_id": request_id}
    try:
        request = Request(api_url + "/v1/catalog", headers={"Authorization": "Bearer " + key,
                                                           "X-Request-ID": request_id})
        with urlopen(request, timeout=5) as response:
            response.read()
        return {**line, "outcome": "success", "message": SERVICE + ": GET /v1/catalog succeeded"}, "catalog synced"
    except HTTPError as exc:
        reason = "the API rejected the key" if exc.code in (401, 403) else "the API call failed"
        return {**line, "outcome": "failed", "status": exc.code,
                "message": f"{SERVICE}: GET /v1/catalog failed (HTTP {exc.code})"}, f"sync failed: {reason} (HTTP {exc.code})"
    except (URLError, OSError, ValueError) as exc:
        return ({**line, "outcome": "failed", "error_type": type(exc).__name__,
                 "message": f"{SERVICE}: GET /v1/catalog failed ({type(exc).__name__})"},
                f"sync failed: {type(exc).__name__}")


def main():
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    env = os.environ.get("LAB_ENV", "prod")
    key = os.environ.get("API_KEY", "").strip()
    api_url = os.environ.get("API_URL", "http://127.0.0.1").rstrip("/")
    if not key:
        print("no API_KEY in the environment file", file=sys.stderr, flush=True)
        return 1
    print(f"{SERVICE} ({env}) started; syncing every 3 seconds", file=sys.stderr, flush=True)
    last = None
    while True:
        record, status = sync_once(api_url, key, env)
        print(json.dumps(record), flush=True)
        # The journal gets a line when the status changes, and a heartbeat once a minute.
        if status != last or int(time.time()) % 60 < 3:
            print(status, file=sys.stderr, flush=True)
            last = status
        time.sleep(3)


if __name__ == "__main__":
    raise SystemExit(main())
