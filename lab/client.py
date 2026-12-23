"""Small legitimate service client; its key comes from its own Kubernetes Secret.

It calls the business API through the gateway, like any other API consumer, and rereads its
key on every request, so a restarted pod picks up a patched Secret.

The build installs each client's Secret without a key; the controller adds one when it installs
the first scenario. Until then the client sends nothing and logs nothing, so no keyless or
placeholder request reaches the gateway or the logs. A key that is present but empty or wrong is
still sent, and its rejection is logged like any other.
"""

import json
import os
import signal
import sys
import time
import uuid
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


ROUTES = {"checkout": ("/v1/orders", "POST"),
          "invoice": ("/v1/credits", "POST"),
          "catalog": ("/v1/catalog", "GET"),
          "export": ("/v1/exports", "POST")}
# Exports and credits are occasional work. In between, their clients read the catalog, so every
# client still calls the gateway every few seconds: key use and outages show up just as quickly.
CATALOG = ("/v1/catalog", "GET")
OCCASIONAL = ("export", "invoice")
OCCASIONAL_EVERY = 5


def route(service, tick):
    """What a client does on its nth request: (path, method)."""
    return CATALOG if service in OCCASIONAL and tick % OCCASIONAL_EVERY else ROUTES[service]


def work_once(service, endpoint, binding_dir, tick=0):
    """One request with the bound key: its client line, or None while no key is bound yet."""
    path, method = route(service, tick)
    try:
        key = (binding_dir / "api_key").read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        return None
    request_id = uuid.uuid4().hex
    line = {"stream": "client", "service": service, "event": "legitimate_work", "request_id": request_id}
    work = f"{service}: {method} {path}"
    try:
        tenant_id = (binding_dir / "tenant_id").read_text(encoding="utf-8").strip()
        data = json.dumps({"tenant_id": tenant_id, "amount_cents": 750}).encode() if method == "POST" else None
        req = Request(endpoint + path, data=data, method=method,
                      headers={"Authorization": "Bearer " + key,
                               "Content-Type": "application/json",
                               "X-Request-ID": request_id})
        with urlopen(req, timeout=5) as response:
            response.read()
        return {**line, "outcome": "success", "message": work + " succeeded"}
    except HTTPError as exc:
        return {**line, "outcome": "failed", "status": exc.code,
                "message": f"{work} failed (HTTP {exc.code})"}
    except (URLError, OSError, ValueError) as exc:
        return {**line, "outcome": "failed", "error_type": type(exc).__name__,
                "message": f"{work} failed ({type(exc).__name__})"}


def main():
    # PID 1 in its container: exit promptly on SIGTERM instead of waiting to be killed.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    service = os.environ["SERVICE_NAME"]
    endpoint = os.environ.get("API_URL", "http://api-gateway")
    binding_dir = Path(os.environ.get("BINDING_DIR", "/run/binding"))
    tick = 0
    while True:
        record = work_once(service, endpoint, binding_dir, tick)
        if record is None:
            time.sleep(1)  # Look again soon: the key arrives with the first scenario.
            continue
        print(json.dumps(record), flush=True)
        tick += 1
        time.sleep(3)


if __name__ == "__main__":
    main()
