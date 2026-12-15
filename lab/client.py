"""Small legitimate service client; its key comes from its own Kubernetes Secret.

It calls the business API through the gateway, like any other API consumer, and rereads its
key on every request, so a restarted pod picks up a patched Secret.
"""

import json
import os
import signal
import sys
import time
import uuid
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def main():
    # PID 1 in its container: exit promptly on SIGTERM instead of waiting to be killed.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    service = os.environ["SERVICE_NAME"]
    endpoint = os.environ.get("API_URL", "http://api-gateway")
    path, method = {"checkout": ("/v1/orders", "POST"),
                    "invoice": ("/v1/credits", "POST"),
                    "catalog": ("/v1/catalog", "GET"),
                    "export": ("/v1/exports", "POST")}[service]
    while True:
        request_id = uuid.uuid4().hex
        try:
            key = open("/run/binding/api_key", encoding="utf-8").read().strip()
            tenant_id = open("/run/binding/tenant_id", encoding="utf-8").read().strip()
            data = json.dumps({"tenant_id": tenant_id, "amount_cents": 750}).encode() if method == "POST" else None
            req = Request(endpoint + path, data=data, method=method,
                          headers={"Authorization": "Bearer " + key,
                                   "Content-Type": "application/json",
                                   "X-Request-ID": request_id})
            with urlopen(req, timeout=5) as response:
                response.read()
                print(json.dumps({"stream": "client", "service": service,
                                  "event": "legitimate_work", "outcome": "success",
                                  "request_id": request_id}), flush=True)
        except HTTPError as exc:
            print(json.dumps({"stream": "client", "service": service,
                              "event": "legitimate_work", "outcome": "failed",
                              "status": exc.code, "request_id": request_id}), flush=True)
        except (URLError, OSError, ValueError) as exc:
            print(json.dumps({"stream": "client", "service": service,
                              "event": "legitimate_work", "outcome": "failed",
                              "error_type": type(exc).__name__, "request_id": request_id}), flush=True)
        time.sleep(3)


if __name__ == "__main__":
    main()
