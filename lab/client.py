"""Small legitimate service client; its key comes from its own Kubernetes binding."""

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
    endpoint = os.environ.get("API_URL", "http://platform-api:8000")
    path, method = {"checkout": ("/v1/orders", "POST"),
                    "invoice": ("/v1/credits", "POST"),
                    "catalog": ("/v1/catalog", "GET"),
                    "export": ("/v1/exports", "POST")}[service]
    while True:
        try:
            secret = open("/run/binding/secret", encoding="utf-8").read().strip()
            tenant_id = open("/run/binding/tenant_id", encoding="utf-8").read().strip()
            credential_id = open("/run/binding/credential_id", encoding="utf-8").read().strip()
            data = json.dumps({"tenant_id": tenant_id, "amount_cents": 750}).encode() if method == "POST" else None
            req = Request(endpoint + path, data=data, method=method,
                          headers={"Authorization": "Bearer " + secret,
                                   "Content-Type": "application/json",
                                   "X-Request-ID": uuid.uuid4().hex})
            with urlopen(req, timeout=5) as response:
                result = json.loads(response.read())
                print(json.dumps({"stream": "client", "service": service,
                                  "event": "legitimate_work", "outcome": "success",
                                  "credential_id": credential_id,
                                  "request_id": response.headers.get("X-Request-ID")}), flush=True)
        except (HTTPError, URLError, OSError, ValueError) as exc:
            print(json.dumps({"stream": "client", "service": service,
                              "event": "legitimate_work", "outcome": "failed",
                              "error_type": type(exc).__name__}), flush=True)
        time.sleep(3)


if __name__ == "__main__":
    main()
