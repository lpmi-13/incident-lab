"""Operational key administration CLI for the learner's edge terminal.

Interim: redesign phase 3 replaces this with the web key console.
"""

import argparse
import base64
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def api(method, path, data=None):
    token_path = Path(os.environ.get("KEYS_ADMIN_TOKEN_FILE", "/etc/incident-lab/admin-token"))
    token = token_path.read_text().strip()
    base = os.environ.get("KEYS_API_URL", "http://app-01:30081")
    body = json.dumps(data).encode() if data is not None else None
    req = Request(base + path, data=body, method=method,
                  headers={"X-Lab-Admin": token, "X-Actor-Kind": "learner",
                           "Content-Type": "application/json"})
    try:
        with urlopen(req, timeout=8) as response:
            return json.loads(response.read())
    except HTTPError as exc:
        print(f"API returned {exc.code}: {exc.read().decode()}", file=sys.stderr)
        raise SystemExit(1)
    except URLError as exc:
        print(f"Key API unavailable: {exc.reason}", file=sys.stderr)
        raise SystemExit(1)


def show(data):
    print(json.dumps(data, indent=2, default=str))


def gateway_for(key):
    """The gateway listener for a key's environment: production on 80, test on 8080."""
    if key.startswith("nw_test_"):
        return os.environ.get("KEYS_TEST_EDGE_URL", "http://edge-01:8080")
    return os.environ.get("KEYS_EDGE_URL", "http://edge-01")


def whoami(key):
    """Return the principal the gateway accepts this key as."""
    check = Request(gateway_for(key) + "/v1/whoami", headers={"Authorization": "Bearer " + key})
    with urlopen(check, timeout=8) as response:
        return json.loads(response.read()).get("principal_id")


def rotate_service(old, replacement):
    match = re.fullmatch(r"svc_([a-z]+)_[a-f0-9]+", old["principal_id"])
    if not match:
        raise RuntimeError("service binding name is unknown; old key remains active")
    service = match.group(1)
    # Each environment is a namespace with its own client Deployments and bindings.
    namespace = old.get("env", "prod")
    patch = {"data": {"api_key": base64.b64encode(replacement["key"].encode()).decode()}}
    subprocess.run(["kubectl", "-n", namespace, "patch", "secret", service + "-key",
                    "--type=merge", "-p", json.dumps(patch)], check=True, capture_output=True, timeout=20)
    subprocess.run(["kubectl", "-n", namespace, "rollout", "restart", "deployment/" + service],
                   check=True, capture_output=True, timeout=20)
    subprocess.run(["kubectl", "-n", namespace, "rollout", "status", "deployment/" + service,
                    "--timeout=90s"], check=True, capture_output=True, timeout=100)
    # The new key is never printed. Verify it through the real gateway before revoking the old one.
    if whoami(replacement["key"]) != old["principal_id"]:
        raise RuntimeError("replacement verification failed; old key remains active")


def verify_human_replacement(old, replacement):
    if whoami(replacement["key"]) != old["principal_id"]:
        raise RuntimeError("replacement key was not accepted")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="keys", description="Inspect and manage API keys")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list")
    for action in ("show", "history", "rotate", "revoke"):
        sub = commands.add_parser(action)
        sub.add_argument("credential_id")
    args = parser.parse_args(argv)
    if args.command == "list":
        for row in api("GET", "/v1/keys")["keys"]:
            print(f"{row['credential_id']:24} {row['state']:8} {row['kind']:7} {row['env']:4} "
                  f"{row['display_name']:22} {row['name']:16} {row['key_hash']} {','.join(row['scopes'])}")
    elif args.command == "show":
        show(api("GET", "/v1/keys/" + args.credential_id))
    elif args.command == "history":
        show(api("GET", "/v1/keys/" + args.credential_id + "/events"))
    elif args.command == "revoke":
        show(api("POST", "/v1/keys/" + args.credential_id + "/revoke"))
    elif args.command == "rotate":
        old = api("GET", "/v1/keys/" + args.credential_id)
        replacement = api("POST", "/v1/keys/" + args.credential_id + "/roll", {})
        if old["kind"] == "service":
            try:
                rotate_service(old, replacement)
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired,
                    OSError, RuntimeError, URLError):
                print(f"Binding update failed. Replacement {replacement['credential_id']} is active; "
                      "old key remains active. Repair the binding before revoking it.", file=sys.stderr)
                raise SystemExit(1)
        else:
            print("New human key value (shown once): " + replacement["key"])
            try:
                verify_human_replacement(old, replacement)
            except (OSError, ValueError, RuntimeError):
                print("Replacement verification failed; old key remains active.", file=sys.stderr)
                raise SystemExit(1)
        if old["state"] == "active":
            api("POST", "/v1/keys/" + args.credential_id + "/revoke")
        if old["kind"] == "human":
            try:
                verify_human_replacement(old, replacement)
            except (OSError, ValueError, RuntimeError):
                print("Replacement verification failed after old-key revocation.", file=sys.stderr)
                raise SystemExit(1)
        print(f"Rotated {args.credential_id} to {replacement['credential_id']}")


if __name__ == "__main__":
    main()
