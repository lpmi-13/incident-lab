"""Operational key administration CLI for the learner's edge terminal."""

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
    base = os.environ.get("KEYS_API_URL", "http://app-01:30080")
    body = json.dumps(data).encode() if data is not None else None
    req = Request(base + path, data=body, method=method,
                  headers={"X-Lab-Admin": token, "Content-Type": "application/json"})
    try:
        with urlopen(req, timeout=8) as response:
            return json.loads(response.read())
    except HTTPError as exc:
        print(f"API returned {exc.code}: {exc.read().decode()}", file=sys.stderr)
        raise SystemExit(1)
    except URLError as exc:
        print(f"Credential API unavailable: {exc.reason}", file=sys.stderr)
        raise SystemExit(1)


def show(data):
    print(json.dumps(data, indent=2, default=str))


def rotate_service(old, replacement):
    match = re.fullmatch(r"svc_([a-z]+)_[a-f0-9]+", old["principal_id"])
    if not match:
        raise RuntimeError("service binding name is unknown; old key remains active")
    service = match.group(1)
    namespace = os.environ.get("KEYS_NAMESPACE", "incident-lab")
    secret_name = service + "-key"
    patch = {"data": {"secret": base64.b64encode(replacement["secret"].encode()).decode(),
                      "credential_id": base64.b64encode(replacement["credential_id"].encode()).decode()}}
    subprocess.run(["kubectl", "-n", namespace, "patch", "secret", secret_name,
                    "--type=merge", "-p", json.dumps(patch)], check=True, capture_output=True, timeout=20)
    subprocess.run(["kubectl", "-n", namespace, "rollout", "restart", "deployment/" + service],
                   check=True, capture_output=True, timeout=20)
    subprocess.run(["kubectl", "-n", namespace, "rollout", "status", "deployment/" + service,
                    "--timeout=90s"], check=True, capture_output=True, timeout=100)
    # The new secret is never printed. Verify it through the real edge before disabling the old one.
    check = Request(os.environ.get("KEYS_EDGE_URL", "http://edge-01") + "/v1/auth/check",
                    headers={"Authorization": "Bearer " + replacement["secret"]})
    with urlopen(check, timeout=8) as response:
        verified = json.loads(response.read())
    if verified.get("credential_id") != replacement["credential_id"]:
        raise RuntimeError("replacement verification failed; old key remains active")


def verify_human_replacement(replacement):
    check = Request(os.environ.get("KEYS_EDGE_URL", "http://edge-01") + "/v1/auth/check",
                    headers={"Authorization": "Bearer " + replacement["secret"]})
    with urlopen(check, timeout=8) as response:
        verified = json.loads(response.read())
    if verified.get("credential_id") != replacement["credential_id"]:
        raise RuntimeError("replacement key was not accepted")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="keys", description="Inspect and manage API credentials")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list")
    for action in ("show", "history", "rotate", "revoke", "delete"):
        sub = commands.add_parser(action)
        sub.add_argument("credential_id")
    args = parser.parse_args(argv)
    if args.command == "list":
        rows = api("GET", "/admin/keys")["keys"]
        for row in rows:
            print(f"{row['credential_id']:24} {row['state']:8} {row['kind']:7} "
                  f"{row['display_name']:22} {row['name']:24} {','.join(row['scopes'])}")
    elif args.command == "show":
        show(api("GET", "/admin/keys/" + args.credential_id))
    elif args.command == "history":
        show(api("GET", "/admin/keys/" + args.credential_id + "/history"))
    elif args.command in ("revoke", "delete"):
        show(api("POST", "/admin/keys/" + args.credential_id + "/" + args.command))
    elif args.command == "rotate":
        old = api("GET", "/admin/keys/" + args.credential_id)
        replacement = api("POST", "/admin/keys/" + args.credential_id + "/replacement")
        if old["kind"] == "service":
            try:
                rotate_service(old, replacement)
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired,
                    OSError, RuntimeError, URLError):
                print(f"Binding update failed. Replacement {replacement['credential_id']} is active; "
                      "old key remains active. Repair the binding before revoking it.", file=sys.stderr)
                raise SystemExit(1)
        else:
            print("New human key value (shown once): " + replacement["secret"])
            try:
                verify_human_replacement(replacement)
            except (OSError, ValueError, RuntimeError):
                print("Replacement verification failed; old key remains active.", file=sys.stderr)
                raise SystemExit(1)
        if old["state"] == "active":
            api("POST", "/admin/keys/" + args.credential_id + "/revoke")
        if old["kind"] == "human":
            try:
                verify_human_replacement(replacement)
            except (OSError, ValueError, RuntimeError):
                print("Replacement verification failed after old-key revocation.", file=sys.stderr)
                raise SystemExit(1)
        print(f"Rotated {args.credential_id} to {replacement['credential_id']}")


if __name__ == "__main__":
    main()
