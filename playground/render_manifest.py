#!/usr/bin/env python3
"""Render a private, unpublished flexbox manifest from five pinned image refs."""

import argparse
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--name", default="incident-lab")
    parser.add_argument("--template", choices=("support_export", "worker_bundle", "release_trace", "auto"),
                        default="support_export", help="private test template for a new playground run")
    parser.add_argument("--two-key", action="store_true", help="enable the authored two-key test mode")
    parser.add_argument("--image", action="append", required=True,
                        help="edge=oci://...:tag@sha256:... (repeat for five VM roles)")
    parser.add_argument("--output", type=Path, default=Path("playground/manifest.yaml"))
    args = parser.parse_args()
    if args.two_key and args.template not in ("worker_bundle", "release_trace"):
        parser.error("two-key mode requires worker_bundle or release_trace")
    images = dict(item.split("=", 1) for item in args.image)
    expected = {"edge", "app-server", "app-agent", "data", "ops"}
    if set(images) != expected or any(not ref.startswith("oci://") or "@sha256:" not in ref for ref in images.values()):
        parser.error("provide all five digest-pinned OCI image references")
    machines = []
    for role, name, address, ram, disk in (
        ("edge", "edge-01", "172.16.0.10/24", "1GiB", "8GiB"),
        ("app-server", "app-01", "172.16.0.11/24", "2GiB", "12GiB"),
        ("app-agent", "app-02", "172.16.0.14/24", "1536MiB", "12GiB"),
        ("data", "data-01", "172.16.0.12/24", "1GiB", "8GiB"),
        ("ops", "ops-01", "172.16.0.13/24", "2560MiB", "12GiB"),
    ):
        machines.append({"name": name,
                         "users": [{"name": "root"}, {"name": "laborant", "default": True,
                                    "welcome": "Use the Room tab to begin, and keep this terminal open during the exercise."}],
                         "drives": [{"source": images[role], "mount": "/", "size": disk}],
                         "network": {"interfaces": [{"address": address, "network": "local"}]},
                         "resources": {"cpuCount": 1, "ramSize": ram},
                         **({"noSSH": True} if role == "ops" else {})})
    manifest = {"kind": "playground", "name": args.name, "base": "flexbox",
                "title": "Incident Lab",
                "description": "Investigate and contain a simulated incident in a multi-tenant order platform.",
                "categories": ["kubernetes", "observability", "security"],
                "markdown": "Open the Room tab, then use the edge-01 terminal to investigate. All data and identities are synthetic.",
                "playground": {"networks": [{"name": "local", "subnet": "172.16.0.0/24"}],
                               "machines": machines,
                               "tabs": [{"id": "room", "kind": "http-port", "name": "Room", "machine": "ops-01",
                                         "number": 8080},
                                        {"id": "terminal-edge-01", "kind": "terminal", "name": "edge-01",
                                         "machine": "edge-01"},
                                        {"id": "terminal-app-01", "kind": "terminal", "name": "app-01",
                                         "machine": "app-01"},
                                        {"id": "terminal-data-01", "kind": "terminal", "name": "data-01",
                                         "machine": "data-01"}],
                               "initTasks": {"wait_for_room": {"name": "wait_for_room", "machine": "ops-01",
                                                                "init": True, "user": "root", "timeout_seconds": 300,
                                                                "run": "#!/bin/bash\nset -euo pipefail\nfor attempt in {1..45}; do\n  if curl -fsS -m 3 http://127.0.0.1:8080/api/preflight | jq -e .ready >/dev/null; then exit 0; fi\n  sleep 3\ndone\nexit 1\n"}},
                               "accessControl": {"canList": ["owner"], "canRead": ["owner"],
                                                 "canStart": ["owner"]}}}
    if args.template != "support_export" or args.two_key:
        manifest["playground"]["startupFiles"] = [{
            "path": "/etc/systemd/system/incident-controller.service.d/scenario.conf",
            "owner": "root", "mode": "644", "machines": ["ops-01"],
            "content": ("[Service]\nEnvironment=TEMPLATE=" + args.template + "\n"
                        "Environment=TWO_KEY=" + str(args.two_key).lower() + "\n"),
        }]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(manifest, indent=2) + "\n")
    print(args.output)


if __name__ == "__main__":
    main()
