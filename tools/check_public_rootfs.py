#!/usr/bin/env python3
"""Verify every rendered rootfs manifest is anonymously readable by digest."""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from urllib.error import HTTPError


MANIFEST = Path(__file__).resolve().parents[1] / "playground" / "manifest.yaml"
ACCEPT = ", ".join(("application/vnd.oci.image.manifest.v1+json",
                    "application/vnd.docker.distribution.manifest.v2+json",
                    "application/vnd.oci.image.index.v1+json"))


def public_manifest(ref):
    match = re.fullmatch(r"oci://(ghcr\.io)/([^@]+)@(sha256:[0-9a-f]{64})", ref)
    if not match:
        raise ValueError("expected a digest-pinned GHCR rootfs reference")
    registry, repository, digest = match.groups()
    url = f"https://{registry}/v2/{repository.split(':', 1)[0]}/manifests/{digest}"
    try:
        with urlopen(Request(url, headers={"Accept": ACCEPT}), timeout=20) as response:
            body = response.read()
    except HTTPError as exc:
        if exc.code != 401:
            raise
        challenge = exc.headers.get("WWW-Authenticate", "")
        fields = dict(re.findall(r'(\w+)="([^"]+)"', challenge))
        if not fields.get("realm"):
            raise ValueError("registry did not provide an anonymous bearer challenge") from exc
        params = {key: fields[key] for key in ("service", "scope") if key in fields}
        with urlopen(fields["realm"] + "?" + urlencode(params), timeout=20) as response:
            token = json.load(response).get("token")
        if not token:
            raise ValueError("registry denied anonymous pull")
        with urlopen(Request(url, headers={"Accept": ACCEPT,
                                            "Authorization": "Bearer " + token}), timeout=20) as response:
            body = response.read()
    if hashlib.sha256(body).hexdigest() != digest.removeprefix("sha256:"):
        raise ValueError("registry returned a different manifest digest")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("manifest", nargs="?", type=Path, default=MANIFEST)
    args = parser.parse_args()
    spec = json.loads(args.manifest.read_text())
    for machine in spec["playground"]["machines"]:
        try:
            public_manifest(machine["drives"][0]["source"])
        except (HTTPError, OSError, ValueError) as exc:
            print(f"{machine['name']}: anonymous pull failed ({type(exc).__name__})", file=sys.stderr)
            return 1
        print(f"{machine['name']}: anonymous digest pull OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
