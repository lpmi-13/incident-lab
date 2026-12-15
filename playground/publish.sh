#!/usr/bin/env bash
# Build and publish the five rootfs images, then update the owner-only playground.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
manifest="${repo_root}/playground/manifest.yaml"
remote_name="${PLAYGROUND_NAME:-incident-lab-2a99a5d5}"

usage() {
  cat <<'EOF'
Usage: bash playground/publish.sh [new-image-tag]
       bash playground/publish.sh --sync-remote

Without a tag, publish v1 when migrating from a non-versioned tag, or increment
the shared vN tag in playground/manifest.yaml to v(N+1). Build and push all five
images, pin their new digests, and update the existing iximiuz playground.
Set PLAYGROUND_NAME to target a different existing playground.
--sync-remote retries only the playground update after a successful push.
EOF
}

sync_remote() {
  if ! labctl playground manifest "${remote_name}" >/dev/null; then
    echo "error: cannot read playground '${remote_name}'; check PLAYGROUND_NAME and labctl authentication." >&2
    return 1
  fi
  labctl playground update "${remote_name}" --file "${manifest}"
}

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
  usage
  exit 0
fi
if [[ "${1:-}" == "--sync-remote" && $# -eq 1 ]]; then
  sync_remote
  exit 0
fi
if [[ $# -gt 1 || "${1:-}" == -* ]]; then
  usage >&2
  exit 1
fi

# The manifest is the version source of truth. Check every role before building.
metadata="$(python3 - "${manifest}" <<'PY'
import json
import re
import sys

manifest = json.load(open(sys.argv[1], encoding="utf-8"))
roles = {"edge-01": "edge", "app-01": "app-server", "app-02": "app-agent",
         "data-01": "data", "ops-01": "ops"}
machines = manifest["playground"]["machines"]
if {machine["name"] for machine in machines} != set(roles) or len(machines) != len(roles):
    raise SystemExit("error: expected exactly the five known playground machines")
pattern = re.compile(r"oci://(ghcr\.io/[^/:]+/incident-lab)-([a-z-]+)-rootfs:"
                     r"([A-Za-z0-9_][A-Za-z0-9_.-]{0,127})@sha256:[0-9a-f]{64}")
prefixes, tags = set(), set()
for machine in machines:
    drives = machine["drives"]
    if len(drives) != 1 or not (match := pattern.fullmatch(drives[0]["source"])):
        raise SystemExit(f"error: invalid rootfs reference for {machine['name']}")
    prefix, role, tag = match.groups()
    if role != roles[machine["name"]]:
        raise SystemExit(f"error: unexpected rootfs role for {machine['name']}")
    prefixes.add(prefix)
    tags.add(tag)
if len(prefixes) != 1 or len(tags) != 1:
    raise SystemExit("error: all five images must share a registry and tag")
print(tags.pop(), prefixes.pop().removesuffix("/incident-lab"))
PY
)"
read -r current_tag registry <<< "${metadata}"

if [[ $# -eq 1 ]]; then
  next_tag="$1"
elif [[ "${current_tag}" =~ ^v([1-9][0-9]*)$ ]]; then
  next_tag="v$((10#${BASH_REMATCH[1]} + 1))"
elif [[ "${current_tag}" == v* ]]; then
  echo "error: invalid current version tag '${current_tag}'; expected v1, v2, ..." >&2
  exit 1
else
  next_tag="v1"
fi
if [[ ! "${next_tag}" =~ ^v[1-9][0-9]*$ || "${next_tag}" == "${current_tag}" || ${#next_tag} -gt 128 ]]; then
  echo "error: invalid or current image tag '${next_tag}'; expected v1, v2, ..." >&2
  exit 1
fi

echo "Building five rootfs images with tag ${next_tag}..."
make -C "${repo_root}" images TAG="${next_tag}" REGISTRY="${registry}"

roles=(edge app-server app-agent data ops)
refs=()
# docker's output is shown as it goes, so a failed push shows which layer it reached, and is
# kept in a file to read the digest from.
push_log="$(mktemp)"
temp_manifest=""
trap 'rm -f "${push_log}" ${temp_manifest:+"${temp_manifest}"}' EXIT
for role in "${roles[@]}"; do
  image="${registry}/incident-lab-${role}-rootfs:${next_tag}"
  echo "Pushing ${image}..."
  if ! docker push "${image}" 2>&1 | tee "${push_log}"; then
    echo "error: pushing ${image} failed; docker's output is above." >&2
    echo "Nothing was pinned: the manifest still uses ${current_tag} and the playground was not updated." >&2
    echo "Rerun 'bash playground/publish.sh' to retry ${next_tag}; layers already on the registry are not uploaded again." >&2
    exit 1
  fi
  digest=""
  while IFS= read -r line; do
    if [[ "${line}" =~ digest:[[:space:]](sha256:[0-9a-f]{64}) ]]; then
      digest="${BASH_REMATCH[1]}"
    fi
  done < "${push_log}"
  if [[ -z "${digest}" ]]; then
    echo "error: docker push did not report a digest for ${image}." >&2
    exit 1
  fi
  refs+=("${role}=oci://${image}@${digest}")
done

temp_manifest="$(mktemp "${manifest}.XXXXXX")"
python3 - "${manifest}" "${temp_manifest}" "${refs[@]}" <<'PY'
import json
import sys
from pathlib import Path

source, destination = map(Path, sys.argv[1:3])
refs = dict(item.split("=", 1) for item in sys.argv[3:])
roles = {"edge-01": "edge", "app-01": "app-server", "app-02": "app-agent",
         "data-01": "data", "ops-01": "ops"}
manifest = json.loads(source.read_text())
for machine in manifest["playground"]["machines"]:
    machine["drives"][0]["source"] = refs[roles[machine["name"]]]
destination.write_text(json.dumps(manifest, indent=2) + "\n")
PY

# A private GHCR package cannot boot in iximiuz, even when local Docker can push it.
python3 "${repo_root}/tools/check_public_rootfs.py" "${temp_manifest}"
chmod --reference="${manifest}" "${temp_manifest}"
mv "${temp_manifest}" "${manifest}"

if ! sync_remote; then
  echo "Images pushed and manifest updated; retry: bash playground/publish.sh --sync-remote" >&2
  exit 1
fi
echo "Published ${next_tag} and updated ${remote_name}."
