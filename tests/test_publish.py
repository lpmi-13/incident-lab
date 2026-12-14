"""Exercise the publish orchestration without contacting Docker, GHCR, or iximiuz."""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess


ROOT = Path(__file__).resolve().parents[1]


def test_publish_increments_and_updates_all_five_images(tmp_path):
    playground = tmp_path / "playground"
    tools = tmp_path / "tools"
    fake_bin = tmp_path / "bin"
    for directory in (playground, tools, fake_bin):
        directory.mkdir()
    shutil.copy2(ROOT / "playground/publish.sh", playground / "publish.sh")
    fixture = json.loads((ROOT / "playground/manifest.yaml").read_text())
    for machine in fixture["playground"]["machines"]:
        drive = machine["drives"][0]
        drive["source"] = re.sub(r":[^:@]+@sha256:", ":release-01@sha256:", drive["source"])
    (playground / "manifest.yaml").write_text(json.dumps(fixture, indent=2) + "\n")
    (tools / "check_public_rootfs.py").write_text(
        "import json, sys\n"
        "assert len(json.load(open(sys.argv[1]))['playground']['machines']) == 5\n"
    )
    (fake_bin / "make").write_text("#!/bin/sh\nprintf 'make %s\\n' \"$*\" >> \"$CALLS\"\n")
    (fake_bin / "docker").write_text(
        "#!/bin/sh\n"
        "printf 'docker %s\\n' \"$*\" >> \"$CALLS\"\n"
        "printf 'tag: digest: sha256:%064d size: 1234\\n' 0\n"
    )
    (fake_bin / "labctl").write_text("#!/bin/sh\nprintf 'labctl %s\\n' \"$*\" >> \"$CALLS\"\n")
    for executable in fake_bin.iterdir():
        executable.chmod(0o755)

    before = json.loads((playground / "manifest.yaml").read_text())
    calls = tmp_path / "calls"
    env = {**os.environ, "PATH": str(fake_bin) + os.pathsep + os.environ["PATH"],
           "CALLS": str(calls)}
    invalid = subprocess.run(["bash", str(playground / "publish.sh"), "branding-02"],
                             env=env, capture_output=True, text=True)
    assert invalid.returncode != 0
    assert "expected v1, v2" in invalid.stderr
    assert not calls.exists()

    result = subprocess.run(["bash", str(playground / "publish.sh")], env=env,
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr

    after = json.loads((playground / "manifest.yaml").read_text())
    old_refs = [m["drives"][0]["source"] for m in before["playground"]["machines"]]
    new_refs = [m["drives"][0]["source"] for m in after["playground"]["machines"]]
    assert all(":release-01@" in ref for ref in old_refs)
    assert all(":v1@sha256:" + "0" * 64 in ref for ref in new_refs)
    for machine, new_ref in zip(before["playground"]["machines"], new_refs):
        machine["drives"][0]["source"] = new_ref
    assert after == before  # Preserve the rest of the manifest, including access control.

    second = subprocess.run(["bash", str(playground / "publish.sh")], env=env,
                            capture_output=True, text=True)
    assert second.returncode == 0, second.stderr
    latest = json.loads((playground / "manifest.yaml").read_text())
    assert all(":v2@sha256:" + "0" * 64 in m["drives"][0]["source"]
               for m in latest["playground"]["machines"])

    lines = calls.read_text().splitlines()
    assert len([line for line in lines if line.startswith("docker push ")]) == 10
    assert any("images TAG=v1 REGISTRY=ghcr.io/lpmi-13" in line
               for line in lines)
    assert any("images TAG=v2 REGISTRY=ghcr.io/lpmi-13" in line
               for line in lines)
    assert any("labctl playground update incident-lab-2a99a5d5 --file " in line
               for line in lines)

    retry = subprocess.run(["bash", str(playground / "publish.sh"), "--sync-remote"],
                           env=env, capture_output=True, text=True)
    assert retry.returncode == 0, retry.stderr
    retried_lines = calls.read_text().splitlines()
    assert len([line for line in retried_lines if line.startswith("make ")]) == 2
    assert len([line for line in retried_lines if line.startswith("docker push ")]) == 10
    assert len([line for line in retried_lines if line.startswith("labctl playground update ")]) == 3
