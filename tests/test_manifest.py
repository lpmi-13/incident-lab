import json
import subprocess
import sys


def test_private_five_vm_envelope(tmp_path):
    output = tmp_path / "manifest.json"
    args = [sys.executable, "playground/render_manifest.py"]
    for role in ("edge", "app-server", "app-agent", "data", "ops"):
        args += ["--image", f"{role}=oci://example/{role}:v1@sha256:" + "a" * 64]
    subprocess.run([*args, "--output", str(output)], check=True, capture_output=True)
    rendered = json.loads(output.read_text())
    assert rendered["name"] == "incident-lab"
    assert rendered["title"] == "Incident Lab"
    assert "credential" not in rendered["description"].lower()
    spec = rendered["playground"]
    assert len(rendered["categories"]) <= 3  # iximiuz rejects larger category lists.
    machines = {m["name"]: m for m in spec["machines"]}
    assert len(machines) == 5
    assert sum(m["resources"]["cpuCount"] for m in machines.values()) == 5
    mib = lambda value: int(value.removesuffix("GiB")) * 1024 if value.endswith("GiB") else int(value.removesuffix("MiB"))
    assert sum(mib(m["resources"]["ramSize"]) for m in machines.values()) == 8192
    assert machines["ops-01"]["noSSH"] is True
    assert spec["accessControl"] == {"canList": ["owner"], "canRead": ["owner"], "canStart": ["owner"]}
    assert {tab["machine"] for tab in spec["tabs"]} == {"ops-01", "edge-01"}
    assert "logs_ready" in spec["initTasks"]["wait_for_room"]["run"]


def test_private_variant_is_baked_before_ops_boot(tmp_path):
    output = tmp_path / "worker.json"
    args = [sys.executable, "playground/render_manifest.py", "--template", "worker_bundle", "--two-key"]
    for role in ("edge", "app-server", "app-agent", "data", "ops"):
        args += ["--image", f"{role}=oci://example/{role}:v1@sha256:" + "a" * 64]
    subprocess.run([*args, "--output", str(output)], check=True, capture_output=True)
    spec = json.loads(output.read_text())["playground"]
    assert spec["accessControl"]["canRead"] == ["owner"]
    files = spec["startupFiles"]
    assert len(files) == 1
    assert files[0]["machines"] == ["ops-01"]
    assert "TEMPLATE=worker_bundle" in files[0]["content"]
    assert "TWO_KEY=true" in files[0]["content"]
