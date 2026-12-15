"""The workloads outside Kubernetes: the daemon on edge-01 and the CI pipeline in Forgejo."""

import base64
import hashlib
import json
import os
import re
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import pytest

from lab import ci, sync_daemon
from lab.controller import call
from lab.diagnostics import Handler as DiagnosticsHandler, bound_key
from tests.helpers import serve


KEY = "nw_live_" + "K" * 32
TEST_KEY = "nw_test_" + "T" * 32


@pytest.fixture
def agent(tmp_path):
    DiagnosticsHandler.directory = tmp_path / "diagnostics"
    DiagnosticsHandler.admin_token = "private-test-token"
    DiagnosticsHandler.binding_dir = tmp_path / "etc"
    restarts = tmp_path / "restarts"
    # Each "restart" appends the unit's name, as systemctl would restart it.
    DiagnosticsHandler.restart = ("sh", "-c", f'echo "$0" >>{restarts}')
    server, url = serve(DiagnosticsHandler)
    yield url, tmp_path / "etc" / "partner-sync", restarts
    server.shutdown()


def test_the_agent_writes_each_environment_file_and_restarts_its_unit(agent):
    url, folder, restarts = agent
    data = {"prod": {"api_key": KEY, "tenant_id": "tenant_0123abcd"},
            "test": {"api_key": TEST_KEY, "tenant_id": "tenant_0123abcd"}}
    status, result, _ = call(url, "/internal/bindings/partner-sync", method="PUT",
                             token="private-test-token", data=data)
    assert status == 200 and result == {"service": "partner-sync", "envs": ["prod", "test"]}
    prod = (folder / "prod.env").read_text()
    assert "API_KEY=" + KEY in prod and "API_URL=http://127.0.0.1\n" in prod
    assert "API_URL=http://127.0.0.1:8080\n" in (folder / "test.env").read_text()
    assert os.stat(folder / "prod.env").st_mode & 0o777 == 0o600
    assert restarts.read_text().split() == ["partner-sync@prod", "partner-sync@test"]
    # The controller learns which key a file holds by its hash only.
    status, result, _ = call(url, "/internal/bindings/partner-sync/prod", token="private-test-token")
    assert status == 200 and result == {"key_sha256": hashlib.sha256(KEY.encode()).hexdigest()}
    assert KEY not in json.dumps(result)
    # A learner's edit is what the hash then reports.
    (folder / "prod.env").write_text(prod.replace(KEY, "nw_live_" + "N" * 32))
    assert call(url, "/internal/bindings/partner-sync/prod", token="private-test-token")[1]["key_sha256"] == \
        hashlib.sha256(("nw_live_" + "N" * 32).encode()).hexdigest()


@pytest.mark.parametrize("path,method,data", [
    ("/internal/bindings/partner-sync", "PUT", {"prod": {"api_key": KEY, "tenant_id": "tenant_0123abcd"}}),
    ("/internal/bindings/partner-sync/prod", "GET", None),
])
def test_the_agent_needs_the_admin_token(agent, path, method, data):
    url, _, _ = agent
    assert call(url, path, method=method, data=data, token="wrong")[0] == 403


@pytest.mark.parametrize("data", [
    {"staging": {"api_key": KEY, "tenant_id": "tenant_0123abcd"}},
    {"prod": {"api_key": "nw_live_short", "tenant_id": "tenant_0123abcd"}},
    {"prod": {"api_key": KEY + "\nEXTRA=1", "tenant_id": "tenant_0123abcd"}},
    {"prod": {"api_key": KEY, "tenant_id": "tenant_0123abcd\nAPI_URL=http://elsewhere"}},
    {},
])
def test_the_agent_refuses_anything_but_a_key_and_tenant(agent, data):
    url, folder, _ = agent
    assert call(url, "/internal/bindings/partner-sync", method="PUT", token="private-test-token",
                data=data)[0] == 400
    assert not folder.exists()


def test_only_known_daemons_have_bindings(agent):
    url, _, _ = agent
    assert call(url, "/internal/bindings/sshd/prod", token="private-test-token")[0] == 404


def test_bound_key_reads_plain_and_quoted_values(tmp_path):
    path = tmp_path / "prod.env"
    path.write_text(f"# comment\nAPI_URL=http://127.0.0.1\nAPI_KEY='{KEY}'\n")
    assert bound_key(path) == KEY
    assert bound_key(tmp_path / "missing.env") is None


@pytest.mark.parametrize("status,outcome,journal", [
    (200, "success", "catalog synced"),
    (401, "failed", "sync failed: the API rejected the key (HTTP 401)"),
    (503, "failed", "sync failed: the API call failed (HTTP 503)"),
])
def test_the_daemon_reports_each_sync_to_the_index_and_the_journal(status, outcome, journal):
    seen = []

    class Gateway(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            seen.append((self.path, self.headers["Authorization"]))
            self.send_response(status)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

    server, url = serve(Gateway)
    try:
        record, line = sync_daemon.sync_once(url, KEY, "prod")
    finally:
        server.shutdown()
    assert seen == [("/v1/catalog", "Bearer " + KEY)]
    assert record["stream"] == "client" and record["service"] == "partner-sync" and record["env"] == "prod"
    assert record["outcome"] == outcome and record.get("status", 200) == status
    assert line == journal and KEY not in json.dumps(record) + line


def test_each_workflow_uses_its_own_secret_and_says_when_the_key_is_rejected():
    for env in ("prod", "test"):
        text = ci.workflow(env)
        assert "${{ secrets." + ci.SECRET_NAME[env] + " }}" in text
        assert ci.SECRET_NAME["test" if env == "prod" else "prod"] not in text
        assert "API_URL: " + ci.GATEWAY[env] + "\n" in text
        assert "runs-on: edge" in text and "uses:" not in text  # Host mode, no downloads.
        assert "cron: '* * * * *'" in text and "workflow_dispatch:" in text
        # Only a dispatched run with debug on prints the key, and only base64-encoded.
        debug = text.split("- name: " + ci.DEBUG_STEP, 1)[1].split("- name:", 1)[0]
        assert "if: ${{ inputs.debug == 'true' }}" in debug and "base64 -w0" in debug
        assert "echo \"The API rejected the key (HTTP $code).\"; exit 1" in text
    assert ci.REJECTED.search("The API rejected the key (HTTP 403).")
    assert not ci.REJECTED.search("The API call failed (HTTP 503).")
    assert ci.username("Quinn Okafor") == "quinn.okafor"


class FakeForgejo(BaseHTTPRequestHandler):
    requests = []
    users = {"lab-admin"}
    repo_exists = True

    def log_message(self, *args):
        pass

    def handle_any(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length)) if length else None
        FakeForgejo.requests.append((self.command, self.path, self.headers.get("X-WEBAUTH-USER"), body))
        status, reply = 200, {}
        if self.command == "GET" and self.path.startswith("/api/v1/users/"):
            status = 200 if self.path.rsplit("/", 1)[1] in FakeForgejo.users else 404
        elif self.command == "POST" and self.path == "/api/v1/admin/users":
            FakeForgejo.users.add(body["username"])
            status = 201
        elif self.command == "GET" and self.path == "/api/v1/orgs/platform":
            status = 404
        elif self.command == "DELETE":
            status = 204 if FakeForgejo.repo_exists else 404
        elif self.path.endswith("/actions/runs?limit=50"):
            reply = {"workflow_runs": [
                {"id": 9, "index_in_repo": 2, "workflow_id": "reconcile-test.yml", "status": "success",
                 "trigger_event": "schedule", "trigger_user": {"login": "forgejo-actions"},
                 "started": "2026-12-15T10:00:00Z", "stopped": "2026-12-15T10:00:01Z"},
                {"id": 8, "index_in_repo": 1, "workflow_id": "reconcile-prod.yml", "status": "failure",
                 "trigger_event": "workflow_dispatch", "trigger_user": {"login": "quinn.okafor"},
                 "started": "2026-12-15T09:59:00Z", "stopped": "2026-12-15T09:59:01Z"}]}
        elif self.path.endswith("/jobs/0"):
            self.send_response(307)
            self.send_header("Location", "http://ops-01:8080/ci/platform/billing-jobs/actions/runs/1/jobs/0/attempt/2")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        elif self.path.endswith("/logs"):
            raw = b"API key fingerprint: abc\n"
            self.send_response(200)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        elif self.command in ("POST", "PUT"):
            status = 201
        raw = json.dumps(reply).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    do_GET = do_POST = do_PUT = do_DELETE = handle_any


@pytest.fixture
def forgejo():
    FakeForgejo.requests, FakeForgejo.users = [], {"lab-admin"}
    server, url = serve(FakeForgejo)
    yield ci.Forgejo(url)
    server.shutdown()


def test_a_reset_recreates_the_repository_with_both_secrets(forgejo):
    forgejo.reset({"prod": KEY, "test": TEST_KEY}, colleagues=["Quinn Okafor"])
    calls = [(method, path, user) for method, path, user, _ in FakeForgejo.requests]
    # Every call is the site admin's, signed in by the header Forgejo trusts from loopback.
    assert {user for _, _, user in calls} == {"lab-admin"}
    assert {"oncall", "quinn.okafor"} <= FakeForgejo.users
    paths = [f"{method} {path}" for method, path, _ in calls]
    assert paths.index("DELETE /api/v1/repos/platform/billing-jobs") < \
        paths.index("POST /api/v1/orgs/platform/repos")
    files = next(body for method, path, _, body in FakeForgejo.requests if path.endswith("/contents"))
    names = {item["path"] for item in files["files"]}
    assert names == {"README.md", ".forgejo/workflows/reconcile-prod.yml", ".forgejo/workflows/reconcile-test.yml"}
    workflow = next(item for item in files["files"] if item["path"].endswith("reconcile-prod.yml"))
    assert base64.b64decode(workflow["content"]).decode() == ci.workflow("prod")
    secrets = {path.rsplit("/", 1)[1]: body["data"] for method, path, _, body in FakeForgejo.requests
               if "/actions/secrets/" in path}
    assert secrets == {"PROD_API_KEY": KEY, "TEST_API_KEY": TEST_KEY}
    collaborators = {path.rsplit("/", 1)[1]: body["permission"] for method, path, _, body in FakeForgejo.requests
                     if "/collaborators/" in path}
    assert collaborators == {"oncall": "admin", "quinn.okafor": "write"}
    # A key travels only in the secret calls.
    assert all(KEY not in json.dumps(body) for method, path, _, body in FakeForgejo.requests
               if "/actions/secrets/" not in path)


def test_dispatch_runs_and_logs(forgejo):
    forgejo.dispatch("prod", "quinn.okafor", debug=True)
    method, path, user, body = FakeForgejo.requests[-1]
    assert path.endswith("/actions/workflows/reconcile-prod.yml/dispatches") and user == "quinn.okafor"
    assert body == {"ref": "main", "inputs": {"debug": "true"}}
    assert [(r["number"], r["env"], r["by"]) for r in forgejo.runs()] == [(2, "test", "forgejo-actions"),
                                                                       (1, "prod", "quinn.okafor")]
    assert [r["number"] for r in forgejo.runs("prod")] == [1]
    assert forgejo.latest_attempt(1) == 2
    path, text = forgejo.log(1, anonymous=True)
    assert path == "/platform/billing-jobs/actions/runs/1/jobs/0/attempt/2/logs" and "fingerprint" in text
    # The attacker's download is anonymous: no sign-in header.
    assert FakeForgejo.requests[-1][2] is None


def test_browsers_are_the_on_call_engineer_and_only_loopback_is_trusted():
    room = Path("rootfs/ops/etc/nginx/sites-available/incident-room").read_text()
    block = re.search(r"location /ci/ \{(.*?)\n    \}", room, re.S).group(1)
    assert "proxy_pass http://127.0.0.1:3000/;" in block
    assert "proxy_set_header X-WEBAUTH-USER oncall;" in block  # Replaces any header a client sends.
    assert "proxy_redirect http://ops-01:8080/ci/ /ci/;" in block
    app = Path("rootfs/ops/etc/forgejo/app.ini").read_text()
    assert "REVERSE_PROXY_TRUSTED_PROXIES = 127.0.0.0/8,::1/128" in app
    assert "ENABLE_REVERSE_PROXY_AUTHENTICATION = true" in app
    assert "ENABLE_REVERSE_PROXY_AUTO_REGISTRATION = false" in app
    assert "ROOT_URL = http://ops-01:8080/ci/" in app and "REQUIRE_SIGNIN_VIEW = false" in app
    # The runner on edge-01 reaches Forgejo directly, without the header.
    assert "HTTP_ADDR = 0.0.0.0" in app and "HTTP_PORT = 3000" in app
    runner = Path("rootfs/edge/etc/systemd/system/forgejo-runner.service").read_text()
    assert "--instance http://ops-01:3000" in runner and "User=ci-runner" in runner
    assert 'labels: ["edge:host"]' in Path("rootfs/edge/etc/forgejo-runner/config.yml").read_text()


def test_every_working_directory_exists_before_its_unit_starts():
    # systemd enters WorkingDirectory before the first Exec line, ExecStartPre included, so the
    # unit's StateDirectory or the image must create it. v8's Forgejo failed with 200/CHDIR.
    dockerfile = Path("rootfs/Dockerfile").read_text()
    units = list(Path("rootfs").glob("*/etc/systemd/system/*.service"))
    assert units
    for unit in units:
        text = unit.read_text()
        found = re.search(r"^WorkingDirectory=(.+)$", text, re.M)
        if not found or found.group(1).startswith("-"):
            continue
        path = found.group(1).strip()
        state = {"/var/lib/" + name for line in re.findall(r"^StateDirectory=(.+)$", text, re.M)
                 for name in line.split()}
        home = re.search(r"--home-dir " + re.escape(path) + r" --create-home", dockerfile)
        assert path in state or home, f"{unit}: nothing creates {path}"


def test_the_daemon_unit_reads_its_key_file_at_start():
    unit = Path("rootfs/edge/etc/systemd/system/partner-sync@.service").read_text()
    assert "EnvironmentFile=/etc/partner-sync/%i.env" in unit
    assert "StandardOutput=append:/var/log/incident-lab/partner-sync-%i.jsonl" in unit
    assert "StandardError=journal" in unit and "User=partner-sync" in unit
    forwarder = Path("rootfs/edge/etc/systemd/system/incident-log-forwarder.service").read_text()
    assert "/var/log/incident-lab/partner-sync-*.jsonl" in forwarder
