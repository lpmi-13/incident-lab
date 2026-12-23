"""The Kubernetes service client sends nothing, and logs nothing, until its Secret holds a key."""

import json
import os
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import pytest

from lab.client import route, work_once
from tests.helpers import serve


ROOT = Path(__file__).resolve().parents[1]


class Recorder(BaseHTTPRequestHandler):
    """A stand-in gateway that records every request and answers with `status`."""
    requests = []
    status = 200

    def handle_request(self):
        length = int(self.headers.get("Content-Length") or 0)
        Recorder.requests.append({"method": self.command, "path": self.path,
                                  "auth": self.headers.get("Authorization"),
                                  "body": self.rfile.read(length)})
        self.send_response(Recorder.status)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    do_GET = do_POST = handle_request

    def log_message(self, *_args):
        pass


@pytest.fixture
def gateway_url():
    Recorder.requests, Recorder.status = [], 200
    server, url = serve(Recorder)
    yield url
    server.shutdown()


def bind(directory, key, tenant="tenant_a"):
    """Write a binding the way the kubelet does: every file at once, key last."""
    directory.mkdir(parents=True, exist_ok=True)
    for name, value in (("tenant_id", tenant), ("api_key", key)):
        temporary = directory / ("." + name)
        temporary.write_text(value)
        os.replace(temporary, directory / name)


def test_no_bound_key_sends_nothing(tmp_path, gateway_url):
    # The build's Secret has no key at all: neither the mount nor a tenant alone is a reason to call.
    empty = tmp_path / "binding"
    empty.mkdir()
    assert work_once("export", gateway_url, empty) is None
    (empty / "tenant_id").write_text("tenant_a")
    assert work_once("export", gateway_url, empty) is None
    assert Recorder.requests == []


def test_a_bound_key_is_sent(tmp_path, gateway_url):
    bind(tmp_path / "binding", "nw_live_" + "a" * 32)
    record = work_once("export", gateway_url, tmp_path / "binding")
    assert record["outcome"] == "success" and record["service"] == "export"
    [sent] = Recorder.requests
    assert sent["method"] == "POST" and sent["path"] == "/v1/exports"
    assert sent["auth"] == "Bearer nw_live_" + "a" * 32
    assert json.loads(sent["body"])["tenant_id"] == "tenant_a"
    assert "nw_live_" not in json.dumps(record)  # The client line never carries the key.


def test_exports_and_credits_are_occasional_but_the_client_keeps_calling(tmp_path, gateway_url):
    for service, path in (("export", "/v1/exports"), ("invoice", "/v1/credits")):
        assert [route(service, tick)[0] for tick in range(6)] == [path, *["/v1/catalog"] * 4, path]
    assert {route("checkout", tick) for tick in range(6)} == {("/v1/orders", "POST")}
    bind(tmp_path / "binding", "nw_live_" + "a" * 32)
    record = work_once("export", gateway_url, tmp_path / "binding", tick=1)
    assert record["message"] == "export: GET /v1/catalog succeeded"
    assert (Recorder.requests[0]["method"], Recorder.requests[0]["path"]) == ("GET", "/v1/catalog")


def test_an_empty_key_is_still_sent_and_its_rejection_logged(tmp_path, gateway_url):
    # A learner who patches the Secret with an empty or wrong key cuts the client off; that must
    # show as rejected work, which is what the outage watch reads, not as silence.
    bind(tmp_path / "binding", "")
    Recorder.status = 401
    record = work_once("catalog", gateway_url, tmp_path / "binding")
    assert record == {**record, "outcome": "failed", "status": 401}
    assert len(Recorder.requests) == 1


def test_the_client_is_silent_until_its_key_arrives(tmp_path, gateway_url):
    binding = tmp_path / "binding"
    binding.mkdir()
    process = subprocess.Popen([sys.executable, "-m", "lab.client"], cwd=ROOT,
                               env={**os.environ, "PYTHONPATH": str(ROOT), "SERVICE_NAME": "catalog",
                                    "API_URL": gateway_url, "BINDING_DIR": str(binding)},
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        time.sleep(2.5)
        assert process.poll() is None, process.stderr.read()
        assert Recorder.requests == []
        bind(binding, "nw_test_" + "b" * 32)
        deadline = time.monotonic() + 5
        while not Recorder.requests and time.monotonic() < deadline:
            time.sleep(0.1)
        assert Recorder.requests, "the client did not pick up its key"
        assert Recorder.requests[0]["auth"] == "Bearer nw_test_" + "b" * 32
    finally:
        process.terminate()
        output, _ = process.communicate(timeout=5)
    lines = [json.loads(line) for line in output.splitlines()]
    # Nothing was printed while it waited: every line is real work with the bound key.
    assert lines and all(line["outcome"] == "success" for line in lines)
