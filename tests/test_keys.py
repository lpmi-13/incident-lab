import base64
import subprocess

import pytest

from lab import keys


def test_interrupted_service_rotation_keeps_secret_out_of_error(monkeypatch, capsys):
    old = {"credential_id": "cred_old", "principal_id": "svc_export_abcdef", "kind": "service",
           "state": "active"}
    replacement = {"credential_id": "cred_new", "secret": "cil_synthetic_new_secret"}
    calls = []

    def fake_api(method, path, data=None):
        calls.append((method, path))
        return old if method == "GET" else replacement

    def fail_patch(command, **kwargs):
        raise subprocess.CalledProcessError(1, command)

    monkeypatch.setattr(keys, "api", fake_api)
    monkeypatch.setattr(keys.subprocess, "run", fail_patch)
    with pytest.raises(SystemExit):
        keys.main(["rotate", old["credential_id"]])
    error = capsys.readouterr().err
    assert replacement["secret"] not in error
    assert base64.b64encode(replacement["secret"].encode()).decode() not in error
    assert "old key remains active" in error
    assert all(not path.endswith("/revoke") for _, path in calls)


def test_unusable_human_replacement_keeps_old_key_active(monkeypatch, capsys):
    old = {"credential_id": "cred_old", "principal_id": "user_1", "kind": "human",
           "state": "active"}
    replacement = {"credential_id": "cred_new", "secret": "cil_synthetic_new_secret"}
    calls = []

    def fake_api(method, path, data=None):
        calls.append((method, path))
        return old if path == "/admin/keys/cred_old" else replacement

    def fail_verify(_replacement):
        raise RuntimeError("unusable")

    monkeypatch.setattr(keys, "api", fake_api)
    monkeypatch.setattr(keys, "verify_human_replacement", fail_verify)
    with pytest.raises(SystemExit):
        keys.main(["rotate", "cred_old"])
    assert all(not path.endswith("/revoke") for _, path in calls)
    assert "old key remains active" in capsys.readouterr().err
