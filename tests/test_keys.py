import base64
import subprocess

import pytest

from lab import keys


def test_interrupted_service_rotation_keeps_secret_out_of_error(monkeypatch, capsys):
    old = {"credential_id": "cred_old", "principal_id": "svc_export_abcdef", "kind": "service",
           "state": "active"}
    replacement = {"credential_id": "cred_new", "key": "nw_live_SyntheticNewKeyValue0000000000aZ"}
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
    assert replacement["key"] not in error
    assert base64.b64encode(replacement["key"].encode()).decode() not in error
    assert "old key remains active" in error
    assert all(not path.endswith("/revoke") for _, path in calls)


def test_unusable_human_replacement_keeps_old_key_active(monkeypatch, capsys):
    old = {"credential_id": "cred_old", "principal_id": "user_1", "kind": "human",
           "state": "active"}
    replacement = {"credential_id": "cred_new", "key": "nw_live_SyntheticNewKeyValue0000000000aZ"}
    calls = []

    def fake_api(method, path, data=None):
        calls.append((method, path))
        return old if path == "/v1/keys/cred_old" else replacement

    def fail_verify(_old, _replacement):
        raise RuntimeError("unusable")

    monkeypatch.setattr(keys, "api", fake_api)
    monkeypatch.setattr(keys, "verify_human_replacement", fail_verify)
    with pytest.raises(SystemExit):
        keys.main(["rotate", "cred_old"])
    assert all(not path.endswith("/revoke") for _, path in calls)
    assert "old key remains active" in capsys.readouterr().err


@pytest.mark.parametrize("env", ["prod", "test"])
def test_service_rotation_patches_only_the_api_key(monkeypatch, env):
    old = {"credential_id": "cred_old", "principal_id": "svc_export_abcdef", "kind": "service",
           "state": "active", "env": env}
    replacement = {"credential_id": "cred_new", "key": "nw_live_SyntheticNewKeyValue0000000000aZ"}
    commands = []
    monkeypatch.setattr(keys.subprocess, "run", lambda command, **_: commands.append(command))
    monkeypatch.setattr(keys, "whoami", lambda key: "svc_export_abcdef" if key == replacement["key"] else None)
    keys.rotate_service(old, replacement)
    patch = commands[0][commands[0].index("-p") + 1]
    # The binding is patched and restarted in the key's own environment namespace.
    assert commands[0][:6] == ["kubectl", "-n", env, "patch", "secret", "export-key"]
    assert all(command[:3] == ["kubectl", "-n", env] for command in commands)
    assert patch == '{"data": {"api_key": "' + base64.b64encode(replacement["key"].encode()).decode() + '"}}'
    monkeypatch.setattr(keys, "whoami", lambda key: "someone_else")
    with pytest.raises(RuntimeError):
        keys.rotate_service(old, replacement)


def test_each_key_is_checked_at_its_own_environment_gateway(monkeypatch):
    monkeypatch.delenv("KEYS_EDGE_URL", raising=False)
    monkeypatch.delenv("KEYS_TEST_EDGE_URL", raising=False)
    assert keys.gateway_for("nw_live_" + "a" * 32) == "http://edge-01"
    assert keys.gateway_for("nw_test_" + "a" * 32) == "http://edge-01:8080"
