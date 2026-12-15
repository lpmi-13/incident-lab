import re
from pathlib import Path

from lab.auth import new_key


EDGE = Path("rootfs/edge/etc/nginx")


def key_hint(authorization):
    """Apply the gateway's key_hint map the way Nginx does (the pattern is plain PCRE)."""
    config = (EDGE / "conf.d/incident-log.conf").read_text()
    block = re.search(r"map \$http_authorization \$lab_key_hint \{(.*?)\n\}", config, re.S).group(1)
    pattern, template = re.search(r'"~(.+?)" "(.+?)";', block).groups()
    match = re.search(pattern, authorization)
    if match:
        return re.sub(r"\$(\d)", lambda m: match.group(int(m.group(1))), template)
    return "-" if authorization == "" else "unrecognized"


def test_gateway_logs_a_redacted_key_never_the_key():
    for env, prefix in (("prod", "nw_live_"), ("test", "nw_test_")):
        key = new_key(env)
        hint = key_hint("Bearer " + key)
        assert hint == prefix + "..." + key[-4:]
        assert key[len(prefix):-4] not in hint
    assert key_hint("") == "-"
    assert key_hint("Bearer cil_legacy") == "unrecognized"
    assert key_hint("Basic dXNlcjpwYXNz") == "unrecognized"


def test_gateway_forwards_identity_but_never_the_key():
    site = (EDGE / "sites-available/incident-lab").read_text()
    api = re.search(r"location /v1/ \{(.*?)\n    \}", site, re.S).group(1)
    assert "auth_request /_verify;" in api
    assert 'proxy_set_header Authorization "";' in api
    for header in ("X-Principal-ID", "X-Tenant-ID", "X-Scopes", "X-Env"):
        assert "proxy_set_header " + header in api
    assert "credential" not in site.lower() and "key_id" not in site.lower()
    log = (EDGE / "conf.d/incident-log.conf").read_text()
    assert '"key_hint":"$lab_key_hint"' in log and "$http_authorization\"" not in log.split("log_format")[1]


def port_map(name):
    config = (EDGE / "conf.d/incident-log.conf").read_text()
    block = re.search(r"map \$server_port \$" + name + r" \{(.*?)\n\}", config, re.S).group(1)
    return dict(re.findall(r"(\S+) (\S+);", block))


def test_each_listener_is_one_environment_end_to_end():
    # Port 80 is production and port 8080 is test, for the key check, the upstream and the log.
    assert port_map("lab_env") == {"8080": "test", "default": "prod"}
    assert port_map("lab_business") == {"8080": "business_test", "default": "business_prod"}
    config = (EDGE / "conf.d/incident-log.conf").read_text()
    assert re.search(r"upstream business_prod \{\s*server app-01:30080;", config)
    assert re.search(r"upstream business_test \{\s*server app-01:30082;", config)
    assert '"env":"$lab_env"' in config
    site = (EDGE / "sites-available/incident-lab").read_text()
    assert "listen 80;" in site and "listen 8080;" in site
    assert "proxy_set_header X-Gateway-Env $lab_env;" in site
    assert "proxy_set_header X-Env $lab_env;" in site
    assert "proxy_pass http://$lab_business;" in site
    diagnostics = re.search(r"location /diagnostics/ \{(.*?)\n    \}", site, re.S).group(1)
    assert "if ($lab_env = test)" in diagnostics and "return 404" in diagnostics
