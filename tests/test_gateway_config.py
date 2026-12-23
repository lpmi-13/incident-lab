import re
from pathlib import Path


EDGE = Path("rootfs/edge/etc/nginx")


def test_gateway_logs_the_key_id_never_the_key():
    config = (EDGE / "conf.d/incident-log.conf").read_text()
    log = config.split("log_format")[1]
    assert '"key_id":"$lab_key_id"' in log and '"auth_result":"$lab_auth_result"' in log
    # Nothing in the log configuration reads the key, not even to redact it.
    assert "http_authorization" not in config
    site = (EDGE / "sites-available/incident-lab").read_text()
    assert "auth_request_set $lab_key_id $upstream_http_x_key_id;" in site
    assert 'set $lab_key_id "-";' in site  # A request that carries no key to check.


def test_gateway_forwards_identity_but_never_the_key():
    site = (EDGE / "sites-available/incident-lab").read_text()
    api = re.search(r"location /v1/ \{(.*?)\n    \}", site, re.S).group(1)
    assert "auth_request /_verify;" in api
    assert 'proxy_set_header Authorization "";' in api
    for header in ("X-Principal-ID", "X-Tenant-ID", "X-Scopes", "X-Env"):
        assert "proxy_set_header " + header in api
    # The key's ID goes to the access log only.
    assert "key_id" not in "".join(re.findall(r"proxy_set_header .*", site)).lower()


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
    assert "diagnostics" not in site  # Nothing but the API is served.
