import json
from urllib.request import Request, urlopen

import psycopg
import pytest

from lab.business import Handler, Store
from lab.controller import call
from tests.helpers import database_url, reset_database, serve


TENANTS = {"tenants": [{"tenant_id": "t1", "name": "North Quay"}, {"tenant_id": "t2", "name": "Elm Works"}]}


def as_gateway(url, path, *, principal="p1", tenant="t1", scopes="catalog:read", data=None):
    """Call the business API with the identity headers the gateway forwards."""
    headers = {"Content-Type": "application/json", "X-Request-ID": "request12345"}
    if principal:
        headers.update({"X-Principal-ID": principal, "X-Tenant-ID": tenant, "X-Scopes": scopes,
                        "X-Env": "prod"})
    body = json.dumps(data).encode() if data is not None else None
    request = Request(url + path, data=body, method="POST" if body else "GET", headers=headers)
    try:
        with urlopen(request) as response:
            return response.status, json.loads(response.read())
    except Exception as exc:  # urllib's HTTPError carries the status and body.
        return exc.code, json.loads(exc.read())


@pytest.fixture
def business():
    dsn = database_url()
    reset_database(dsn)
    Handler.store = Store(dsn)
    Handler.admin_token = "private-test-token"
    server, url = serve(Handler)
    assert call(url, "/internal/bootstrap", method="POST", data=TENANTS)[0] == 403
    assert call(url, "/internal/bootstrap", method="POST", token="private-test-token", data=TENANTS)[0] == 200
    yield url, dsn
    server.shutdown()


def test_acts_only_on_the_identity_the_gateway_forwards(business, capsys):
    url, dsn = business
    assert as_gateway(url, "/v1/catalog", principal=None) == (401, {"error": "unauthenticated"})
    assert as_gateway(url, "/v1/whoami")[1] == {"principal_id": "p1", "tenant_id": "t1", "env": "prod"}
    status, result = as_gateway(url, "/v1/exports", scopes="catalog:read,exports:write",
                                data={"tenant_id": "t1", "row_count": 50000})
    assert status == 200 and result["event_id"]
    # Scope and tenant still bind: no exports scope, and no other tenant without tenant:any.
    assert as_gateway(url, "/v1/exports", data={"tenant_id": "t1"})[0] == 403
    assert as_gateway(url, "/v1/orders", scopes="orders:write", data={"tenant_id": "t2"})[0] == 403
    assert as_gateway(url, "/v1/orders", scopes="orders:write,tenant:any", data={"tenant_id": "t2"})[0] == 200
    assert as_gateway(url, "/v1/catalog", tenant="t9")[0] == 404
    assert as_gateway(url, "/v1/catalog", data={"tenant_id": "t1"})[0] == 405
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    audit = [line for line in lines if line["stream"] == "platform-audit"]
    export = next(line for line in audit if line["event"] == "tenant_export" and line["outcome"] == "success")
    assert export["principal_id"] == "p1" and export["tenant_id"] == "t1" and export["row_count"] == 50000
    assert export["message"] == "p1 exported 50000 rows from t1"
    assert "p1 was denied an export from t1" in [line["message"] for line in audit]
    assert "p1 placed a $10.00 order for t2" in [line["message"] for line in audit]
    assert all("credential_id" not in line for line in lines)
    with psycopg.connect(dsn) as conn:
        assert conn.execute("SELECT count(*) FROM audit_events WHERE outcome='denied'").fetchone()[0] == 2
        with pytest.raises(psycopg.Error):
            conn.execute("DELETE FROM audit_events")


def test_replacing_bootstrap_clears_business_records(business):
    url, dsn = business
    as_gateway(url, "/v1/orders", scopes="orders:write", data={"tenant_id": "t1"})
    assert call(url, "/internal/bootstrap", method="POST", token="private-test-token", data=TENANTS)[0] == 400
    replaced = {"tenants": [{"tenant_id": "t3", "name": "Blue Finch"}], "replace": True}
    assert call(url, "/internal/bootstrap", method="POST", token="private-test-token", data=replaced)[0] == 200
    with psycopg.connect(dsn) as conn:
        assert conn.execute("SELECT count(*) FROM orders").fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM audit_events").fetchone()[0] == 0
        assert conn.execute("SELECT array_agg(tenant_id) FROM tenants").fetchone()[0] == ["t3"]
