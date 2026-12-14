import os
import uuid

import psycopg
import pytest

from lab.identity import Store


@pytest.fixture
def store():
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL to a disposable PostgreSQL database")
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute("DROP SCHEMA IF EXISTS public CASCADE")
        conn.execute("CREATE SCHEMA public")
        conn.execute(open("schema.sql", encoding="utf-8").read())
    return Store(dsn, "test-pepper-with-enough-entropy-123")


def test_exact_key_revocation_and_rotation(store):
    payload = {
        "tenants": [{"tenant_id": "t1", "name": "Tenant"}],
        "principals": [{"principal_id": "p1", "display_name": "Ada", "kind": "human", "tenant_id": "t1"}],
        "credentials": [
            {"credential_id": "cred_a", "principal_id": "p1", "name": "support primary",
             "secret": "cil_a", "scopes": ["catalog:read", "exports:write"]},
            {"credential_id": "cred_b", "principal_id": "p1", "name": "support backup",
             "secret": "cil_b", "scopes": ["catalog:read"]},
        ],
    }
    store.bootstrap(payload, "bootstrap1")
    actor = store.authenticate("cil_a", "request1")
    assert actor["credential_id"] == "cred_a"
    status, result = store.business(actor, "export", "t1", 1000, "request1")
    assert status == 200 and result["event_id"]
    replacement = store.replacement("cred_a", "rotation1")
    assert store.authenticate(replacement["secret"], "request2")["credential_id"] == replacement["credential_id"]
    store.revoke("cred_a", "rotation2")
    assert store.authenticate("cil_a", "request3") is None
    assert store.authenticate("cil_b", "request4")["credential_id"] == "cred_b"
    events = store.history("cred_a")
    assert {e["event"] for e in events} >= {"key_issued", "tenant_export", "key_revoked"}
    with store.connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS n FROM exports")
        assert cur.fetchone()["n"] == 1
        with pytest.raises(psycopg.Error):
            cur.execute("DELETE FROM audit_events WHERE event_id=%s", (uuid.UUID(result["event_id"]),))


def test_revoked_human_key_can_still_be_replaced(store):
    store.bootstrap({"tenants": [{"tenant_id": "t1", "name": "Tenant"}],
                     "principals": [{"principal_id": "p1", "display_name": "Ada",
                                     "kind": "human", "tenant_id": "t1"}],
                     "credentials": [{"credential_id": "old", "principal_id": "p1",
                                      "name": "support", "secret": "cil_old",
                                      "scopes": ["exports:write"]}]}, "bootstrap1")
    store.revoke("old", "revocation1")
    replacement = store.replacement("old", "repair1")
    assert store.authenticate(replacement["secret"], "request1")["credential_id"] == replacement["credential_id"]
    assert store.authenticate("cil_old", "request2") is None


def test_deleted_service_key_can_be_replaced_from_tombstone(store):
    payload = {"tenants": [{"tenant_id": "t1", "name": "Tenant"}],
               "principals": [{"principal_id": "svc1", "display_name": "export worker",
                               "kind": "service", "tenant_id": "t1"}],
               "credentials": [{"credential_id": "old", "principal_id": "svc1",
                                "name": "primary", "secret": "cil_old", "scopes": ["exports:write"]}]}
    store.bootstrap(payload, "bootstrap1")
    store.revoke("old", "mistake1", "key_deleted")
    assert store.authenticate("cil_old", "request1") is None
    replacement = store.replacement("old", "repair1")
    assert store.authenticate(replacement["secret"], "request2")["credential_id"] == replacement["credential_id"]
    assert store.roster("old")[0]["state"] == "revoked"


def test_replacing_bootstrap_starts_a_clean_world(store):
    first = {"tenants": [{"tenant_id": "t1", "name": "Tenant"}],
             "principals": [{"principal_id": "p1", "display_name": "Ada",
                             "kind": "human", "tenant_id": "t1"}],
             "credentials": [{"credential_id": "old", "principal_id": "p1",
                              "name": "support", "secret": "cil_old", "scopes": ["exports:write"]}]}
    store.bootstrap(first, "bootstrap1")
    actor = store.authenticate("cil_old", "request1")
    store.business(actor, "export", "t1", 1000, "request1")
    with pytest.raises(ValueError):
        store.bootstrap(first, "bootstrap2")  # An ordinary bootstrap never overwrites a world.
    second = {"replace": True,
              "tenants": [{"tenant_id": "t2", "name": "Other"}],
              "principals": [{"principal_id": "p2", "display_name": "Bo",
                              "kind": "service", "tenant_id": "t2"}],
              "credentials": [{"credential_id": "new", "principal_id": "p2",
                               "name": "primary", "secret": "cil_new", "scopes": ["catalog:read"]}]}
    assert store.bootstrap(second, "bootstrap3") == {"principals": 1, "credentials": 1}
    assert store.authenticate("cil_old", "request2") is None
    assert store.authenticate("cil_new", "request3")["credential_id"] == "new"
    with store.connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS n FROM exports")
        assert cur.fetchone()["n"] == 0
        cur.execute("SELECT count(*) AS n FROM audit_events WHERE credential_id='old'")
        assert cur.fetchone()["n"] == 0
        cur.execute("SELECT event_id FROM audit_events LIMIT 1")
        event_id = cur.fetchone()["event_id"]
        with pytest.raises(psycopg.Error):
            cur.execute("DELETE FROM audit_events WHERE event_id=%s", (event_id,))
