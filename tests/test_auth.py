import hashlib
import json
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import psycopg
import pytest

from lab.auth import Handler, Store, key_hash, new_key
from lab.controller import call, derive
from tests.helpers import database_url, dumps, reset_database, serve, world


LIVE = "nw_live_" + "A" * 28 + "7Hq2"
SPARE = "nw_live_" + "B" * 32
TEST_KEY = "nw_test_" + "C" * 32
LEARNER = ("learner", None)


@pytest.fixture
def store():
    dsn = database_url()
    reset_database(dsn)
    return Store(dsn)


def bootstrap(store, *credentials):
    store.bootstrap(world(*credentials), "bootstrap1")


def test_keys_are_stored_only_as_their_sha256(store):
    bootstrap(store, {"credential_id": "cred_a", "secret": LIVE},
              {"credential_id": "cred_b", "secret": SPARE})
    expected = hashlib.sha256(LIVE.encode()).hexdigest()
    assert key_hash(LIVE) == expected
    with store.connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT row_to_json(c)::text AS row FROM credentials c")
        rows = [r["row"] for r in cur.fetchall()]
        cur.execute("SELECT row_to_json(e)::text AS row FROM key_events e")
        rows += [r["row"] for r in cur.fetchall()]
    assert not any(LIVE in row or SPARE in row for row in rows)
    roster = store.roster()
    assert {r["key_hash"] for r in roster} == {expected, key_hash(SPARE)}
    assert LIVE not in dumps(roster)


def test_generated_and_seeded_keys_share_one_format():
    for key in (new_key("prod"), derive(b"s" * 32, "human0key0")):
        assert key.startswith("nw_live_") and len(key) == 40 and key[8:].isalnum()
    assert new_key("test").startswith("nw_test_")
    assert derive(b"s" * 32, "x") == derive(b"s" * 32, "x") != derive(b"s" * 32, "y")


def test_verify_reports_unkey_style_codes(store):
    bootstrap(store, {"credential_id": "cred_a", "secret": LIVE, "scopes": ["orders:write", "catalog:read"]},
              {"credential_id": "cred_old", "secret": SPARE, "state": "revoked"},
              {"credential_id": "cred_exp", "secret": "nw_live_" + "D" * 32,
               "expires_at": "2026-01-01T00:00:00+00:00"},
              {"credential_id": "cred_test", "secret": TEST_KEY})
    code, key_id, identity = store.verify(LIVE, "prod")
    assert (code, key_id) == ("VALID", "cred_a") and identity == {
        "principal_id": "p1", "tenant_id": "t1", "env": "prod", "scopes": ["catalog:read", "orders:write"]}
    assert store.verify("", "prod") == ("MISSING", None, None)
    assert store.verify("nw_live_" + "Z" * 32, "prod") == ("NOT_FOUND", None, None)
    # A rejected key that is on record is still named, so the gateway log can show who tried it.
    assert store.verify(SPARE, "prod") == ("REVOKED", "cred_old", None)
    assert store.verify("nw_live_" + "D" * 32, "prod") == ("EXPIRED", "cred_exp", None)
    # The production gateway rejects test keys, and the test gateway rejects production keys.
    assert store.verify(TEST_KEY, "prod") == ("WRONG_ENVIRONMENT", "cred_test", None)
    assert store.verify(LIVE, "test") == ("WRONG_ENVIRONMENT", "cred_a", None)
    assert store.verify(TEST_KEY, "test")[0] == "VALID"
    used = {r["credential_id"]: r["last_used_at"] for r in store.roster()}
    assert used["cred_a"] and used["cred_test"] and not used["cred_old"] and not used["cred_exp"]


def test_roll_with_grace_keeps_the_old_key_until_it_expires(store):
    bootstrap(store, {"credential_id": "cred_a", "secret": LIVE,
                      "scopes": ["catalog:read", "exports:write"]})
    rolled = store.roll("cred_a", "roll1", LEARNER, grace_seconds=3600)
    assert rolled["replaces_id"] == "cred_a" and rolled["key"].startswith("nw_live_")
    assert store.verify(LIVE, "prod")[0] == "VALID"  # Still inside its grace period.
    code, key_id, identity = store.verify(rolled["key"], "prod")
    assert (code, key_id) == ("VALID", rolled["credential_id"]) and identity["scopes"] == ["catalog:read", "exports:write"]
    new_row = store.roster(rolled["credential_id"])[0]
    assert new_row["name"] == "laptop" and new_row["env"] == "prod" and new_row["replaces_id"] == "cred_a"
    assert new_row["expires_at"] is None and new_row["key_hash"] == key_hash(rolled["key"])
    # A second roll with no grace ends the old key's grace at once.
    store.roll("cred_a", "roll2", LEARNER, grace_seconds=0)
    assert store.verify(LIVE, "prod") == ("EXPIRED", "cred_a", None)
    assert store.roster("cred_a")[0]["state"] == "active"  # Expired by its grace, not revoked.


def test_roll_without_grace_leaves_the_old_key_active(store):
    bootstrap(store, {"credential_id": "cred_a", "secret": LIVE})
    store.roll("cred_a", "roll1", LEARNER)
    row = store.roster("cred_a")[0]
    assert row["expires_at"] is None and store.verify(LIVE, "prod")[0] == "VALID"
    for bad in (-1, 86401, "60", True, 1.5):
        with pytest.raises(ValueError):
            store.roll("cred_a", "roll2", LEARNER, grace_seconds=bad)
    with pytest.raises(KeyError):
        store.roll("cred_missing", "roll3", LEARNER)


def test_revoked_key_can_be_rolled_to_repair_it(store):
    bootstrap(store, {"credential_id": "cred_a", "secret": LIVE})
    store.revoke("cred_a", "revoke1", LEARNER)
    with pytest.raises(KeyError):
        store.revoke("cred_a", "revoke2", LEARNER)
    rolled = store.roll("cred_a", "repair1", LEARNER, grace_seconds=600)
    assert store.verify(rolled["key"], "prod")[0] == "VALID"
    assert store.verify(LIVE, "prod") == ("REVOKED", "cred_a", None)
    assert store.roster("cred_a")[0]["expires_at"] is None  # Grace never revives a revoked key.


def test_every_key_change_records_its_actor(store):
    bootstrap(store, {"credential_id": "cred_a", "secret": LIVE})
    store.grant("cred_a", "credits:write", "grant1", ("engineer", "Reese Chen"))
    store.grant("cred_a", "credits:write", "grant2", ("engineer", "Reese Chen"))
    rolled = store.roll("cred_a", "roll1", LEARNER, grace_seconds=30)
    store.revoke("cred_a", "revoke1", LEARNER)
    events = [(e["event"], e["actor_kind"], e["actor_name"]) for e in store.events("cred_a")]
    assert events == [("key_created", "system", None),
                      ("scope_granted", "engineer", "Reese Chen"),
                      ("scope_confirmed", "engineer", "Reese Chen"),
                      ("key_rolled", "learner", None),
                      ("key_revoked", "learner", None)]
    assert store.events(rolled["credential_id"])[0]["details"] == {"replaces_id": "cred_a"}
    with store.connect() as conn, conn.cursor() as cur:
        with pytest.raises(psycopg.Error):
            cur.execute("UPDATE key_events SET actor_kind='system'")


def test_bootstrap_replaces_the_world_only_when_asked(store):
    bootstrap(store, {"credential_id": "cred_a", "secret": LIVE})
    with pytest.raises(ValueError):
        bootstrap(store, {"credential_id": "cred_b", "secret": SPARE})
    with pytest.raises(ValueError):
        store.bootstrap({**world({"credential_id": "cred_b", "secret": SPARE, "env": "test"}),
                         "replace": True}, "bootstrap2")
    store.bootstrap({**world({"credential_id": "cred_b", "secret": SPARE}), "replace": True}, "bootstrap3")
    assert store.verify(LIVE, "prod") == ("NOT_FOUND", None, None)
    assert [r["credential_id"] for r in store.roster()] == ["cred_b"]
    assert [e["event"] for e in store.events("cred_a")] == []


def test_http_contract_for_the_gateway_and_the_console():
    dsn = database_url()
    reset_database(dsn)
    Handler.store = Store(dsn)
    Handler.admin_token = "private-test-token"
    server, url = serve(Handler)
    token = "private-test-token"
    try:
        assert call(url, "/internal/bootstrap", method="POST", data=world(
            {"credential_id": "cred_a", "secret": LIVE}))[0] == 403
        assert call(url, "/internal/bootstrap", method="POST", token=token, data=world(
            {"credential_id": "cred_a", "secret": LIVE}))[0] == 200
        assert call(url, "/v1/verify", secret=LIVE)[0] == 400  # The gateway always names its environment.
        request = Request(url + "/v1/verify", headers={"Authorization": "Bearer " + LIVE,
                                                       "X-Gateway-Env": "prod"})
        with urlopen(request) as response:
            assert response.headers["X-Auth-Result"] == "VALID"
            assert response.headers["X-Principal-ID"] == "p1" and response.headers["X-Tenant-ID"] == "t1"
            assert response.headers["X-Scopes"] == "catalog:read"
            # The key's ID is for the gateway's log; the key itself is never sent back.
            assert response.headers["X-Key-ID"] == "cred_a"
            assert LIVE not in json.dumps(dict(response.headers)) + response.read().decode()
        request = Request(url + "/v1/verify", headers={"Authorization": "Bearer " + SPARE,
                                                       "X-Gateway-Env": "prod"})
        with pytest.raises(HTTPError) as error:
            urlopen(request)
        assert error.value.code == 401 and error.value.headers["X-Auth-Result"] == "NOT_FOUND"
        assert error.value.headers["X-Key-ID"] == "-"

        assert call(url, "/v1/keys")[0] == 403
        assert [k["credential_id"] for k in call(url, "/v1/keys", token=token)[1]["keys"]] == ["cred_a"]
        assert call(url, "/v1/keys/cred_missing", token=token)[0] == 404
        # Changes need an actor, and an engineer needs a name.
        assert call(url, "/v1/keys/cred_a/roll", method="POST", token=token, data={})[0] == 400
        assert call(url, "/v1/keys/cred_a/roll", method="POST", token=token, data={},
                    actor=("engineer", None))[0] == 400
        status, rolled, _ = call(url, "/v1/keys/cred_a/roll", method="POST", token=token,
                                 data={"grace_seconds": 120}, actor=LEARNER)
        assert status == 200 and rolled["key"].startswith("nw_live_") and rolled["old_expires_at"]
        shown = call(url, "/v1/keys/" + rolled["credential_id"], token=token)[1]
        assert rolled["key"] not in dumps(shown) and shown["key_hash"] == key_hash(rolled["key"])
        assert call(url, "/v1/keys/cred_a/revoke", method="POST", token=token, actor=LEARNER)[0] == 200
        events = call(url, "/v1/keys/cred_a/events", token=token)[1]["events"]
        assert [e["actor_kind"] for e in events] == ["system", "learner", "learner"]
        # Every learner action across keys: the roll, the replacement it created, the revocation.
        learner = call(url, "/v1/events?actor_kind=learner", token=token)[1]["events"]
        assert sorted((e["credential_id"], e["event"]) for e in learner) == sorted([
            ("cred_a", "key_rolled"), (rolled["credential_id"], "key_created"), ("cred_a", "key_revoked")])
        assert call(url, "/v1/events?actor_kind=attacker", token=token)[0] == 400
        assert call(url, "/v1/events?actor_kind=learner")[0] == 403
    finally:
        server.shutdown()
