-- Two services share this database but not tables: the auth service owns principals, keys,
-- grants and key_events; the business API owns tenants, orders, exports, credits and
-- audit_events. No foreign key crosses between the two groups.

CREATE OR REPLACE FUNCTION prevent_audit_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is append only', TG_TABLE_NAME;
END $$;

-- Auth service -------------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS principals (
    principal_id text PRIMARY KEY,
    display_name text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('human', 'service')),
    tenant_id text NOT NULL
);

-- A key is stored only as the hex SHA-256 of its value, so whoever holds a key can find its
-- record with `printf '%s' "$KEY" | sha256sum`.
CREATE TABLE IF NOT EXISTS credentials (
    credential_id text PRIMARY KEY,
    principal_id text NOT NULL REFERENCES principals(principal_id),
    name text NOT NULL,
    env text NOT NULL DEFAULT 'prod' CHECK (env IN ('prod', 'test')),
    key_hash text NOT NULL UNIQUE CHECK (key_hash ~ '^[0-9a-f]{64}$'),
    created_at timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz,
    expires_at timestamptz,
    state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'revoked')),
    replaces_id text REFERENCES credentials(credential_id),
    revoked_at timestamptz
);

CREATE TABLE IF NOT EXISTS grants (
    credential_id text NOT NULL REFERENCES credentials(credential_id),
    scope text NOT NULL,
    PRIMARY KEY (credential_id, scope)
);

-- Key lifecycle history and who caused it: the system, a named engineer, or the learner.
CREATE TABLE IF NOT EXISTS key_events (
    event_id uuid PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    request_id text NOT NULL,
    credential_id text NOT NULL REFERENCES credentials(credential_id),
    principal_id text NOT NULL REFERENCES principals(principal_id),
    event text NOT NULL,
    actor_kind text NOT NULL CHECK (actor_kind IN ('system', 'engineer', 'learner')),
    actor_name text,
    details jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS key_events_credential_time ON key_events (credential_id, occurred_at);
DROP TRIGGER IF EXISTS key_events_immutable ON key_events;
CREATE TRIGGER key_events_immutable BEFORE UPDATE OR DELETE ON key_events
    FOR EACH ROW EXECUTE FUNCTION prevent_audit_mutation();

-- Business API -------------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS tenants (
    tenant_id text PRIMARY KEY,
    name text NOT NULL
);

-- Business records name the principal and tenant the gateway forwarded, never a key.
CREATE TABLE IF NOT EXISTS audit_events (
    event_id uuid PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    request_id text NOT NULL,
    principal_id text,
    tenant_id text,
    service text NOT NULL,
    event text NOT NULL,
    outcome text NOT NULL,
    details jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS audit_request ON audit_events (request_id);
DROP TRIGGER IF EXISTS audit_immutable ON audit_events;
CREATE TRIGGER audit_immutable BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION prevent_audit_mutation();

CREATE TABLE IF NOT EXISTS orders (
    order_id uuid PRIMARY KEY,
    tenant_id text NOT NULL REFERENCES tenants(tenant_id),
    principal_id text NOT NULL,
    amount_cents integer NOT NULL CHECK (amount_cents > 0),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS exports (
    export_id uuid PRIMARY KEY,
    tenant_id text NOT NULL REFERENCES tenants(tenant_id),
    principal_id text NOT NULL,
    row_count integer NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS credits (
    credit_id uuid PRIMARY KEY,
    tenant_id text NOT NULL REFERENCES tenants(tenant_id),
    principal_id text NOT NULL,
    amount_cents integer NOT NULL CHECK (amount_cents > 0),
    created_at timestamptz NOT NULL DEFAULT now()
);
