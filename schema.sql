CREATE TABLE IF NOT EXISTS tenants (
    tenant_id text PRIMARY KEY,
    name text NOT NULL
);

CREATE TABLE IF NOT EXISTS principals (
    principal_id text PRIMARY KEY,
    display_name text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('human', 'service')),
    tenant_id text NOT NULL REFERENCES tenants(tenant_id)
);

CREATE TABLE IF NOT EXISTS credentials (
    credential_id text PRIMARY KEY,
    principal_id text NOT NULL REFERENCES principals(principal_id),
    name text NOT NULL,
    secret_hash bytea NOT NULL UNIQUE,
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

CREATE TABLE IF NOT EXISTS audit_events (
    event_id uuid PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    request_id text NOT NULL,
    credential_id text REFERENCES credentials(credential_id),
    principal_id text REFERENCES principals(principal_id),
    tenant_id text REFERENCES tenants(tenant_id),
    service text NOT NULL,
    event text NOT NULL,
    outcome text NOT NULL,
    details jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS audit_credential_time ON audit_events (credential_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS audit_request ON audit_events (request_id);

CREATE OR REPLACE FUNCTION prevent_audit_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append only';
END $$;
DROP TRIGGER IF EXISTS audit_immutable ON audit_events;
CREATE TRIGGER audit_immutable BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION prevent_audit_mutation();

CREATE TABLE IF NOT EXISTS orders (
    order_id uuid PRIMARY KEY,
    tenant_id text NOT NULL REFERENCES tenants(tenant_id),
    principal_id text NOT NULL REFERENCES principals(principal_id),
    amount_cents integer NOT NULL CHECK (amount_cents > 0),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS exports (
    export_id uuid PRIMARY KEY,
    tenant_id text NOT NULL REFERENCES tenants(tenant_id),
    principal_id text NOT NULL REFERENCES principals(principal_id),
    credential_id text NOT NULL REFERENCES credentials(credential_id),
    row_count integer NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS credits (
    credit_id uuid PRIMARY KEY,
    tenant_id text NOT NULL REFERENCES tenants(tenant_id),
    principal_id text NOT NULL REFERENCES principals(principal_id),
    amount_cents integer NOT NULL CHECK (amount_cents > 0),
    created_at timestamptz NOT NULL DEFAULT now()
);
