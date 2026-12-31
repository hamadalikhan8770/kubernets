-- KUB-8: initial tenant-scoped schema.
-- Entities follow the Notion "Database Architecture & Data Model" page:
-- providers, customers, clusters, users, audit_log.
-- Every tenant row carries provider_id (and customer_id where applicable)
-- and is protected by row-level security (RLS), fail-closed when the
-- app.provider_id / app.customer_id session settings are unset.

-- Application role used by the API/collector runtime. NOLOGIN here: the
-- backend connects as the DB owner in local dev and switches role per
-- request (SET LOCAL ROLE); a LOGIN variant is provisioned by deployment
-- tooling later. Created idempotently so this migration is self-contained.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kubeservice_app') THEN
        CREATE ROLE kubeservice_app NOLOGIN;
    END IF;
END $$;

-- Tenant context helpers. current_setting(..., true) returns '' when unset,
-- which NULLIF converts to NULL -> policies deny all rows (fail-closed).
CREATE OR REPLACE FUNCTION app_current_provider() RETURNS uuid
    LANGUAGE sql STABLE AS
$$ SELECT NULLIF(current_setting('app.provider_id', true), '')::uuid $$;

CREATE OR REPLACE FUNCTION app_current_customer() RETURNS uuid
    LANGUAGE sql STABLE AS
$$ SELECT NULLIF(current_setting('app.customer_id', true), '')::uuid $$;

CREATE OR REPLACE FUNCTION set_updated_at() RETURNS trigger
    LANGUAGE plpgsql AS
$$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END $$;

-- Append-only enforcement for audit_log (defense in depth on top of grants).
CREATE OR REPLACE FUNCTION reject_audit_mutation() RETURNS trigger
    LANGUAGE plpgsql AS
$$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only: % is not allowed', TG_OP;
END $$;

CREATE TABLE providers (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name       text NOT NULL,
    slug       text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]*$'),
    status     text NOT NULL DEFAULT 'active'
               CHECK (status IN ('active', 'suspended', 'archived')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE customers (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    provider_id uuid NOT NULL REFERENCES providers(id) ON DELETE RESTRICT,
    name        text NOT NULL,
    contacts    jsonb NOT NULL DEFAULT '{}'::jsonb,
    status      text NOT NULL DEFAULT 'active'
                CHECK (status IN ('active', 'suspended', 'archived')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (id, provider_id),
    UNIQUE (provider_id, name)
);

CREATE TABLE users (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    provider_id   uuid NOT NULL REFERENCES providers(id) ON DELETE RESTRICT,
    customer_id   uuid,
    email         text NOT NULL CHECK (email LIKE '%@%'),
    display_name  text NOT NULL DEFAULT '',
    role          text NOT NULL
                  CHECK (role IN ('provider_admin', 'provider_operator', 'customer_viewer')),
    oidc_subject  text,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (id, provider_id),
    UNIQUE (provider_id, email),
    UNIQUE (provider_id, oidc_subject),
    FOREIGN KEY (customer_id, provider_id)
        REFERENCES customers(id, provider_id) ON DELETE RESTRICT,
    CHECK (role <> 'customer_viewer' OR customer_id IS NOT NULL)
);

CREATE TABLE clusters (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    provider_id   uuid NOT NULL REFERENCES providers(id) ON DELETE RESTRICT,
    customer_id   uuid NOT NULL,
    name          text NOT NULL,
    kube_version  text,
    region        text,
    status        text NOT NULL DEFAULT 'unknown'
                  CHECK (status IN ('unknown', 'enrolling', 'active', 'degraded', 'unreachable', 'archived')),
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (id, provider_id),
    UNIQUE (provider_id, customer_id, name),
    FOREIGN KEY (customer_id, provider_id)
        REFERENCES customers(id, provider_id) ON DELETE RESTRICT
);

CREATE TABLE audit_log (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    provider_id   uuid NOT NULL REFERENCES providers(id) ON DELETE RESTRICT,
    customer_id   uuid,
    actor_user_id uuid,
    actor_email   text,
    action        text NOT NULL,
    target_type   text,
    target_id     uuid,
    metadata      jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at    timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (customer_id, provider_id)
        REFERENCES customers(id, provider_id) ON DELETE RESTRICT,
    FOREIGN KEY (actor_user_id, provider_id)
        REFERENCES users(id, provider_id) ON DELETE SET NULL
);

CREATE INDEX customers_provider_idx ON customers (provider_id);
CREATE INDEX users_provider_customer_idx ON users (provider_id, customer_id);
CREATE INDEX clusters_provider_customer_idx ON clusters (provider_id, customer_id);
CREATE INDEX audit_log_provider_created_idx ON audit_log (provider_id, created_at DESC);
CREATE INDEX audit_log_provider_customer_created_idx ON audit_log (provider_id, customer_id, created_at DESC);

CREATE TRIGGER providers_set_updated_at BEFORE UPDATE ON providers
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER customers_set_updated_at BEFORE UPDATE ON customers
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER users_set_updated_at BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER clusters_set_updated_at BEFORE UPDATE ON clusters
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER audit_log_no_mutation BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION reject_audit_mutation();

-- Row-level security: provider isolation everywhere; customer isolation
-- whenever app.customer_id is set (customer_viewer sessions).
ALTER TABLE providers ENABLE ROW LEVEL SECURITY;
ALTER TABLE providers FORCE ROW LEVEL SECURITY;
CREATE POLICY providers_tenant ON providers
    USING (id = app_current_provider())
    WITH CHECK (id = app_current_provider());

ALTER TABLE customers ENABLE ROW LEVEL SECURITY;
ALTER TABLE customers FORCE ROW LEVEL SECURITY;
CREATE POLICY customers_tenant ON customers
    USING (provider_id = app_current_provider()
           AND (app_current_customer() IS NULL OR id = app_current_customer()))
    WITH CHECK (provider_id = app_current_provider());

ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;
CREATE POLICY users_tenant ON users
    USING (provider_id = app_current_provider()
           AND (app_current_customer() IS NULL OR customer_id = app_current_customer()))
    WITH CHECK (provider_id = app_current_provider()
           AND (app_current_customer() IS NULL OR customer_id = app_current_customer()));

ALTER TABLE clusters ENABLE ROW LEVEL SECURITY;
ALTER TABLE clusters FORCE ROW LEVEL SECURITY;
CREATE POLICY clusters_tenant ON clusters
    USING (provider_id = app_current_provider()
           AND (app_current_customer() IS NULL OR customer_id = app_current_customer()))
    WITH CHECK (provider_id = app_current_provider()
           AND (app_current_customer() IS NULL OR customer_id = app_current_customer()));

ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_log FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_log_tenant ON audit_log
    USING (provider_id = app_current_provider()
           AND (app_current_customer() IS NULL OR customer_id IS NULL
                OR customer_id = app_current_customer()))
    WITH CHECK (provider_id = app_current_provider()
           AND (app_current_customer() IS NULL OR customer_id IS NULL
                OR customer_id = app_current_customer()));

GRANT USAGE ON SCHEMA public TO kubeservice_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON providers, customers, users, clusters TO kubeservice_app;
GRANT SELECT, INSERT ON audit_log TO kubeservice_app;
