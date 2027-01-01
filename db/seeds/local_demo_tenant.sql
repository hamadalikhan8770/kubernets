-- LOCAL DEVELOPMENT ONLY: synthetic demo tenant seed.
--
-- Creates ONE clearly-labelled synthetic provider + customer and the
-- three demo users that mirror the local Keycloak realm
-- (deploy/keycloak/realm-template.json):
--
--   provider_id  a1000000-0000-4000-8000-000000000001
--   customer_id  a1000000-0000-4000-8000-000000000002
--   users        oidc_subject = the fixed Keycloak user UUIDs in the
--                realm template (sub claim of their access tokens)
--
-- Why this exists: tenanttx.verifyMembership requires a provisioned
-- users row for (provider_id, oidc_subject) whose role (and customer
-- for viewers) matches the verified token claims. Without these rows
-- the API correctly fails closed (403) for local demo logins.
--
-- Safety properties:
--   * Repeatable: every INSERT is ON CONFLICT DO NOTHING, so running
--     this file on every local startup is a no-op after the first run
--     and never disturbs existing (migration or manual) data.
--   * No clusters are seeded. A synthetic tenant must never be
--     presented as a real cluster; the dashboard correctly shows an
--     empty cluster list for the demo tenant until a real collector
--     enrols an actual cluster.
--   * Run ONLY as the local admin/bootstrap user (scripts/dev.ps1 /
--     dev.sh use the compose `kubeservice` superuser via psql inside
--     the postgres container). The API runtime role must never be
--     given these admin credentials.
--   * Never apply to any non-local database.

BEGIN;

INSERT INTO providers (id, name, slug, status)
VALUES (
    'a1000000-0000-4000-8000-000000000001',
    'LOCAL DEMO ONLY - synthetic tenant (no real clusters)',
    'local-demo-synthetic',
    'active'
)
ON CONFLICT DO NOTHING;

INSERT INTO customers (id, provider_id, name, status)
VALUES (
    'a1000000-0000-4000-8000-000000000002',
    'a1000000-0000-4000-8000-000000000001',
    'LOCAL DEMO ONLY - synthetic customer',
    'active'
)
ON CONFLICT DO NOTHING;

INSERT INTO users (id, provider_id, customer_id, email, display_name, role, oidc_subject)
VALUES (
    'b1000000-0000-4001-8000-000000000001',
    'a1000000-0000-4000-8000-000000000001',
    NULL,
    'admin@kubeservice.local',
    'Local Demo Provider Admin',
    'provider_admin',
    'b1000000-0000-4001-8000-000000000001'
)
ON CONFLICT DO NOTHING;

INSERT INTO users (id, provider_id, customer_id, email, display_name, role, oidc_subject)
VALUES (
    'b1000000-0000-4001-8000-000000000002',
    'a1000000-0000-4000-8000-000000000001',
    NULL,
    'operator@kubeservice.local',
    'Local Demo Provider Operator',
    'provider_operator',
    'b1000000-0000-4001-8000-000000000002'
)
ON CONFLICT DO NOTHING;

INSERT INTO users (id, provider_id, customer_id, email, display_name, role, oidc_subject)
VALUES (
    'b1000000-0000-4001-8000-000000000003',
    'a1000000-0000-4000-8000-000000000001',
    'a1000000-0000-4000-8000-000000000002',
    'viewer@kubeservice.local',
    'Local Demo Customer Viewer',
    'customer_viewer',
    'b1000000-0000-4001-8000-000000000003'
)
ON CONFLICT DO NOTHING;

COMMIT;
