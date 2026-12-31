-- KUB-8 integration test: tenant isolation via RLS.
-- Run with psql ON_ERROR_STOP=1 against a database migrated with
-- 000001_initial_schema.up.sql. Seeds two providers, runs as the
-- kubeservice_app role, and asserts cross-tenant invisibility,
-- customer scoping, blocked cross-tenant inserts, and append-only audit.
-- Everything runs in one transaction and is rolled back at the end.
BEGIN;

-- Fixed test UUIDs (deterministic, easy to read in failures).
-- providers: 1111.. (P1), 2222.. (P2)
-- customers: a111.. (P1), a222.. (P1), a333.. (P2)
-- users:     b111.. admin P1, b222.. viewer P1/a111, b333.. viewer P2/a333
-- clusters:  c111.. (P1,a111), c222.. (P1,a222), c333.. (P2,a333)

INSERT INTO providers (id, name, slug) VALUES
    ('11111111-1111-1111-1111-111111111111', 'Provider One', 'provider-one'),
    ('22222222-2222-2222-2222-222222222222', 'Provider Two', 'provider-two');
INSERT INTO customers (id, provider_id, name) VALUES
    ('a1111111-1111-1111-1111-111111111111', '11111111-1111-1111-1111-111111111111', 'Customer A1'),
    ('a2222222-2222-2222-2222-222222222222', '11111111-1111-1111-1111-111111111111', 'Customer A2'),
    ('a3333333-3333-3333-3333-333333333333', '22222222-2222-2222-2222-222222222222', 'Customer B1');
INSERT INTO users (id, provider_id, customer_id, email, role) VALUES
    ('b1111111-1111-1111-1111-111111111111', '11111111-1111-1111-1111-111111111111', NULL, 'admin@p1.example', 'provider_admin'),
    ('b2222222-2222-2222-2222-222222222222', '11111111-1111-1111-1111-111111111111', 'a1111111-1111-1111-1111-111111111111', 'viewer@c1.example', 'customer_viewer'),
    ('b3333333-3333-3333-3333-333333333333', '22222222-2222-2222-2222-222222222222', 'a3333333-3333-3333-3333-333333333333', 'viewer@c3.example', 'customer_viewer');
INSERT INTO clusters (id, provider_id, customer_id, name) VALUES
    ('c1111111-1111-1111-1111-111111111111', '11111111-1111-1111-1111-111111111111', 'a1111111-1111-1111-1111-111111111111', 'cluster-a1'),
    ('c2222222-2222-2222-2222-222222222222', '11111111-1111-1111-1111-111111111111', 'a2222222-2222-2222-2222-222222222222', 'cluster-a2'),
    ('c3333333-3333-3333-3333-333333333333', '22222222-2222-2222-2222-222222222222', 'a3333333-3333-3333-3333-333333333333', 'cluster-b1');
INSERT INTO audit_log (provider_id, customer_id, actor_user_id, action) VALUES
    ('11111111-1111-1111-1111-111111111111', 'a1111111-1111-1111-1111-111111111111', 'b1111111-1111-1111-1111-111111111111', 'cluster.view'),
    ('22222222-2222-2222-2222-222222222222', 'a3333333-3333-3333-3333-333333333333', 'b3333333-3333-3333-3333-333333333333', 'cluster.view');

-- From here on, act as the application role: RLS now applies.
SET LOCAL ROLE kubeservice_app;

-- 1) No tenant context -> fail-closed, zero rows everywhere.
SET LOCAL app.provider_id = '';
SET LOCAL app.customer_id = '';
DO $$
BEGIN
    IF (SELECT count(*) FROM clusters) <> 0 THEN
        RAISE EXCEPTION 'FAIL: unset tenant context must see 0 clusters';
    END IF;
    IF (SELECT count(*) FROM providers) <> 0 THEN
        RAISE EXCEPTION 'FAIL: unset tenant context must see 0 providers';
    END IF;
END $$;

-- 2) Provider P1 context: sees exactly its own rows, never P2's.
SET LOCAL app.provider_id = '11111111-1111-1111-1111-111111111111';
DO $$
BEGIN
    IF (SELECT count(*) FROM clusters) <> 2 THEN
        RAISE EXCEPTION 'FAIL: P1 must see exactly 2 clusters, saw %', (SELECT count(*) FROM clusters);
    END IF;
    IF EXISTS (SELECT 1 FROM clusters WHERE id = 'c3333333-3333-3333-3333-333333333333') THEN
        RAISE EXCEPTION 'FAIL: P1 must not see P2 cluster c333';
    END IF;
    IF (SELECT count(*) FROM customers) <> 2 THEN
        RAISE EXCEPTION 'FAIL: P1 must see exactly 2 customers';
    END IF;
    IF (SELECT count(*) FROM providers) <> 1 THEN
        RAISE EXCEPTION 'FAIL: P1 must see exactly 1 provider row (itself)';
    END IF;
    IF (SELECT count(*) FROM audit_log) <> 1 THEN
        RAISE EXCEPTION 'FAIL: P1 must see exactly 1 audit row';
    END IF;
END $$;

-- 3) Cross-tenant INSERT must be rejected by the WITH CHECK policy.
DO $$
BEGIN
    INSERT INTO clusters (provider_id, customer_id, name)
    VALUES ('22222222-2222-2222-2222-222222222222', 'a3333333-3333-3333-3333-333333333333', 'evil');
    RAISE EXCEPTION 'FAIL: cross-tenant insert was allowed';
EXCEPTION
    WHEN insufficient_privilege THEN
        RAISE NOTICE 'OK: cross-tenant insert blocked by RLS';
    WHEN raise_exception THEN
        RAISE EXCEPTION 'FAIL: cross-tenant insert failed with unexpected error';
END $$;

-- 4) Customer-scoped context (customer a111): only that customer's rows.
SET LOCAL app.customer_id = 'a1111111-1111-1111-1111-111111111111';
DO $$
BEGIN
    IF (SELECT count(*) FROM clusters) <> 1 THEN
        RAISE EXCEPTION 'FAIL: customer a111 must see exactly 1 cluster';
    END IF;
    IF EXISTS (SELECT 1 FROM clusters WHERE id = 'c2222222-2222-2222-2222-222222222222') THEN
        RAISE EXCEPTION 'FAIL: customer a111 must not see sibling customer cluster c222';
    END IF;
    IF (SELECT count(*) FROM customers) <> 1 THEN
        RAISE EXCEPTION 'FAIL: customer a111 must see exactly 1 customer row (itself)';
    END IF;
END $$;

-- 5) Audit log is append-only for the application role.
SET LOCAL app.customer_id = '';
INSERT INTO audit_log (provider_id, actor_user_id, action)
VALUES ('11111111-1111-1111-1111-111111111111', 'b1111111-1111-1111-1111-111111111111', 'test.insert');
DO $$
BEGIN
    UPDATE audit_log SET action = 'tampered' WHERE provider_id = '11111111-1111-1111-1111-111111111111';
    RAISE EXCEPTION 'FAIL: audit_log UPDATE was allowed';
EXCEPTION
    WHEN insufficient_privilege OR raise_exception THEN
        RAISE NOTICE 'OK: audit_log mutation blocked';
END $$;

RESET ROLE;
ROLLBACK;

\echo 'tenant_isolation: PASS'
