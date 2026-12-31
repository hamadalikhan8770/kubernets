-- KUB-8 integration test: tenant isolation via RLS.
-- Run with psql ON_ERROR_STOP=1 against a database migrated with
-- db/migrations/*.up.sql. Seeds two providers, runs as the
-- kubeservice_app role, and asserts cross-tenant invisibility,
-- customer scoping, blocked cross-tenant inserts, and append-only audit.
-- Everything runs in one transaction and is rolled back at the end.
BEGIN;

-- KUB-37 Finding 1 helper: distinguish three outcomes for "must be blocked":
--   * expected rejection (42501 grant/RLS, or the append-only trigger's
--     P0001 when p_expect_append_only) -> passes via the v_blocked flag;
--   * operation SUCCEEDS -> v_blocked stays false and the RAISE below fires
--     OUTSIDE the inner exception block, so it can never be caught by this
--     helper (regression guard against the old false-positive pattern where
--     the test's own P0001 raise was caught by WHEN raise_exception);
--   * any other database error -> propagates and fails the test.
CREATE OR REPLACE FUNCTION pg_temp.expect_blocked(p_sql text, p_desc text, p_expect_append_only boolean DEFAULT false, p_expect_fk boolean DEFAULT false)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE v_blocked boolean := false;
BEGIN
    BEGIN
        EXECUTE p_sql;
    EXCEPTION
        WHEN insufficient_privilege THEN
            v_blocked := true;
        WHEN raise_exception THEN
            IF p_expect_append_only AND SQLERRM LIKE 'audit_log is append-only%' THEN
                v_blocked := true;
            ELSE
                RAISE;
            END IF;
        WHEN foreign_key_violation THEN
            IF p_expect_fk THEN
                v_blocked := true;
            ELSE
                RAISE;
            END IF;
    END;
    IF NOT v_blocked THEN
        RAISE EXCEPTION 'FAIL: % was allowed (%)', p_desc, p_sql;
    END IF;
    RAISE NOTICE 'OK (blocked): %', p_desc;
END $$;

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

-- 3) Cross-tenant INSERT must be rejected by the WITH CHECK policy (RLS -> 42501).
SELECT pg_temp.expect_blocked(
    $q$INSERT INTO clusters (provider_id, customer_id, name)
       VALUES ('22222222-2222-2222-2222-222222222222', 'a3333333-3333-3333-3333-333333333333', 'evil')$q$,
    'cross-tenant INSERT into clusters (RLS WITH CHECK)', false);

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

-- 4b) Customer-scoped WRITES (app role, customer ctx = a111): WITH CHECK must
-- reject creating/modifying another customer's row (KUB-37 Finding 3).
SELECT pg_temp.expect_blocked(
    $q$INSERT INTO customers (id, provider_id, name)
       VALUES ('a9999999-9999-9999-9999-999999999999', '11111111-1111-1111-1111-111111111111', 'evil')$q$,
    'customer-scoped INSERT of other customer (customers WITH CHECK)', false);
DO $$
DECLARE v_rows integer;
BEGIN
    UPDATE customers SET name = 'evil' WHERE id = 'a2222222-2222-2222-2222-222222222222';
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows <> 0 THEN
        RAISE EXCEPTION 'FAIL: customer a111 modified sibling customer a222 (% rows)', v_rows;
    END IF;
    UPDATE customers SET name = name WHERE id = 'a1111111-1111-1111-1111-111111111111';
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows <> 1 THEN
        RAISE EXCEPTION 'FAIL: customer a111 could not update its own row (% rows)', v_rows;
    END IF;
END $$;

-- 5) Audit log is append-only for the application role (grant-level: the
-- app role has only SELECT/INSERT on audit_log, so UPDATE/DELETE -> 42501).
SET LOCAL app.customer_id = '';
INSERT INTO audit_log (provider_id, actor_user_id, action)
VALUES ('11111111-1111-1111-1111-111111111111', 'b1111111-1111-1111-1111-111111111111', 'test.insert');
SELECT pg_temp.expect_blocked(
    $q$UPDATE audit_log SET action = 'tampered' WHERE provider_id = '11111111-1111-1111-1111-111111111111'$q$,
    'app-role UPDATE audit_log', false);
SELECT pg_temp.expect_blocked(
    $q$DELETE FROM audit_log WHERE provider_id = '11111111-1111-1111-1111-111111111111'$q$,
    'app-role DELETE audit_log', false);

-- 6) Audit mutation trigger rejects even privileged mutations (superuser
-- bypasses grants/RLS, but BEFORE UPDATE/DELETE trigger still fires -> P0001).
RESET ROLE;
SELECT pg_temp.expect_blocked(
    $q$UPDATE audit_log SET action = 'tampered' WHERE provider_id = '11111111-1111-1111-1111-111111111111'$q$,
    'privileged UPDATE audit_log (trigger)', true);
SELECT pg_temp.expect_blocked(
    $q$DELETE FROM audit_log WHERE provider_id = '11111111-1111-1111-1111-111111111111'$q$,
    'privileged DELETE audit_log (trigger)', true);
-- Carve-out abuse (KUB-38 Finding 2): changing id together with nulling
-- actor_user_id must NOT pass the FK exception (every column compared).
SELECT pg_temp.expect_blocked(
    $q$UPDATE audit_log SET id = gen_random_uuid(), actor_user_id = NULL
       WHERE provider_id = '11111111-1111-1111-1111-111111111111' AND actor_user_id IS NOT NULL$q$,
    'privileged UPDATE audit_log id+actor (carve-out abuse)', true);
-- Direct actor erasure (KUB-39 Finding 1): a privileged UPDATE that ONLY
-- nulls actor_user_id must be rejected. Under the old carve-out this
-- statement SUCCEEDED, so this test fails against the old design.
SELECT pg_temp.expect_blocked(
    $q$UPDATE audit_log SET actor_user_id = NULL WHERE actor_user_id IS NOT NULL$q$,
    'privileged UPDATE audit_log actor-null only (no carve-out)', true);

-- 7) Actor retention (KUB-39 Finding 1): DELETE of a user WITH audit
-- history is rejected by FK RESTRICT (23503) and audit rows keep their
-- actor attribution. The old SET NULL design deleted the user and nulled
-- the actor, so this test fails against the old design. Lifecycle for
-- users with history = disable/anonymize, never hard-delete.
SELECT pg_temp.expect_blocked(
    $q$DELETE FROM users WHERE id = 'b1111111-1111-1111-1111-111111111111'$q$,
    'DELETE user with audit history (FK RESTRICT)', false, true);
DO $$
BEGIN
    IF (SELECT count(*) FROM audit_log WHERE actor_user_id = 'b1111111-1111-1111-1111-111111111111') < 1 THEN
        RAISE EXCEPTION 'FAIL: audit rows must retain actor attribution';
    END IF;
END $$;
-- Boundary positive: a user WITHOUT audit rows can still be hard-deleted.
INSERT INTO users (id, provider_id, email, role)
VALUES ('b9999999-9999-9999-9999-999999999999', '11111111-1111-1111-1111-111111111111', 'temp@p1.example', 'provider_operator');
DELETE FROM users WHERE id = 'b9999999-9999-9999-9999-999999999999';
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM users WHERE id = 'b9999999-9999-9999-9999-999999999999') THEN
        RAISE EXCEPTION 'FAIL: user without audit history must be deletable';
    END IF;
END $$;

-- 8) customer_viewer DB sessions run as kubeservice_viewer: SELECT-only at
-- grant level (KUB-37 Finding 3; KUB-9 middleware SETs this role from the
-- token role claim). Positive: reads own-customer rows. Negative: every
-- write is denied by grants, even inside its own tenant scope.
SET LOCAL ROLE kubeservice_viewer;
SET LOCAL app.provider_id = '11111111-1111-1111-1111-111111111111';
SET LOCAL app.customer_id = 'a1111111-1111-1111-1111-111111111111';
DO $$
BEGIN
    IF (SELECT count(*) FROM clusters) <> 1 THEN
        RAISE EXCEPTION 'FAIL: viewer must read exactly its own 1 cluster';
    END IF;
    IF (SELECT count(*) FROM customers) <> 1 THEN
        RAISE EXCEPTION 'FAIL: viewer must read exactly its own customer row';
    END IF;
END $$;
SELECT pg_temp.expect_blocked(
    $q$INSERT INTO clusters (provider_id, customer_id, name)
       VALUES ('11111111-1111-1111-1111-111111111111', 'a1111111-1111-1111-1111-111111111111', 'viewer-evil')$q$,
    'viewer INSERT cluster (own customer, read-only grant)', false);
SELECT pg_temp.expect_blocked(
    $q$INSERT INTO clusters (provider_id, customer_id, name)
       VALUES ('11111111-1111-1111-1111-111111111111', 'a2222222-2222-2222-2222-222222222222', 'viewer-cross')$q$,
    'viewer INSERT cluster (other customer)', false);
SELECT pg_temp.expect_blocked(
    $q$UPDATE customers SET name = 'evil' WHERE id = 'a1111111-1111-1111-1111-111111111111'$q$,
    'viewer UPDATE own customer row (read-only grant)', false);
SELECT pg_temp.expect_blocked(
    $q$DELETE FROM clusters WHERE id = 'c1111111-1111-1111-1111-111111111111'$q$,
    'viewer DELETE own cluster (read-only grant)', false);
SELECT pg_temp.expect_blocked(
    $q$UPDATE providers SET name = 'evil' WHERE id = '11111111-1111-1111-1111-111111111111'$q$,
    'viewer provider-level UPDATE providers', false);

RESET ROLE;

-- 8b) Audit visibility (KUB-38 Finding 3): customer-scoped sessions see
-- ONLY their own customer's audit rows — not provider-wide (NULL
-- customer) rows. Seed extra rows as superuser, then read as viewer.
INSERT INTO audit_log (provider_id, customer_id, action) VALUES
    ('11111111-1111-1111-1111-111111111111', NULL, 'provider.wide.event'),
    ('11111111-1111-1111-1111-111111111111', 'a2222222-2222-2222-2222-222222222222', 'other.customer.event');
-- Write side (app role under customer ctx): provider-wide audit INSERT
-- rejected by WITH CHECK; own-customer audit INSERT allowed.
SET LOCAL ROLE kubeservice_app;
SET LOCAL app.provider_id = '11111111-1111-1111-1111-111111111111';
SET LOCAL app.customer_id = 'a1111111-1111-1111-1111-111111111111';
SELECT pg_temp.expect_blocked(
    $q$INSERT INTO audit_log (provider_id, customer_id, action)
       VALUES ('11111111-1111-1111-1111-111111111111', NULL, 'sneaky.wide')$q$,
    'customer-ctx INSERT provider-wide audit row (WITH CHECK)', false);
INSERT INTO audit_log (provider_id, customer_id, action)
VALUES ('11111111-1111-1111-1111-111111111111', 'a1111111-1111-1111-1111-111111111111', 'own.customer.event');
RESET ROLE;
SET LOCAL ROLE kubeservice_viewer;
SET LOCAL app.provider_id = '11111111-1111-1111-1111-111111111111';
SET LOCAL app.customer_id = 'a1111111-1111-1111-1111-111111111111';
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM audit_log WHERE action IN ('provider.wide.event', 'other.customer.event')) THEN
        RAISE EXCEPTION 'FAIL: customer session leaked provider-wide/other-customer audit rows';
    END IF;
    IF (SELECT count(*) FROM audit_log) <> 2 THEN
        RAISE EXCEPTION 'FAIL: customer session must see exactly its own 2 audit rows, saw %', (SELECT count(*) FROM audit_log);
    END IF;
END $$;
-- Provider context (no customer) still sees all provider audit rows.
SET LOCAL app.customer_id = '';
DO $$
BEGIN
    IF (SELECT count(*) FROM audit_log) <> 5 THEN
        RAISE EXCEPTION 'FAIL: provider session must see all 5 P1 audit rows, saw %', (SELECT count(*) FROM audit_log);
    END IF;
END $$;
RESET ROLE;

-- 9) Genuine non-superuser session (KUB-38 Finding 1): switch SESSION
-- authorization to kubeservice_app so SET ROLE is checked against real
-- membership (migration 000005), not superuser bypass. This section must
-- stay last: a non-superuser cannot switch session authorization back
-- inside this psql session. Tenant GUCs are set explicitly here so this
-- section does not depend on state left by earlier sections.
SET LOCAL app.provider_id = '11111111-1111-1111-1111-111111111111';
SET LOCAL app.customer_id = 'a1111111-1111-1111-1111-111111111111';
SET SESSION AUTHORIZATION kubeservice_app;
DO $$
BEGIN
    IF session_user::text <> 'kubeservice_app' THEN
        RAISE EXCEPTION 'FAIL: session_user must be kubeservice_app, got %', session_user;
    END IF;
    IF (SELECT rolsuper FROM pg_roles WHERE rolname = session_user::text) THEN
        RAISE EXCEPTION 'FAIL: session_user must not be superuser (test would prove nothing)';
    END IF;
END $$;
SET LOCAL ROLE kubeservice_viewer;
DO $$
BEGIN
    IF CURRENT_USER::text <> 'kubeservice_viewer' THEN
        RAISE EXCEPTION 'FAIL: SET ROLE kubeservice_viewer did not take effect';
    END IF;
    IF (SELECT count(*) FROM clusters) <> 1 THEN
        RAISE EXCEPTION 'FAIL: non-superuser viewer session must read its own 1 cluster';
    END IF;
END $$;
SELECT pg_temp.expect_blocked(
    $q$INSERT INTO clusters (provider_id, customer_id, name)
       VALUES ('11111111-1111-1111-1111-111111111111', 'a1111111-1111-1111-1111-111111111111', 'session-viewer-evil')$q$,
    'non-superuser session: viewer INSERT denied', false);
RESET ROLE;
DO $$
BEGIN
    IF CURRENT_USER::text <> 'kubeservice_app' THEN
        RAISE EXCEPTION 'FAIL: RESET ROLE must restore kubeservice_app';
    END IF;
END $$;
INSERT INTO clusters (provider_id, customer_id, name)
VALUES ('11111111-1111-1111-1111-111111111111', 'a1111111-1111-1111-1111-111111111111', 'session-app-ok');

ROLLBACK;

\echo 'tenant_isolation: PASS'
