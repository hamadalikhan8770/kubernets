BEGIN;

-- Phase 8 (Module 5): customer reports and remediation tracking.
-- remediation_items gains lifecycle columns and a widened status
-- domain; remediation_events is the append-only domain history;
-- reports are immutable generated revisions (INSERT+SELECT only);
-- report_schedules + due_report_schedules() drive scheduled
-- generation; notification_outbox is a transactional outbox whose
-- delivery worker is future work (no provider configured in v1).

-- ------------------------------------------------------------------
-- Remediation lifecycle columns
-- ------------------------------------------------------------------
ALTER TABLE remediation_items
    ADD COLUMN created_by_user_id uuid,
    ADD COLUMN assignee_user_id uuid,
    ADD COLUMN due_at timestamptz;

DO $$
DECLARE con record;
BEGIN
    FOR con IN
        SELECT c.conname
          FROM pg_constraint c
          JOIN pg_class rel ON rel.oid = c.conrelid
          JOIN pg_namespace nsp ON nsp.oid = rel.relnamespace
         WHERE nsp.nspname = 'public'
           AND rel.relname = 'remediation_items'
           AND c.contype = 'c'
           AND pg_get_constraintdef(c.oid) LIKE '%status%'
    LOOP
        EXECUTE 'ALTER TABLE public.remediation_items DROP CONSTRAINT '
            || quote_ident(con.conname);
    END LOOP;
END $$;

ALTER TABLE remediation_items
    ADD CONSTRAINT remediation_items_status_check
        CHECK (status IN ('open', 'acknowledged', 'in_progress',
                          'blocked', 'resolved', 'dismissed')),
    ADD CONSTRAINT remediation_items_created_by_fk
        FOREIGN KEY (created_by_user_id, provider_id)
        REFERENCES users(id, provider_id) ON DELETE SET NULL,
    ADD CONSTRAINT remediation_items_assignee_fk
        FOREIGN KEY (assignee_user_id, provider_id)
        REFERENCES users(id, provider_id) ON DELETE SET NULL;

CREATE INDEX remediation_items_assignee_idx
    ON remediation_items (provider_id, customer_id, assignee_user_id);
CREATE INDEX remediation_items_due_idx
    ON remediation_items (provider_id, customer_id, due_at)
    WHERE due_at IS NOT NULL AND status IN ('open', 'acknowledged', 'in_progress', 'blocked');

-- ------------------------------------------------------------------
-- Append-only remediation history (transitions, assignments,
-- comments). No UPDATE/DELETE path exists for the app role.
-- ------------------------------------------------------------------
CREATE TABLE remediation_events (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    provider_id uuid NOT NULL REFERENCES providers(id) ON DELETE RESTRICT,
    customer_id uuid NOT NULL,
    cluster_id uuid NOT NULL,
    remediation_id uuid NOT NULL REFERENCES remediation_items(id) ON DELETE CASCADE,
    actor_user_id uuid,
    event_type text NOT NULL
        CHECK (event_type IN ('created', 'status_changed', 'assigned', 'commented', 'due_changed')),
    from_status text,
    to_status text,
    from_assignee_id uuid,
    to_assignee_id uuid,
    note text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (customer_id, provider_id)
        REFERENCES customers(id, provider_id) ON DELETE RESTRICT,
    FOREIGN KEY (cluster_id, provider_id)
        REFERENCES clusters(id, provider_id) ON DELETE CASCADE,
    FOREIGN KEY (actor_user_id, provider_id)
        REFERENCES users(id, provider_id) ON DELETE SET NULL
);

-- ------------------------------------------------------------------
-- Immutable customer reports (generated revisions)
-- ------------------------------------------------------------------
CREATE TABLE reports (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    provider_id uuid NOT NULL REFERENCES providers(id) ON DELETE RESTRICT,
    customer_id uuid NOT NULL,
    cluster_id uuid NOT NULL,
    title text NOT NULL DEFAULT '',
    generated_at timestamptz NOT NULL DEFAULT now(),
    generated_by_user_id uuid,
    idempotency_key text,
    content_version text NOT NULL,
    content jsonb NOT NULL,
    source_collected_at timestamptz,
    source_stale boolean NOT NULL DEFAULT false,
    FOREIGN KEY (customer_id, provider_id)
        REFERENCES customers(id, provider_id) ON DELETE RESTRICT,
    FOREIGN KEY (cluster_id, provider_id)
        REFERENCES clusters(id, provider_id) ON DELETE CASCADE,
    FOREIGN KEY (generated_by_user_id, provider_id)
        REFERENCES users(id, provider_id) ON DELETE SET NULL,
    UNIQUE (cluster_id, idempotency_key)
);

-- ------------------------------------------------------------------
-- Report schedules + due selection. The definer function is the
-- only cross-tenant read (collector-auth precedent, 000010); it
-- returns scope metadata only, never report content.
-- ------------------------------------------------------------------
CREATE TABLE report_schedules (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    provider_id uuid NOT NULL REFERENCES providers(id) ON DELETE RESTRICT,
    customer_id uuid NOT NULL,
    cluster_id uuid NOT NULL,
    interval_hours integer NOT NULL CHECK (interval_hours BETWEEN 1 AND 8760),
    enabled boolean NOT NULL DEFAULT true,
    next_run_at timestamptz NOT NULL,
    created_by_user_id uuid,
    last_report_id uuid REFERENCES reports(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (customer_id, provider_id)
        REFERENCES customers(id, provider_id) ON DELETE RESTRICT,
    FOREIGN KEY (cluster_id, provider_id)
        REFERENCES clusters(id, provider_id) ON DELETE CASCADE,
    FOREIGN KEY (created_by_user_id, provider_id)
        REFERENCES users(id, provider_id) ON DELETE SET NULL
);

CREATE TRIGGER report_schedules_set_updated_at
    BEFORE UPDATE ON report_schedules
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE FUNCTION due_report_schedules()
RETURNS TABLE (
    schedule_id uuid,
    provider_id uuid,
    customer_id uuid,
    cluster_id uuid,
    interval_hours integer,
    next_run_at timestamptz,
    creator_subject text,
    creator_role text
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
    SELECT s.id, s.provider_id, s.customer_id, s.cluster_id,
           s.interval_hours, s.next_run_at, u.oidc_subject, u.role
      FROM public.report_schedules s
      JOIN public.users u ON u.id = s.created_by_user_id
     WHERE s.enabled AND s.next_run_at <= now()
     ORDER BY s.next_run_at
     LIMIT 20
$$;

REVOKE ALL ON FUNCTION due_report_schedules() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION due_report_schedules() TO kubeservice_app;

-- ------------------------------------------------------------------
-- Audit append path for read-only viewer transactions. Customer
-- viewers export reports, and every export must be audited, but
-- the kubeservice_viewer role deliberately has no INSERT privilege
-- on audit_log (tenanttx suite asserts direct inserts are denied).
-- This SECURITY DEFINER function is the single sanctioned append
-- path: it validates the requested tenant scope against the
-- transaction GUCs set by tenanttx and fails closed on mismatch.
-- Domain tables remain SELECT-only for viewers; only the
-- append-only audit log gains this path (UPDATE/DELETE are still
-- rejected by the audit_log trigger for every role).
-- ------------------------------------------------------------------
CREATE FUNCTION append_audit_event(
    p_provider_id uuid,
    p_customer_id uuid,
    p_actor_user_id uuid,
    p_actor_email text,
    p_action text,
    p_target_type text,
    p_target_id uuid,
    p_metadata jsonb
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF p_provider_id IS DISTINCT FROM app_current_provider() THEN
        RAISE EXCEPTION 'append_audit_event: provider mismatch' USING ERRCODE = '42501';
    END IF;
    IF app_current_customer() IS NOT NULL
       AND p_customer_id IS DISTINCT FROM app_current_customer() THEN
        RAISE EXCEPTION 'append_audit_event: customer mismatch' USING ERRCODE = '42501';
    END IF;
    INSERT INTO public.audit_log (provider_id, customer_id, actor_user_id,
                                  actor_email, action, target_type,
                                  target_id, metadata)
    VALUES (p_provider_id, p_customer_id, p_actor_user_id, p_actor_email,
            p_action, p_target_type, p_target_id,
            COALESCE(p_metadata, '{}'::jsonb));
END $$;

REVOKE ALL ON FUNCTION append_audit_event(uuid, uuid, uuid, text, text, text, uuid, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION append_audit_event(uuid, uuid, uuid, text, text, text, uuid, jsonb)
    TO kubeservice_app, kubeservice_viewer;

-- ------------------------------------------------------------------
-- Transactional outbox. Rows are enqueued in the business
-- transaction and stay 'pending' in v1: no delivery provider is
-- configured, so nothing is ever claimed delivered.
-- ------------------------------------------------------------------
CREATE TABLE notification_outbox (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    provider_id uuid NOT NULL REFERENCES providers(id) ON DELETE RESTRICT,
    customer_id uuid NOT NULL,
    cluster_id uuid NOT NULL,
    event_type text NOT NULL
        CHECK (event_type IN ('report.generated', 'remediation.status_changed')),
    subject_type text NOT NULL,
    subject_id uuid NOT NULL,
    payload jsonb NOT NULL DEFAULT '{}'::jsonb,
    idempotency_key text NOT NULL,
    status text NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'delivered', 'failed')),
    attempts integer NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    delivered_at timestamptz,
    FOREIGN KEY (customer_id, provider_id)
        REFERENCES customers(id, provider_id) ON DELETE RESTRICT,
    FOREIGN KEY (cluster_id, provider_id)
        REFERENCES clusters(id, provider_id) ON DELETE CASCADE,
    UNIQUE (provider_id, idempotency_key)
);

CREATE INDEX remediation_events_tenant_idx
    ON remediation_events (provider_id, customer_id, remediation_id, created_at);
CREATE INDEX reports_tenant_idx
    ON reports (provider_id, customer_id, cluster_id, generated_at DESC);
CREATE INDEX report_schedules_tenant_idx
    ON report_schedules (provider_id, customer_id, cluster_id, enabled, next_run_at);
CREATE INDEX notification_outbox_tenant_idx
    ON notification_outbox (provider_id, customer_id, created_at DESC);

ALTER TABLE remediation_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE remediation_events FORCE ROW LEVEL SECURITY;
CREATE POLICY remediation_events_tenant ON remediation_events
    USING (provider_id = app_current_provider()
           AND (app_current_customer() IS NULL OR customer_id = app_current_customer()))
    WITH CHECK (provider_id = app_current_provider()
           AND (app_current_customer() IS NULL OR customer_id = app_current_customer()));

ALTER TABLE reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE reports FORCE ROW LEVEL SECURITY;
CREATE POLICY reports_tenant ON reports
    USING (provider_id = app_current_provider()
           AND (app_current_customer() IS NULL OR customer_id = app_current_customer()))
    WITH CHECK (provider_id = app_current_provider()
           AND (app_current_customer() IS NULL OR customer_id = app_current_customer()));

ALTER TABLE report_schedules ENABLE ROW LEVEL SECURITY;
ALTER TABLE report_schedules FORCE ROW LEVEL SECURITY;
CREATE POLICY report_schedules_tenant ON report_schedules
    USING (provider_id = app_current_provider()
           AND (app_current_customer() IS NULL OR customer_id = app_current_customer()))
    WITH CHECK (provider_id = app_current_provider()
           AND (app_current_customer() IS NULL OR customer_id = app_current_customer()));

ALTER TABLE notification_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE notification_outbox FORCE ROW LEVEL SECURITY;
CREATE POLICY notification_outbox_tenant ON notification_outbox
    USING (provider_id = app_current_provider()
           AND (app_current_customer() IS NULL OR customer_id = app_current_customer()))
    WITH CHECK (provider_id = app_current_provider()
           AND (app_current_customer() IS NULL OR customer_id = app_current_customer()));

-- reports and remediation_events are append-only for the app role:
-- INSERT + SELECT, never UPDATE/DELETE (immutability backstop).
GRANT SELECT, INSERT ON remediation_events, reports TO kubeservice_app;
GRANT SELECT ON remediation_events, reports TO kubeservice_viewer;
GRANT SELECT, INSERT, UPDATE ON report_schedules TO kubeservice_app;
GRANT SELECT ON report_schedules TO kubeservice_viewer;
GRANT SELECT, INSERT ON notification_outbox TO kubeservice_app;
-- No grants on notification_outbox for kubeservice_viewer.

COMMIT;
