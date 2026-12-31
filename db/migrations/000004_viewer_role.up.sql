-- KUB-37 Finding 3: database-level read-only role for customer_viewer.
-- KUB-9 middleware will SET LOCAL ROLE kubeservice_viewer for sessions
-- whose token role is customer_viewer (provider_admin/provider_operator
-- use kubeservice_app). SELECT-only grants enforce read-only in the
-- database itself, independent of frontend or API-layer checks; RLS
-- policies (PUBLIC) still scope every row by tenant context.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kubeservice_viewer') THEN
        CREATE ROLE kubeservice_viewer NOLOGIN;
    END IF;
END $$;

GRANT USAGE ON SCHEMA public TO kubeservice_viewer;
GRANT SELECT ON providers, customers, users, clusters, audit_log TO kubeservice_viewer;
