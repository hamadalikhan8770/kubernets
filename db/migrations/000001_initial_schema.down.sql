-- KUB-8 rollback for 000001_initial_schema.
-- Drops tenant tables (reverse FK order) and helper functions.
-- The kubeservice_app role is intentionally NOT dropped: roles are
-- cluster-global and may be shared by other databases.
DROP TABLE IF EXISTS audit_log;
DROP TABLE IF EXISTS clusters;
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS customers;
DROP TABLE IF EXISTS providers;
DROP FUNCTION IF EXISTS reject_audit_mutation();
DROP FUNCTION IF EXISTS set_updated_at();
DROP FUNCTION IF EXISTS app_current_customer();
DROP FUNCTION IF EXISTS app_current_provider();
