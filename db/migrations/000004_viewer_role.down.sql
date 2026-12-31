-- Rollback: revoke viewer grants and drop the role (test/local DBs;
-- roles are cluster-global, so shared environments should revoke only).
REVOKE ALL ON providers, customers, users, clusters, audit_log FROM kubeservice_viewer;
REVOKE USAGE ON SCHEMA public FROM kubeservice_viewer;
DROP ROLE IF EXISTS kubeservice_viewer;
