-- Rollback: remove the viewer membership from kubeservice_app.
REVOKE kubeservice_viewer FROM kubeservice_app;
