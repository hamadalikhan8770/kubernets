-- Rollback: restore NULL-customer allowance (pre-KUB-38 definition).
DROP POLICY audit_log_tenant ON audit_log;
CREATE POLICY audit_log_tenant ON audit_log
    USING (provider_id = app_current_provider()
           AND (app_current_customer() IS NULL OR customer_id IS NULL
                OR customer_id = app_current_customer()))
    WITH CHECK (provider_id = app_current_provider()
           AND (app_current_customer() IS NULL OR customer_id IS NULL
                OR customer_id = app_current_customer()));
