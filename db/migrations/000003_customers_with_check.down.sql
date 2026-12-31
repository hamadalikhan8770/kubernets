-- Rollback: restore provider-only WITH CHECK (pre-KUB-37 definition).
DROP POLICY customers_tenant ON customers;
CREATE POLICY customers_tenant ON customers
    USING (provider_id = app_current_provider()
           AND (app_current_customer() IS NULL OR id = app_current_customer()))
    WITH CHECK (provider_id = app_current_provider());
