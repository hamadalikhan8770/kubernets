-- KUB-37 Finding 3: customers_tenant WITH CHECK must enforce the customer
-- scope, matching USING. Previously WITH CHECK validated provider_id only,
-- so a customer-scoped session (app.customer_id set) could INSERT a row
-- for a DIFFERENT customer of the same provider. users/clusters/audit_log
-- policies already carried the customer condition in both clauses.
DROP POLICY customers_tenant ON customers;
CREATE POLICY customers_tenant ON customers
    USING (provider_id = app_current_provider()
           AND (app_current_customer() IS NULL OR id = app_current_customer()))
    WITH CHECK (provider_id = app_current_provider()
           AND (app_current_customer() IS NULL OR id = app_current_customer()));
