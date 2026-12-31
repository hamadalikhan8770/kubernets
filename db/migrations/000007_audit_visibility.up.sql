-- KUB-38 Finding 3: audit visibility policy.
-- Decision: customer-scoped sessions see ONLY their own customer's audit
-- rows. Provider-wide rows (customer_id IS NULL, e.g. provider-admin
-- actions) are visible only to provider sessions (no customer context).
-- Previously a customer context could also see NULL-customer rows,
-- leaking provider-wide events into every customer's audit view.
DROP POLICY audit_log_tenant ON audit_log;
CREATE POLICY audit_log_tenant ON audit_log
    USING (provider_id = app_current_provider()
           AND (app_current_customer() IS NULL OR customer_id = app_current_customer()))
    WITH CHECK (provider_id = app_current_provider()
           AND (app_current_customer() IS NULL OR customer_id = app_current_customer()));
