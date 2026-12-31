-- KUB-37 Finding 2: audit actor FK deletion policy.
-- Decision: ON DELETE SET NULL (actor_user_id) -- column-specific (PG15+).
-- provider_id is NOT NULL and must survive user deletion so the audit row
-- stays attributed to its tenant; only the actor reference is nulled.
-- actor_email remains as the historical snapshot taken at write time.
-- Plain SET NULL on the composite key would try to null provider_id too
-- and fail at delete time; RESTRICT would make any user with audit
-- history undeletable. Audit retention is about rows, not actor linkage.

DO $$
DECLARE v_name text;
BEGIN
    SELECT conname INTO v_name FROM pg_constraint
     WHERE conrelid = 'audit_log'::regclass AND contype = 'f'
       AND confrelid = 'users'::regclass;
    IF v_name IS NOT NULL THEN
        EXECUTE format('ALTER TABLE audit_log DROP CONSTRAINT %I', v_name);
    END IF;
END $$;

ALTER TABLE audit_log ADD CONSTRAINT audit_log_actor_user_id_provider_id_fkey
    FOREIGN KEY (actor_user_id, provider_id)
    REFERENCES users(id, provider_id)
    ON DELETE SET NULL (actor_user_id);
