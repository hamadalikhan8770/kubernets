-- KUB-39 Finding 1: close the audit actor-null loophole.
-- Design decision: FK ON DELETE RESTRICT + strict trigger (no carve-out).
-- * A user with audit history cannot be hard-deleted (23503). Lifecycle
--   for such users is disable/anonymize (future admin task), never DELETE.
-- * reject_audit_mutation rejects ALL UPDATE/DELETE on audit_log. The
--   former carve-out let any privileged UPDATE whose only change was
--   actor_user_id -> NULL pass, erasing attribution directly; with
--   RESTRICT there is no FK SET NULL action, so no carve-out is needed.
-- Honest limit: superuser/table-owner DDL (DROP TRIGGER, ALTER) remains
-- possible by trusted roles; this guarantee is DML-level for app and
-- operator roles, enforced independently of API/frontend checks.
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
    ON DELETE RESTRICT;

CREATE OR REPLACE FUNCTION reject_audit_mutation() RETURNS trigger
    LANGUAGE plpgsql AS
$$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only: % is not allowed', TG_OP;
END $$;
