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

-- The FK SET NULL action UPDATEs audit_log rows, which would fire the
-- append-only trigger and abort the user deletion. Carve out exactly that
-- system action: an UPDATE whose ONLY change is actor_user_id -> NULL
-- (all other columns identical). Every other mutation still raises.
-- App role still has no UPDATE grant, so this path is privileged-only.
CREATE OR REPLACE FUNCTION reject_audit_mutation() RETURNS trigger
    LANGUAGE plpgsql AS
$$
BEGIN
    IF TG_OP = 'UPDATE'
       AND NEW.provider_id = OLD.provider_id
       AND NEW.customer_id IS NOT DISTINCT FROM OLD.customer_id
       AND NEW.actor_email IS NOT DISTINCT FROM OLD.actor_email
       AND NEW.actor_user_id IS NULL
       AND OLD.actor_user_id IS NOT NULL
       AND NEW.action = OLD.action
       AND NEW.target_type IS NOT DISTINCT FROM OLD.target_type
       AND NEW.target_id IS NOT DISTINCT FROM OLD.target_id
       AND NEW.metadata = OLD.metadata
       AND NEW.created_at = OLD.created_at THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'audit_log is append-only: % is not allowed', TG_OP;
END $$;
