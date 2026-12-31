-- Rollback: restore FK SET NULL (actor_user_id) + the 000006 carve-out
-- trigger (all-column comparison incl. id). Note: this re-opens the
-- direct actor-null path closed by KUB-39; rollback only for symmetry.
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

CREATE OR REPLACE FUNCTION reject_audit_mutation() RETURNS trigger
    LANGUAGE plpgsql AS
$$
BEGIN
    IF TG_OP = 'UPDATE'
       AND NEW.id = OLD.id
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
