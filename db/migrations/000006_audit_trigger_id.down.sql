-- Rollback: restore the 000002 trigger (carve-out without the id check).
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
