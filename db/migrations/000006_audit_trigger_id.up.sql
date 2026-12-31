-- KUB-38 Finding 2: the FK carve-out in reject_audit_mutation must compare
-- EVERY audit_log column. Migration 000002 compared all columns except id,
-- so a privileged UPDATE ... SET id = <new uuid>, actor_user_id = NULL
-- would pass the carve-out and rewrite audit identity. Add NEW.id = OLD.id.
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
