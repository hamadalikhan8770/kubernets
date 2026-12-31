-- Rollback: restore the plain composite SET NULL definition.
-- Note: plain SET NULL would attempt to null provider_id (NOT NULL) if a
-- user with audit rows were deleted under this definition; retained only
-- for rollback symmetry, not intended for sustained use.
ALTER TABLE audit_log DROP CONSTRAINT IF EXISTS audit_log_actor_user_id_provider_id_fkey;
ALTER TABLE audit_log ADD CONSTRAINT audit_log_actor_user_id_provider_id_fkey
    FOREIGN KEY (actor_user_id, provider_id)
    REFERENCES users(id, provider_id)
    ON DELETE SET NULL;

-- Restore the original strict trigger (no FK carve-out).
CREATE OR REPLACE FUNCTION reject_audit_mutation() RETURNS trigger
    LANGUAGE plpgsql AS
$$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only: % is not allowed', TG_OP;
END $$;
