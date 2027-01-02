BEGIN;

-- Refuse to roll back over lifecycle data the old status domain
-- cannot represent; failing loudly beats silently rewriting it.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM remediation_items
                WHERE status IN ('acknowledged', 'blocked')) THEN
        RAISE EXCEPTION 'cannot roll back 000014: remediation_items use Phase 8 statuses';
    END IF;
END $$;

DROP FUNCTION IF EXISTS due_report_schedules();
DROP FUNCTION IF EXISTS append_audit_event(uuid, uuid, uuid, text, text, text, uuid, jsonb);
DROP TABLE IF EXISTS notification_outbox CASCADE;
DROP TABLE IF EXISTS report_schedules CASCADE;
DROP TABLE IF EXISTS reports CASCADE;
DROP TABLE IF EXISTS remediation_events CASCADE;

ALTER TABLE remediation_items
    DROP CONSTRAINT remediation_items_assignee_fk,
    DROP CONSTRAINT remediation_items_created_by_fk,
    DROP CONSTRAINT remediation_items_status_check,
    ADD CONSTRAINT remediation_items_status_check
        CHECK (status IN ('open', 'in_progress', 'resolved', 'dismissed')),
    DROP COLUMN due_at,
    DROP COLUMN assignee_user_id,
    DROP COLUMN created_by_user_id;

DROP INDEX IF EXISTS remediation_items_due_idx;
DROP INDEX IF EXISTS remediation_items_assignee_idx;

COMMIT;
