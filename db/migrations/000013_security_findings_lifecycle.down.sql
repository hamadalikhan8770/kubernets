BEGIN;

DROP INDEX security_findings_cluster_finding_key_idx;
ALTER TABLE security_findings
    DROP COLUMN reopen_count,
    DROP COLUMN last_seen_at,
    DROP COLUMN status,
    DROP COLUMN resource_name,
    DROP COLUMN resource_namespace,
    DROP COLUMN resource_kind,
    DROP COLUMN check_id,
    DROP COLUMN finding_key;

COMMIT;
