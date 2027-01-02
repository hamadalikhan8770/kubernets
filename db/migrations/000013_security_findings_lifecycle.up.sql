BEGIN;

-- Phase 7 (Module 4) finding lifecycle, mirroring 000011: a
-- stable per-cluster finding_key drives dedupe/upsert and
-- auto-resolution; status/last_seen_at/reopen_count track the
-- lifecycle; check_id and resource identity make findings
-- explainable without parsing details jsonb. Legacy rows keep
-- a synthetic key and derive status from resolved_at.
ALTER TABLE security_findings
    ADD COLUMN finding_key text,
    ADD COLUMN check_id text NOT NULL DEFAULT '',
    ADD COLUMN resource_kind text NOT NULL DEFAULT '',
    ADD COLUMN resource_namespace text NOT NULL DEFAULT '',
    ADD COLUMN resource_name text NOT NULL DEFAULT '',
    ADD COLUMN status text NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'resolved')),
    ADD COLUMN last_seen_at timestamptz,
    ADD COLUMN reopen_count integer NOT NULL DEFAULT 0
        CHECK (reopen_count >= 0);

UPDATE security_findings
   SET finding_key = 'legacy/' || id::text,
       status = CASE WHEN resolved_at IS NULL THEN 'open' ELSE 'resolved' END,
       last_seen_at = detected_at;

ALTER TABLE security_findings
    ALTER COLUMN finding_key SET NOT NULL,
    ALTER COLUMN finding_key SET DEFAULT ('legacy/' || gen_random_uuid()::text),
    ALTER COLUMN last_seen_at SET DEFAULT now(),
    ALTER COLUMN last_seen_at SET NOT NULL;

CREATE UNIQUE INDEX security_findings_cluster_finding_key_idx
    ON security_findings (cluster_id, finding_key);

COMMIT;
