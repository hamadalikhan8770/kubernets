package modules

import (
	"database/sql"
	"encoding/json"
	"log"
	"net/http"
	"time"

	"github.com/hamadalikhan8770/kubernets/services/api/internal/auth"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/tenanttx"
)

type Drift struct {
	ID                string          `json:"id"`
	ResourceKind      string          `json:"resource_kind"`
	ResourceNamespace *string         `json:"resource_namespace"`
	ResourceName      string          `json:"resource_name"`
	Severity          string          `json:"severity"`
	Message           string          `json:"message"`
	FindingKey        string          `json:"finding_key"`
	BaselineRevision  int64           `json:"baseline_revision"`
	Expected          json.RawMessage `json:"expected"`
	Observed          json.RawMessage `json:"observed"`
	Status            string          `json:"status"`
	DetectedAt        time.Time       `json:"detected_at"`
	LastSeenAt        time.Time       `json:"last_seen_at"`
	ReopenCount       int             `json:"reopen_count"`
	RemediatedAt      *time.Time      `json:"remediated_at"`
}

type Upgrade struct {
	ID                   string          `json:"id"`
	CurrentVersion       string          `json:"current_version"`
	TargetVersion        string          `json:"target_version"`
	Status               string          `json:"status"`
	Blockers             json.RawMessage `json:"blockers"`
	Findings             json.RawMessage `json:"findings"`
	Evidence             json.RawMessage `json:"evidence"`
	DatasetVersion       string          `json:"dataset_version"`
	EvaluatedAt          time.Time       `json:"evaluated_at"`
	SnapshotCollectionID *string         `json:"snapshot_collection_id"`
	SnapshotCollectedAt  *time.Time      `json:"snapshot_collected_at"`
	// Stale is true when a newer snapshot exists than the one
	// this assessment was evaluated from, or when the latest
	// snapshot itself is older than the freshness window.
	Stale bool `json:"stale"`
}

type Finding struct {
	ID                string          `json:"id"`
	CheckID           string          `json:"check_id"`
	Category          string          `json:"category"`
	Severity          string          `json:"severity"`
	Title             string          `json:"title"`
	ResourceKind      string          `json:"resource_kind"`
	ResourceNamespace string          `json:"resource_namespace"`
	ResourceName      string          `json:"resource_name"`
	Details           json.RawMessage `json:"details"`
	Status            string          `json:"status"`
	DetectedAt        time.Time       `json:"detected_at"`
	LastSeenAt        time.Time       `json:"last_seen_at"`
	ResolvedAt        *time.Time      `json:"resolved_at"`
	ReopenCount       int             `json:"reopen_count"`
}

type Remediation struct {
	ID          string     `json:"id"`
	Title       string     `json:"title"`
	Description string     `json:"description"`
	Priority    string     `json:"priority"`
	Status      string     `json:"status"`
	SourceType  *string    `json:"source_type"`
	SourceID    *string    `json:"source_id"`
	CreatedAt   time.Time  `json:"created_at"`
	ResolvedAt  *time.Time `json:"resolved_at"`
}

func DriftHandler(db *sql.DB) http.Handler {
	return listHandler(db, "drift",
		`SELECT id::text, resource_kind, resource_namespace, resource_name, severity,
		        message, finding_key, baseline_revision, expected, observed, status,
		        detected_at, last_seen_at, reopen_count, remediated_at
		   FROM configuration_drift
		  WHERE cluster_id = $1
		  ORDER BY CASE status WHEN 'open' THEN 0 ELSE 1 END, detected_at DESC, id`, func(rows *sql.Rows) (any, error) {
			items := []Drift{}
			for rows.Next() {
				var item Drift
				var namespace sql.NullString
				var remediated sql.NullTime
				if err := rows.Scan(&item.ID, &item.ResourceKind, &namespace, &item.ResourceName,
					&item.Severity, &item.Message, &item.FindingKey, &item.BaselineRevision,
					&item.Expected, &item.Observed, &item.Status, &item.DetectedAt,
					&item.LastSeenAt, &item.ReopenCount, &remediated); err != nil {
					return nil, err
				}
				if namespace.Valid {
					item.ResourceNamespace = &namespace.String
				}
				if remediated.Valid {
					item.RemediatedAt = &remediated.Time
				}
				items = append(items, item)
			}
			return items, rows.Err()
		})
}

// upgradeStaleAfter mirrors the health handler freshness window
// and the upgrade evaluator's stale reporting.
const upgradeStaleAfter = 15 * time.Minute

func UpgradeHandler(db *sql.DB) http.Handler {
	return listHandler(db, "upgrade",
		`SELECT u.id::text, u.current_version, u.target_version, u.status,
		        u.blockers, u.findings, u.evidence, u.dataset_version,
		        u.evaluated_at, u.snapshot_collection_id::text,
		        u.snapshot_collected_at, latest.collected_at
		   FROM upgrade_readiness u
		   LEFT JOIN LATERAL (
		        SELECT collected_at
		          FROM cluster_health_snapshots
		         WHERE cluster_id = u.cluster_id
		         ORDER BY collected_at DESC, ingest_sequence DESC
		         LIMIT 1
		   ) latest ON true
		  WHERE u.cluster_id = $1
		  ORDER BY u.evaluated_at DESC, u.id`, func(rows *sql.Rows) (any, error) {
			items := []Upgrade{}
			for rows.Next() {
				var item Upgrade
				var blockers, findings, evidence []byte
				var snapshotCollectionID sql.NullString
				var snapshotCollectedAt, latestCollectedAt sql.NullTime
				if err := rows.Scan(&item.ID, &item.CurrentVersion, &item.TargetVersion,
					&item.Status, &blockers, &findings, &evidence, &item.DatasetVersion,
					&item.EvaluatedAt, &snapshotCollectionID, &snapshotCollectedAt,
					&latestCollectedAt); err != nil {
					return nil, err
				}
				item.Blockers = blockers
				item.Findings = findings
				item.Evidence = evidence
				if snapshotCollectionID.Valid {
					item.SnapshotCollectionID = &snapshotCollectionID.String
				}
				if snapshotCollectedAt.Valid {
					collected := snapshotCollectedAt.Time
					item.SnapshotCollectedAt = &collected
				}
				if latestCollectedAt.Valid {
					if time.Since(latestCollectedAt.Time) > upgradeStaleAfter {
						item.Stale = true
					}
					if snapshotCollectedAt.Valid && latestCollectedAt.Time.After(snapshotCollectedAt.Time) {
						item.Stale = true
					}
					if !snapshotCollectedAt.Valid && latestCollectedAt.Time.After(item.EvaluatedAt) {
						item.Stale = true
					}
				}
				items = append(items, item)
			}
			return items, rows.Err()
		})
}

func SecurityHandler(db *sql.DB) http.Handler {
	return listHandler(db, "security",
		`SELECT id::text, check_id, category, severity, title, resource_kind,
		        resource_namespace, resource_name, details, status, detected_at,
		        last_seen_at, resolved_at, reopen_count
		   FROM security_findings
		  WHERE cluster_id = $1
		  ORDER BY detected_at DESC, id`, func(rows *sql.Rows) (any, error) {
			items := []Finding{}
			for rows.Next() {
				var item Finding
				var details []byte
				var resolved sql.NullTime
				if err := rows.Scan(&item.ID, &item.CheckID, &item.Category,
					&item.Severity, &item.Title, &item.ResourceKind,
					&item.ResourceNamespace, &item.ResourceName, &details,
					&item.Status, &item.DetectedAt, &item.LastSeenAt,
					&resolved, &item.ReopenCount); err != nil {
					return nil, err
				}
				item.Details = details
				if resolved.Valid {
					item.ResolvedAt = &resolved.Time
				}
				items = append(items, item)
			}
			return items, rows.Err()
		})
}

func RemediationHandler(db *sql.DB) http.Handler {
	return listHandler(db, "remediation",
		`SELECT id::text, title, description, priority, status, source_type, source_id::text,
		        created_at, resolved_at
		   FROM remediation_items
		  WHERE cluster_id = $1
		  ORDER BY created_at DESC, id`, func(rows *sql.Rows) (any, error) {
			items := []Remediation{}
			for rows.Next() {
				var item Remediation
				var sourceType sql.NullString
				var sourceID sql.NullString
				var resolved sql.NullTime
				if err := rows.Scan(&item.ID, &item.Title, &item.Description, &item.Priority,
					&item.Status, &sourceType, &sourceID, &item.CreatedAt, &resolved); err != nil {
					return nil, err
				}
				if sourceType.Valid {
					item.SourceType = &sourceType.String
				}
				if sourceID.Valid {
					item.SourceID = &sourceID.String
				}
				if resolved.Valid {
					item.ResolvedAt = &resolved.Time
				}
				items = append(items, item)
			}
			return items, rows.Err()
		})
}

type rowDecoder func(*sql.Rows) (any, error)

func listHandler(db *sql.DB, name, query string, decode rowDecoder) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := auth.ClaimsFromContext(r.Context())
		if !ok {
			writeModuleError(w, http.StatusUnauthorized)
			return
		}
		if db == nil {
			writeModuleError(w, http.StatusServiceUnavailable)
			return
		}
		clusterID := r.PathValue("id")
		if clusterID == "" {
			writeModuleError(w, http.StatusBadRequest)
			return
		}

		var payload any
		err := tenanttx.WithTxReadOnly(r.Context(), db, claims, func(tx *sql.Tx) error {
			rows, err := tx.QueryContext(r.Context(), query, clusterID)
			if err != nil {
				return err
			}
			defer rows.Close()
			payload, err = decode(rows)
			return err
		})
		if err != nil {
			log.Printf("%s: list failed: %v", name, err)
			writeModuleError(w, http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{name: payload})
	})
}

func writeModuleError(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": http.StatusText(status)})
}
