// Package reports implements Phase 8 Module 5 customer reports:
// deterministic point-in-time snapshots assembled from Modules 1-4
// stored data, persisted as immutable revisions, exported as HTML
// (print-to-PDF) or CSV, and generated on demand or by schedule.
//
// Immutability is enforced at three layers: the reports table is
// granted INSERT+SELECT only to the application roles, content is
// never updated after generation, and audit_log records generation
// and every export. Replays with the same idempotency key return
// the existing revision instead of creating a duplicate.
package reports

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

)

// ContentVersion is stamped into every generated report so the
// shape can evolve without breaking stored revisions.
const ContentVersion = "1.0"

// StaleAfter mirrors the health module's 15-minute freshness
// window: older snapshots are reported, never hidden, but flagged.
const StaleAfter = 15 * time.Minute

// MaxTitleLength bounds client-supplied report titles.
const MaxTitleLength = 200

// MaxIdempotencyKeyLength bounds idempotency keys.
const MaxIdempotencyKeyLength = 128

var (
	// ErrClusterNotFound is returned when the cluster is not
	// visible in the caller's tenant scope.
	ErrClusterNotFound = errors.New("cluster not found")
	// ErrReportNotFound is returned when the report is not
	// visible in the caller's tenant scope.
	ErrReportNotFound = errors.New("report not found")
	// ErrScheduleNotFound is returned when the schedule is not
	// visible in the caller's tenant scope.
	ErrScheduleNotFound = errors.New("schedule not found")
	// ErrInvalidInput marks client input validation failures.
	ErrInvalidInput = errors.New("invalid input")
)

// Scope identifies the tenant a report belongs to. It comes only
// from verified claims via tenanttx, never from the request.
type Scope struct {
	ProviderID string
	CustomerID string
	ClusterID  string
}

// Actor resolves the acting user inside a tenant transaction.
type Actor struct {
	UserID string
	Email  string
	Role   string
	// Subject is the OIDC subject used for user resolution.
	Subject string
}

// Service generates and reads reports. It is safe for concurrent
// use; all database work runs through tenanttx.
type Service struct {
	db *sql.DB
	// NowFunc is injectable for tests. Production uses time.Now.
	NowFunc func() time.Time
}

// NewService constructs a Service over the application pool.
func NewService(db *sql.DB) *Service {
	return &Service{db: db, NowFunc: time.Now}
}

func (s *Service) now() time.Time {
	if s.NowFunc != nil {
		return s.NowFunc()
	}
	return time.Now()
}

// ActorFor resolves the acting user row for verified claims
// inside an existing transaction. The Phase 8 spec records the
// actor in audit_log and on generated rows; a claims subject
// without a users row fails closed rather than generating
// unattributed data.
func ActorFor(tx *sql.Tx, providerID, subject string) (Actor, error) {
	var actor Actor
	err := tx.QueryRow(
		`SELECT id::text, email, role FROM users
		  WHERE provider_id = $1 AND oidc_subject = $2`,
		providerID, subject,
	).Scan(&actor.UserID, &actor.Email, &actor.Role)
	if err != nil {
		return Actor{}, fmt.Errorf("resolve actor: %w", err)
	}
	actor.Subject = subject
	return actor, nil
}

// ClusterScope loads the tenant scope for a cluster inside tx,
// failing with ErrClusterNotFound when the cluster is outside
// the caller's RLS scope.
func ClusterScope(tx *sql.Tx, clusterID string) (Scope, error) {
	var scope Scope
	err := tx.QueryRow(
		`SELECT provider_id::text, customer_id::text, id::text
		   FROM clusters WHERE id = $1`, clusterID,
	).Scan(&scope.ProviderID, &scope.CustomerID, &scope.ClusterID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Scope{}, ErrClusterNotFound
		}
		return Scope{}, fmt.Errorf("load cluster scope: %w", err)
	}
	return scope, nil
}

// Report is one immutable generated revision.
type Report struct {
	ID              string          `json:"id"`
	ProviderID      string          `json:"provider_id"`
	CustomerID      string          `json:"customer_id"`
	ClusterID       string          `json:"cluster_id"`
	Title           string          `json:"title"`
	GeneratedAt     time.Time       `json:"generated_at"`
	GeneratedBy     *string         `json:"generated_by_user_id,omitempty"`
	IdempotencyKey  *string         `json:"idempotency_key,omitempty"`
	ContentVersion  string          `json:"content_version"`
	Content         json.RawMessage `json:"content"`
	SourceCollected *time.Time      `json:"source_collected_at,omitempty"`
	SourceStale     bool            `json:"source_stale"`
}

// ReportSummary is the list-view projection (no content body).
type ReportSummary struct {
	ID               string     `json:"id"`
	Title            string     `json:"title"`
	GeneratedAt      time.Time  `json:"generated_at"`
	GeneratedBy      *string    `json:"generated_by_user_id,omitempty"`
	ContentVersion   string     `json:"content_version"`
	SourceCollected  *time.Time `json:"source_collected_at,omitempty"`
	SourceStale      bool       `json:"source_stale"`
	HealthStatus     string     `json:"health_status"`
	DriftOpen        int        `json:"drift_open"`
	SecurityOpen     int        `json:"security_open"`
	UpgradeStatus    string     `json:"upgrade_status"`
}

// Schedule is a persisted report-generation schedule.
type Schedule struct {
	ID               string     `json:"id"`
	ProviderID       string     `json:"provider_id"`
	CustomerID       string     `json:"customer_id"`
	ClusterID        string     `json:"cluster_id"`
	IntervalHours    int        `json:"interval_hours"`
	Enabled          bool       `json:"enabled"`
	NextRunAt        time.Time  `json:"next_run_at"`
	CreatedBy        *string    `json:"created_by_user_id,omitempty"`
	LastReportID     *string    `json:"last_report_id,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
}

// DueSchedule is one row returned by due_report_schedules().
type DueSchedule struct {
	ScheduleID    string
	ProviderID    string
	CustomerID    string
	ClusterID     string
	IntervalHours int
	NextRunAt     time.Time
	CreatorSubject string
	CreatorRole   string
}

// ListDueSchedules reads due schedules through the SECURITY
// DEFINER function — the only cross-tenant read in the service,
// returning scope metadata only.
func (s *Service) ListDueSchedules() ([]DueSchedule, error) {
	rows, err := s.db.Query(`SELECT schedule_id::text, provider_id::text,
		customer_id::text, cluster_id::text, interval_hours, next_run_at,
		creator_subject, creator_role FROM due_report_schedules()`)
	if err != nil {
		return nil, fmt.Errorf("list due schedules: %w", err)
	}
	defer rows.Close()
	var due []DueSchedule
	for rows.Next() {
		var d DueSchedule
		if err := rows.Scan(&d.ScheduleID, &d.ProviderID, &d.CustomerID,
			&d.ClusterID, &d.IntervalHours, &d.NextRunAt,
			&d.CreatorSubject, &d.CreatorRole); err != nil {
			return nil, fmt.Errorf("scan due schedule: %w", err)
		}
		due = append(due, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list due schedules: %w", err)
	}
	return due, nil
}

// GenerateInput carries validated client input for on-demand
// generation. Title and IdempotencyKey are already trimmed and
// length-checked by the handler.
type GenerateInput struct {
	Title          string
	IdempotencyKey string
}

// GenerateInTx builds a report from stored Module 1-4 data and
// inserts it as a new immutable revision inside tx. When
// idempotencyKey is non-empty and a report with that key already
// exists for the cluster, the existing revision is returned with
// replayed=true and nothing is inserted.
func (s *Service) GenerateInTx(tx *sql.Tx, scope Scope, actor Actor, input GenerateInput, generatedAt time.Time) (Report, bool, error) {
	if input.IdempotencyKey != "" {
		var existingID string
		err := tx.QueryRow(
			`SELECT id::text FROM reports
			  WHERE cluster_id = $1 AND idempotency_key = $2`,
			scope.ClusterID, input.IdempotencyKey,
		).Scan(&existingID)
		if err == nil {
			report, err := loadReport(tx, existingID)
			if err != nil {
				return Report{}, false, err
			}
			return report, true, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return Report{}, false, fmt.Errorf("check report idempotency: %w", err)
		}
	}

	content, sourceCollected, sourceStale, err := s.buildContent(tx, scope, generatedAt)
	if err != nil {
		return Report{}, false, err
	}
	raw, err := json.Marshal(content)
	if err != nil {
		return Report{}, false, fmt.Errorf("marshal report content: %w", err)
	}

	var generatedBy any
	if actor.UserID != "" {
		generatedBy = actor.UserID
	}
	var idemKey any
	if input.IdempotencyKey != "" {
		idemKey = input.IdempotencyKey
	}
	var sourceCollectedAny any
	if sourceCollected != nil {
		sourceCollectedAny = *sourceCollected
	}

	var report Report
	var genBy, idemKeyScanned sql.NullString
	var srcCollectedScanned sql.NullTime
	err = tx.QueryRow(
		`INSERT INTO reports (provider_id, customer_id, cluster_id, title,
		                        generated_at, generated_by_user_id,
		                        idempotency_key, content_version, content,
		                        source_collected_at, source_stale)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		 RETURNING id::text, provider_id::text, customer_id::text,
		           cluster_id::text, title, generated_at,
		           generated_by_user_id::text, idempotency_key,
		           content_version, content, source_collected_at, source_stale`,
		scope.ProviderID, scope.CustomerID, scope.ClusterID, input.Title,
		generatedAt, generatedBy, idemKey, ContentVersion, raw,
		sourceCollectedAny, sourceStale,
	).Scan(&report.ID, &report.ProviderID, &report.CustomerID,
		&report.ClusterID, &report.Title, &report.GeneratedAt,
		&genBy, &idemKeyScanned,
		&report.ContentVersion, &report.Content,
		&srcCollectedScanned, &report.SourceStale)
	if err != nil {
		return Report{}, false, fmt.Errorf("insert report: %w", err)
	}
	if genBy.Valid {
		report.GeneratedBy = &genBy.String
	}
	if idemKeyScanned.Valid {
		report.IdempotencyKey = &idemKeyScanned.String
	}
	if srcCollectedScanned.Valid {
		report.SourceCollected = &srcCollectedScanned.Time
	}
	return report, false, nil
}

func loadReport(tx *sql.Tx, id string) (Report, error) {
	var report Report
	var genBy, idemKeyScanned sql.NullString
	var srcCollectedScanned sql.NullTime
	err := tx.QueryRow(
		`SELECT id::text, provider_id::text, customer_id::text, cluster_id::text,
		        title, generated_at, generated_by_user_id::text,
		        idempotency_key, content_version, content,
		        source_collected_at, source_stale
		   FROM reports WHERE id = $1`, id,
	).Scan(&report.ID, &report.ProviderID, &report.CustomerID,
		&report.ClusterID, &report.Title, &report.GeneratedAt,
		&genBy, &idemKeyScanned,
		&report.ContentVersion, &report.Content,
		&srcCollectedScanned, &report.SourceStale)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Report{}, ErrReportNotFound
		}
		return Report{}, fmt.Errorf("load report: %w", err)
	}
	if genBy.Valid {
		report.GeneratedBy = &genBy.String
	}
	if idemKeyScanned.Valid {
		report.IdempotencyKey = &idemKeyScanned.String
	}
	if srcCollectedScanned.Valid {
		report.SourceCollected = &srcCollectedScanned.Time
	}
	return report, nil
}

// WriteAudit appends an audit_log row inside tx. Actor is
// resolved from verified claims; metadata carries only ids and
// action context, never report content.
func WriteAudit(tx *sql.Tx, scope Scope, actor Actor, action, targetType, targetID string, metadata map[string]any) error {
	raw, err := json.Marshal(metadata)
	if err != nil {
		return fmt.Errorf("marshal audit metadata: %w", err)
	}
	var actorID any
	if actor.UserID != "" {
		actorID = actor.UserID
	}
	// append_audit_event is the sanctioned audit append path: it
	// validates the tenant scope against the transaction GUCs.
	// It also serves customer_viewer export audits, whose role
	// deliberately has no direct INSERT privilege on audit_log.
	_, err = tx.Exec(
		`SELECT append_audit_event($1,$2,$3,$4,$5,$6,$7,$8)`,
		scope.ProviderID, scope.CustomerID, actorID, actor.Email,
		action, targetType, targetID, raw,
	)
	if err != nil {
		return fmt.Errorf("write audit event: %w", err)
	}
	return nil
}

// EnqueueOutbox appends a notification_outbox row inside tx with
// an idempotency key; duplicate enqueue attempts are ignored.
// Rows stay pending: no delivery provider is configured in v1.
func EnqueueOutbox(tx *sql.Tx, scope Scope, eventType, subjectType, subjectID, idempotencyKey string, payload map[string]any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal outbox payload: %w", err)
	}
	_, err = tx.Exec(
		`INSERT INTO notification_outbox (provider_id, customer_id, cluster_id,
		                                  event_type, subject_type, subject_id,
		                                  payload, idempotency_key)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		 ON CONFLICT (provider_id, idempotency_key) DO NOTHING`,
		scope.ProviderID, scope.CustomerID, scope.ClusterID,
		eventType, subjectType, subjectID, raw, idempotencyKey,
	)
	if err != nil {
		return fmt.Errorf("enqueue outbox event: %w", err)
	}
	return nil
}

// ValidateTitle trims and bounds a report title.
func ValidateTitle(title string) (string, error) {
	title = strings.TrimSpace(title)
	if len(title) > MaxTitleLength {
		return "", fmt.Errorf("%w: title too long", ErrInvalidInput)
	}
	return title, nil
}

// ValidateIdempotencyKey trims and bounds an idempotency key.
func ValidateIdempotencyKey(key string) (string, error) {
	key = strings.TrimSpace(key)
	if len(key) > MaxIdempotencyKeyLength {
		return "", fmt.Errorf("%w: idempotency_key too long", ErrInvalidInput)
	}
	return key, nil
}
