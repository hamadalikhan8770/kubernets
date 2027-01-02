package reports

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// SectionAvailability records how much real data backed a
// section. "available" means rows existed; "no_data" means the
// engine ran and found nothing (stated, never shown as a pass);
// "unavailable" means the source data itself is missing.
const (
	AvailabilityAvailable   = "available"
	AvailabilityNoData      = "no_data"
	AvailabilityUnavailable = "unavailable"
)

// ReportContent is the deterministic v1 report body. Field order
// follows the struct declaration for stable serialization.
type ReportContent struct {
	ContentVersion string          `json:"content_version"`
	GeneratedAt    time.Time       `json:"generated_at"`
	ProviderID     string          `json:"provider_id"`
	CustomerID     string          `json:"customer_id"`
	ClusterID      string          `json:"cluster_id"`
	Health         HealthSection   `json:"health"`
	Drift          DriftSection    `json:"drift"`
	Upgrade        UpgradeSection  `json:"upgrade"`
	Security       SecuritySection `json:"security"`
	Limitations    []string        `json:"limitations"`
}

// HealthSection mirrors Module 1's latest snapshot.
type HealthSection struct {
	Availability string         `json:"availability"`
	AsOf         *time.Time     `json:"as_of,omitempty"`
	Status       string         `json:"status,omitempty"`
	Collector    string         `json:"collector_version,omitempty"`
	Schema       string         `json:"schema_version,omitempty"`
	Stale        bool           `json:"stale"`
	Summary      map[string]any `json:"summary,omitempty"`
	Note         string         `json:"note,omitempty"`
	// SecurityCapability notes whether the latest snapshot
	// carried security metadata (Module 4 input), so absence is
	// never mistaken for a clean security result.
	SecurityCapability string `json:"security_capability,omitempty"`
}

// DriftFinding is one configuration_drift row in the report.
type DriftFinding struct {
	ID                string         `json:"id"`
	ResourceKind      string         `json:"resource_kind"`
	ResourceNamespace *string        `json:"resource_namespace,omitempty"`
	ResourceName      string         `json:"resource_name"`
	Severity          string         `json:"severity"`
	Message           string         `json:"message"`
	FindingKey        *string        `json:"finding_key,omitempty"`
	BaselineRevision  int64          `json:"baseline_revision"`
	Status            string         `json:"status"`
	DetectedAt        time.Time      `json:"detected_at"`
	LastSeenAt        *time.Time     `json:"last_seen_at,omitempty"`
	ReopenCount       int            `json:"reopen_count"`
	RemediatedAt      *time.Time     `json:"remediated_at,omitempty"`
	Expected          map[string]any `json:"expected,omitempty"`
	Observed          map[string]any `json:"observed,omitempty"`
}

// DriftSection mirrors Module 2 findings.
type DriftSection struct {
	Availability string         `json:"availability"`
	Total        int            `json:"total"`
	Open         int            `json:"open"`
	Findings     []DriftFinding `json:"findings"`
	Note         string         `json:"note,omitempty"`
}

// UpgradeSection mirrors Module 3's latest assessment.
type UpgradeSection struct {
	Availability      string          `json:"availability"`
	AsOf              *time.Time      `json:"as_of,omitempty"`
	Status            string          `json:"status,omitempty"`
	CurrentVersion    string          `json:"current_version,omitempty"`
	TargetVersion     string          `json:"target_version,omitempty"`
	Blockers          json.RawMessage `json:"blockers,omitempty"`
	Findings          json.RawMessage `json:"findings,omitempty"`
	Evidence          json.RawMessage `json:"evidence,omitempty"`
	DatasetVersion    string          `json:"dataset_version,omitempty"`
	SnapshotCollected *time.Time      `json:"snapshot_collected_at,omitempty"`
	Note              string          `json:"note,omitempty"`
}

// SecurityFinding is one security_findings row in the report.
type SecurityFinding struct {
	ID                string          `json:"id"`
	CheckID           *string         `json:"check_id,omitempty"`
	Category          string          `json:"category"`
	Severity          string          `json:"severity"`
	Title             string          `json:"title"`
	ResourceKind      string          `json:"resource_kind"`
	ResourceNamespace *string         `json:"resource_namespace,omitempty"`
	ResourceName      string          `json:"resource_name"`
	Status            string          `json:"status"`
	DetectedAt        time.Time       `json:"detected_at"`
	LastSeenAt        *time.Time      `json:"last_seen_at,omitempty"`
	ResolvedAt        *time.Time      `json:"resolved_at,omitempty"`
	ReopenCount       int             `json:"reopen_count"`
	Details           json.RawMessage `json:"details,omitempty"`
}

// SecuritySection mirrors Module 4 findings plus the capability
// caveat from the latest snapshot.
type SecuritySection struct {
	Availability string            `json:"availability"`
	Total        int               `json:"total"`
	Open         int               `json:"open"`
	Findings     []SecurityFinding `json:"findings"`
	Note         string            `json:"note,omitempty"`
}

// buildContent assembles the report from stored rows inside tx.
// It is a pure read: identical stored data at the same instant
// produces identical content (modulo generated_at).
func (s *Service) buildContent(tx *sql.Tx, scope Scope, generatedAt time.Time) (ReportContent, *time.Time, bool, error) {
	content := ReportContent{
		ContentVersion: ContentVersion,
		GeneratedAt:    generatedAt,
		ProviderID:     scope.ProviderID,
		CustomerID:     scope.CustomerID,
		ClusterID:      scope.ClusterID,
	}

	// --- Module 1: latest health snapshot (15m staleness) ---
	var (
		healthStatus, collectorVersion string
		schemaVersion                  int
		collectedAt                    time.Time
		summaryRaw                     []byte
		securityCapRaw                 []byte
	)
	err := tx.QueryRow(
		`SELECT status, collected_at, collector_version, schema_version, summary,
		        summary->'security_metadata'
		   FROM cluster_health_snapshots
		  WHERE cluster_id = $1
		  ORDER BY collected_at DESC, ingest_sequence DESC
		  LIMIT 1`, scope.ClusterID,
	).Scan(&healthStatus, &collectedAt, &collectorVersion, &schemaVersion, &summaryRaw, &securityCapRaw)
	var sourceCollected *time.Time
	sourceStale := false
	if err == sql.ErrNoRows {
		content.Health = HealthSection{
			Availability: AvailabilityUnavailable,
			Note:         "No collector health snapshot has been received for this cluster.",
		}
	} else if err != nil {
		return ReportContent{}, nil, false, fmt.Errorf("load latest health snapshot: %w", err)
	} else {
		var summary map[string]any
		_ = json.Unmarshal(summaryRaw, &summary)
		stale := generatedAt.Sub(collectedAt) > StaleAfter
		capability := "absent"
		if len(securityCapRaw) > 0 && string(securityCapRaw) != "null" {
			capability = "present"
		}
		collected := collectedAt
		content.Health = HealthSection{
			Availability:       AvailabilityAvailable,
			AsOf:               &collected,
			Status:             healthStatus,
			Collector:          collectorVersion,
			Schema:             strconv.Itoa(schemaVersion),
			Stale:              stale,
			Summary:            summary,
			SecurityCapability: capability,
		}
		sourceCollected = &collected
		sourceStale = stale
	}

	// --- Module 2: drift findings ---
	driftFindings, err := s.loadDrift(tx, scope.ClusterID)
	if err != nil {
		return ReportContent{}, nil, false, err
	}
	openDrift := 0
	for _, f := range driftFindings {
		if f.Status == "open" {
			openDrift++
		}
	}
	content.Drift = DriftSection{
		Availability: AvailabilityAvailable,
		Total:        len(driftFindings),
		Open:         openDrift,
		Findings:     driftFindings,
	}
	if len(driftFindings) == 0 {
		content.Drift.Availability = AvailabilityNoData
		content.Drift.Note = "The drift engine reported no findings for this cluster. This is not proof of a recorded baseline match — see limitations."
		content.Drift.Findings = []DriftFinding{}
	}

	// --- Module 3: latest upgrade assessment ---
	upgrade, err := s.loadUpgrade(tx, scope.ClusterID)
	if err != nil {
		return ReportContent{}, nil, false, err
	}
	content.Upgrade = upgrade

	// --- Module 4: security findings ---
	secFindings, err := s.loadSecurity(tx, scope.ClusterID)
	if err != nil {
		return ReportContent{}, nil, false, err
	}
	openSec := 0
	for _, f := range secFindings {
		if f.Status == "open" {
			openSec++
		}
	}
	content.Security = SecuritySection{
		Availability: AvailabilityAvailable,
		Total:        len(secFindings),
		Open:         openSec,
		Findings:     secFindings,
	}
	switch {
	case len(secFindings) == 0 && content.Health.SecurityCapability == "absent":
		content.Security.Availability = AvailabilityUnavailable
		content.Security.Note = "The collector did not report security metadata in the latest snapshot, so no security evaluation exists. Absence of findings must not be read as a pass."
		content.Security.Findings = []SecurityFinding{}
	case len(secFindings) == 0:
		content.Security.Availability = AvailabilityNoData
		content.Security.Note = "The security engine reported no findings in the latest evaluation window."
		content.Security.Findings = []SecurityFinding{}
	}
	if content.Health.Stale && len(secFindings) > 0 {
		content.Security.Note = strings.TrimSpace(content.Security.Note + " Latest health snapshot is stale; security findings may not reflect current state.")
	}

	content.Limitations = reportLimitations(content)
	return content, sourceCollected, sourceStale, nil
}

func reportLimitations(c ReportContent) []string {
	limitations := []string{
		"Point-in-time snapshot of stored Module 1-4 data; not a live cluster audit.",
		"No trend history is included in this report version.",
		"Remediation tracking is workflow-only: this report does not modify cluster configuration.",
	}
	if c.Health.Availability == AvailabilityUnavailable {
		limitations = append(limitations, "Collector health data is unavailable for this cluster.")
	}
	if c.Health.Stale {
		limitations = append(limitations, "The latest collector snapshot is older than the 15-minute freshness window; sections may describe stale state.")
	}
	if c.Drift.Availability == AvailabilityNoData {
		limitations = append(limitations, "No drift findings are recorded; absence of findings is not proof that desired state matches live state.")
	}
	if c.Upgrade.Availability == AvailabilityUnavailable {
		limitations = append(limitations, "No upgrade readiness assessment has been recorded for this cluster.")
	}
	if c.Security.Availability == AvailabilityUnavailable {
		limitations = append(limitations, "Security metadata was not reported by the collector, so security posture cannot be asserted from this report.")
	}
	return limitations
}

func (s *Service) loadDrift(tx *sql.Tx, clusterID string) ([]DriftFinding, error) {
	rows, err := tx.Query(
		`SELECT id::text, resource_kind, resource_namespace, resource_name,
		        severity, message, finding_key, baseline_revision, status,
		        detected_at, last_seen_at, reopen_count, remediated_at,
		        expected, observed
		   FROM configuration_drift
		  WHERE cluster_id = $1
		  ORDER BY CASE status WHEN 'open' THEN 0 ELSE 1 END,
		           detected_at DESC, id`, clusterID)
	if err != nil {
		return nil, fmt.Errorf("load drift findings: %w", err)
	}
	defer rows.Close()
	findings := []DriftFinding{}
	for rows.Next() {
		var f DriftFinding
		var namespace sql.NullString
		var findingKey sql.NullString
		var lastSeen, remediated sql.NullTime
		var expectedRaw, observedRaw []byte
		if err := rows.Scan(&f.ID, &f.ResourceKind, &namespace, &f.ResourceName,
			&f.Severity, &f.Message, &findingKey, &f.BaselineRevision,
			&f.Status, &f.DetectedAt, &lastSeen, &f.ReopenCount,
			&remediated, &expectedRaw, &observedRaw); err != nil {
			return nil, fmt.Errorf("scan drift finding: %w", err)
		}
		if namespace.Valid {
			f.ResourceNamespace = &namespace.String
		}
		if findingKey.Valid {
			f.FindingKey = &findingKey.String
		}
		if lastSeen.Valid {
			f.LastSeenAt = &lastSeen.Time
		}
		if remediated.Valid {
			f.RemediatedAt = &remediated.Time
		}
		f.Expected = decodeAnyMap(expectedRaw)
		f.Observed = decodeAnyMap(observedRaw)
		findings = append(findings, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("load drift findings: %w", err)
	}
	return findings, nil
}

func (s *Service) loadUpgrade(tx *sql.Tx, clusterID string) (UpgradeSection, error) {
	var section UpgradeSection
	var evaluatedAt time.Time
	var snapshotCollected sql.NullTime
	err := tx.QueryRow(
		`SELECT status, current_version, target_version, blockers, findings,
		        evidence, dataset_version, evaluated_at, snapshot_collected_at
		   FROM upgrade_readiness
		  WHERE cluster_id = $1
		  ORDER BY evaluated_at DESC, id DESC
		  LIMIT 1`, clusterID,
	).Scan(&section.Status, &section.CurrentVersion, &section.TargetVersion,
		&section.Blockers, &section.Findings, &section.Evidence,
		&section.DatasetVersion, &evaluatedAt, &snapshotCollected)
	if err == sql.ErrNoRows {
		section.Availability = AvailabilityUnavailable
		section.Note = "No upgrade readiness assessment has been recorded for this cluster."
		return section, nil
	}
	if err != nil {
		return UpgradeSection{}, fmt.Errorf("load latest upgrade assessment: %w", err)
	}
	section.Availability = AvailabilityAvailable
	section.AsOf = &evaluatedAt
	if snapshotCollected.Valid {
		section.SnapshotCollected = &snapshotCollected.Time
	}
	return section, nil
}

func (s *Service) loadSecurity(tx *sql.Tx, clusterID string) ([]SecurityFinding, error) {
	rows, err := tx.Query(
		`SELECT id::text, check_id, category, severity, title, resource_kind,
		        resource_namespace, resource_name, status, detected_at,
		        last_seen_at, resolved_at, reopen_count, details
		   FROM security_findings
		  WHERE cluster_id = $1
		  ORDER BY detected_at DESC, id`, clusterID)
	if err != nil {
		return nil, fmt.Errorf("load security findings: %w", err)
	}
	defer rows.Close()
	findings := []SecurityFinding{}
	for rows.Next() {
		var f SecurityFinding
		var checkID sql.NullString
		var namespace sql.NullString
		var lastSeen, resolved sql.NullTime
		if err := rows.Scan(&f.ID, &checkID, &f.Category, &f.Severity, &f.Title,
			&f.ResourceKind, &namespace, &f.ResourceName, &f.Status,
			&f.DetectedAt, &lastSeen, &resolved, &f.ReopenCount, &f.Details); err != nil {
			return nil, fmt.Errorf("scan security finding: %w", err)
		}
		if checkID.Valid {
			f.CheckID = &checkID.String
		}
		if namespace.Valid {
			f.ResourceNamespace = &namespace.String
		}
		if lastSeen.Valid {
			f.LastSeenAt = &lastSeen.Time
		}
		if resolved.Valid {
			f.ResolvedAt = &resolved.Time
		}
		findings = append(findings, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("load security findings: %w", err)
	}
	return findings, nil
}

func decodeAnyMap(raw []byte) map[string]any {
	if len(raw) == 0 {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil
	}
	return m
}
