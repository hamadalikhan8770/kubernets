package reports

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hamadalikhan8770/kubernets/services/api/internal/auth"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/tenanttx"
	"github.com/hamadalikhan8770/kubernets/services/collector/contract"
)

const maxReportRequestBytes = 64 * 1024

// DefaultListLimit and MaxListLimit bound report history queries.
const (
	DefaultListLimit = 50
	MaxListLimit     = 100
)

// ---- on-demand generation ----

type generateRequest struct {
	Title          *string `json:"title"`
	IdempotencyKey *string `json:"idempotency_key"`
}

// CreateHandler generates a report on demand (write-any:
// data.write or provider.administer). It is idempotent when an
// idempotency_key is supplied: replays return the existing
// revision with 200 instead of inserting a duplicate.
func CreateHandler(svc *Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := auth.ClaimsFromContext(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if svc.db == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable")
			return
		}
		clusterID := r.PathValue("id")
		if !contract.IsUUID(clusterID) {
			writeError(w, http.StatusBadRequest, "invalid_cluster_id")
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxReportRequestBytes+1))
		if err != nil || len(body) > maxReportRequestBytes {
			writeError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		var req generateRequest
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		title := ""
		if req.Title != nil {
			title, err = ValidateTitle(*req.Title)
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid_request")
				return
			}
		}
		idemKey := ""
		if req.IdempotencyKey != nil {
			idemKey, err = ValidateIdempotencyKey(*req.IdempotencyKey)
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid_request")
				return
			}
		}

		var created Report
		var replayed bool
		err = tenanttx.WithTx(r.Context(), svc.db, claims, func(tx *sql.Tx) error {
			scope, err := ClusterScope(tx, clusterID)
			if err != nil {
				return err
			}
			actor, err := ActorFor(tx, claims.ProviderID, claims.Subject)
			if err != nil {
				return err
			}
			generatedAt := svc.now()
			report, isReplay, err := svc.GenerateInTx(tx, scope, actor,
				GenerateInput{Title: title, IdempotencyKey: idemKey}, generatedAt)
			if err != nil {
				return err
			}
			replayed = isReplay
			if !isReplay {
				if err := WriteAudit(tx, scope, actor, "report.generated",
					"report", report.ID, map[string]any{
						"cluster_id": scope.ClusterID,
						"on_demand":  true,
					}); err != nil {
					return err
				}
				if err := EnqueueOutbox(tx, scope, "report.generated", "report",
					report.ID, "report.generated:"+report.ID, map[string]any{
						"report_id":  report.ID,
						"cluster_id": scope.ClusterID,
					}); err != nil {
					return err
				}
			}
			created = report
			return nil
		})
		if err != nil {
			writeServiceError(w, err)
			return
		}
		status := http.StatusCreated
		if replayed {
			status = http.StatusOK
		}
		writeJSON(w, status, created)
	})
}

// ---- list / detail ----

// ListHandler returns report history (metadata only, newest
// first). Query: ?limit= (bounded).
func ListHandler(svc *Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := auth.ClaimsFromContext(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if svc.db == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable")
			return
		}
		clusterID := r.PathValue("id")
		if !contract.IsUUID(clusterID) {
			writeError(w, http.StatusBadRequest, "invalid_cluster_id")
			return
		}
		limit, err := parseLimit(r.URL.Query().Get("limit"))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_limit")
			return
		}

		var summaries []ReportSummary
		err = tenanttx.WithTxReadOnly(r.Context(), svc.db, claims, func(tx *sql.Tx) error {
			if _, err := ClusterScope(tx, clusterID); err != nil {
				return err
			}
			rows, err := tx.QueryContext(r.Context(),
				`SELECT id::text, title, generated_at, generated_by_user_id::text,
				        content_version, source_collected_at, source_stale, content
				   FROM reports
				  WHERE cluster_id = $1
				  ORDER BY generated_at DESC, id DESC
				  LIMIT $2`, clusterID, limit)
			if err != nil {
				return err
			}
			defer rows.Close()
			summaries = []ReportSummary{}
			for rows.Next() {
				var sum ReportSummary
				var raw []byte
				var genBy sql.NullString
				var srcCollected sql.NullTime
				if err := rows.Scan(&sum.ID, &sum.Title, &sum.GeneratedAt,
					&genBy, &sum.ContentVersion,
					&srcCollected, &sum.SourceStale, &raw); err != nil {
					return err
				}
				if genBy.Valid {
					sum.GeneratedBy = &genBy.String
				}
				if srcCollected.Valid {
					sum.SourceCollected = &srcCollected.Time
				}
				var content ReportContent
				if err := json.Unmarshal(raw, &content); err == nil {
					sum.HealthStatus = content.Health.Status
					sum.DriftOpen = content.Drift.Open
					sum.SecurityOpen = content.Security.Open
					sum.UpgradeStatus = content.Upgrade.Status
				}
				summaries = append(summaries, sum)
			}
			return rows.Err()
		})
		if err != nil {
			writeServiceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"reports": summaries})
	})
}

// DetailHandler returns one stored report revision.
func DetailHandler(svc *Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := auth.ClaimsFromContext(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if svc.db == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable")
			return
		}
		clusterID := r.PathValue("id")
		reportID := r.PathValue("reportId")
		if !contract.IsUUID(clusterID) || !contract.IsUUID(reportID) {
			writeError(w, http.StatusBadRequest, "invalid_id")
			return
		}
		var report Report
		err := tenanttx.WithTxReadOnly(r.Context(), svc.db, claims, func(tx *sql.Tx) error {
			if _, err := ClusterScope(tx, clusterID); err != nil {
				return err
			}
			return loadReportInCluster(tx, clusterID, reportID, &report)
		})
		if err != nil {
			writeServiceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, report)
	})
}

// ---- export ----

// ExportHandler renders a stored revision as an HTML or CSV
// attachment. Every export is audited. Format comes from the
// ?format= query parameter (html default).
func ExportHandler(svc *Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := auth.ClaimsFromContext(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if svc.db == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable")
			return
		}
		clusterID := r.PathValue("id")
		reportID := r.PathValue("reportId")
		if !contract.IsUUID(clusterID) || !contract.IsUUID(reportID) {
			writeError(w, http.StatusBadRequest, "invalid_id")
			return
		}
		format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
		if format == "" {
			format = "html"
		}
		if format != "html" && format != "csv" {
			writeError(w, http.StatusBadRequest, "invalid_format")
			return
		}

		var report Report
		err := tenanttx.WithTx(r.Context(), svc.db, claims, func(tx *sql.Tx) error {
			scope, err := ClusterScope(tx, clusterID)
			if err != nil {
				return err
			}
			if err := loadReportInCluster(tx, clusterID, reportID, &report); err != nil {
				return err
			}
			actor, err := ActorFor(tx, claims.ProviderID, claims.Subject)
			if err != nil {
				return err
			}
			return WriteAudit(tx, scope, actor, "report.exported",
				"report", report.ID, map[string]any{
					"format":     format,
					"cluster_id": scope.ClusterID,
				})
		})
		if err != nil {
			writeServiceError(w, err)
			return
		}

		var content ReportContent
		if err := json.Unmarshal(report.Content, &content); err != nil {
			writeError(w, http.StatusInternalServerError, "export_failed")
			return
		}
		base := "report-" + report.ID
		if format == "csv" {
			data, err := RenderCSV(content)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "export_failed")
				return
			}
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			w.Header().Set("Content-Disposition",
				`attachment; filename="`+base+`.csv"`)
			_, _ = w.Write(data)
			return
		}
		html := RenderHTML(content, report.Title)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition",
			`attachment; filename="`+base+`.html"`)
		_, _ = io.WriteString(w, html)
	})
}

func loadReportInCluster(tx *sql.Tx, clusterID, reportID string, out *Report) error {
	var genBy, idemKeyScanned sql.NullString
	var srcCollectedScanned sql.NullTime
	err := tx.QueryRow(
		`SELECT id::text, provider_id::text, customer_id::text, cluster_id::text,
		        title, generated_at, generated_by_user_id::text,
		        idempotency_key, content_version, content,
		        source_collected_at, source_stale
		   FROM reports WHERE id = $1 AND cluster_id = $2`, reportID, clusterID,
	).Scan(&out.ID, &out.ProviderID, &out.CustomerID, &out.ClusterID,
		&out.Title, &out.GeneratedAt, &genBy, &idemKeyScanned,
		&out.ContentVersion, &out.Content, &srcCollectedScanned, &out.SourceStale)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrReportNotFound
		}
		return err
	}
	if genBy.Valid {
		out.GeneratedBy = &genBy.String
	}
	if idemKeyScanned.Valid {
		out.IdempotencyKey = &idemKeyScanned.String
	}
	if srcCollectedScanned.Valid {
		out.SourceCollected = &srcCollectedScanned.Time
	}
	return nil
}

// ---- schedules ----

type scheduleRequest struct {
	IntervalHours *int       `json:"interval_hours"`
	NextRunAt     *time.Time `json:"next_run_at"`
}

// CreateScheduleHandler persists a generation schedule (write-any).
func CreateScheduleHandler(svc *Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := auth.ClaimsFromContext(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if svc.db == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable")
			return
		}
		clusterID := r.PathValue("id")
		if !contract.IsUUID(clusterID) {
			writeError(w, http.StatusBadRequest, "invalid_cluster_id")
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxReportRequestBytes+1))
		if err != nil || len(body) > maxReportRequestBytes {
			writeError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		var req scheduleRequest
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil || req.IntervalHours == nil {
			writeError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		if *req.IntervalHours < 1 || *req.IntervalHours > 8760 {
			writeError(w, http.StatusBadRequest, "invalid_interval_hours")
			return
		}
		nextRun := svc.now().Add(time.Duration(*req.IntervalHours) * time.Hour)
		if req.NextRunAt != nil {
			nextRun = *req.NextRunAt
		}

		var schedule Schedule
		var createdByScanned, lastReportScanned sql.NullString
		err = tenanttx.WithTx(r.Context(), svc.db, claims, func(tx *sql.Tx) error {
			scope, err := ClusterScope(tx, clusterID)
			if err != nil {
				return err
			}
			actor, err := ActorFor(tx, claims.ProviderID, claims.Subject)
			if err != nil {
				return err
			}
			err = tx.QueryRow(
				`INSERT INTO report_schedules (provider_id, customer_id, cluster_id,
				                                interval_hours, next_run_at, created_by_user_id)
				 VALUES ($1,$2,$3,$4,$5,$6)
				 RETURNING id::text, provider_id::text, customer_id::text,
				           cluster_id::text, interval_hours, enabled, next_run_at,
				           created_by_user_id::text, last_report_id::text,
				           created_at`,
				scope.ProviderID, scope.CustomerID, scope.ClusterID,
				*req.IntervalHours, nextRun, actor.UserID,
			).Scan(&schedule.ID, &schedule.ProviderID, &schedule.CustomerID,
				&schedule.ClusterID, &schedule.IntervalHours, &schedule.Enabled,
				&schedule.NextRunAt, &createdByScanned, &lastReportScanned,
				&schedule.CreatedAt)
			if err != nil {
				return err
			}
			if createdByScanned.Valid {
				schedule.CreatedBy = &createdByScanned.String
			}
			if lastReportScanned.Valid {
				schedule.LastReportID = &lastReportScanned.String
			}
			return WriteAudit(tx, scope, actor, "report_schedule.created",
				"report_schedule", schedule.ID, map[string]any{
					"cluster_id":     scope.ClusterID,
					"interval_hours": *req.IntervalHours,
				})
		})
		if err != nil {
			writeServiceError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, schedule)
	})
}

// ListSchedulesHandler returns schedules for the cluster.
func ListSchedulesHandler(svc *Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := auth.ClaimsFromContext(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if svc.db == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable")
			return
		}
		clusterID := r.PathValue("id")
		if !contract.IsUUID(clusterID) {
			writeError(w, http.StatusBadRequest, "invalid_cluster_id")
			return
		}
		var schedules []Schedule
		err := tenanttx.WithTxReadOnly(r.Context(), svc.db, claims, func(tx *sql.Tx) error {
			if _, err := ClusterScope(tx, clusterID); err != nil {
				return err
			}
			rows, err := tx.QueryContext(r.Context(),
				`SELECT id::text, provider_id::text, customer_id::text,
				        cluster_id::text, interval_hours, enabled, next_run_at,
				        created_by_user_id::text, last_report_id::text, created_at
				   FROM report_schedules
				  WHERE cluster_id = $1
				  ORDER BY created_at DESC, id DESC`, clusterID)
			if err != nil {
				return err
			}
			defer rows.Close()
			schedules = []Schedule{}
			for rows.Next() {
				var sc Schedule
				var createdByScanned, lastReportScanned sql.NullString
				if err := rows.Scan(&sc.ID, &sc.ProviderID, &sc.CustomerID,
					&sc.ClusterID, &sc.IntervalHours, &sc.Enabled, &sc.NextRunAt,
					&createdByScanned, &lastReportScanned, &sc.CreatedAt); err != nil {
					return err
				}
				if createdByScanned.Valid {
					sc.CreatedBy = &createdByScanned.String
				}
				if lastReportScanned.Valid {
					sc.LastReportID = &lastReportScanned.String
				}
				schedules = append(schedules, sc)
			}
			return rows.Err()
		})
		if err != nil {
			writeServiceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"schedules": schedules})
	})
}

// DisableScheduleHandler disables a schedule (write-any).
// Disabling is idempotent: disabling an already-disabled
// schedule succeeds without changes.
func DisableScheduleHandler(svc *Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := auth.ClaimsFromContext(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if svc.db == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable")
			return
		}
		clusterID := r.PathValue("id")
		scheduleID := r.PathValue("scheduleId")
		if !contract.IsUUID(clusterID) || !contract.IsUUID(scheduleID) {
			writeError(w, http.StatusBadRequest, "invalid_id")
			return
		}
		var schedule Schedule
		var createdByScanned, lastReportScanned sql.NullString
		err := tenanttx.WithTx(r.Context(), svc.db, claims, func(tx *sql.Tx) error {
			scope, err := ClusterScope(tx, clusterID)
			if err != nil {
				return err
			}
			actor, err := ActorFor(tx, claims.ProviderID, claims.Subject)
			if err != nil {
				return err
			}
			var wasEnabled bool
			err = tx.QueryRow(
				`SELECT enabled FROM report_schedules
				  WHERE id = $1 AND cluster_id = $2 FOR UPDATE`,
				scheduleID, clusterID).Scan(&wasEnabled)
			if err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return ErrScheduleNotFound
				}
				return err
			}
			if wasEnabled {
				if _, err := tx.Exec(
					`UPDATE report_schedules SET enabled = false
					  WHERE id = $1 AND cluster_id = $2`,
					scheduleID, clusterID); err != nil {
					return err
				}
				if err := WriteAudit(tx, scope, actor, "report_schedule.disabled",
					"report_schedule", scheduleID, map[string]any{
						"cluster_id": scope.ClusterID,
					}); err != nil {
					return err
				}
			}
			err = tx.QueryRow(
				`SELECT id::text, provider_id::text, customer_id::text,
				        cluster_id::text, interval_hours, enabled, next_run_at,
				        created_by_user_id::text, last_report_id::text, created_at
				   FROM report_schedules WHERE id = $1 AND cluster_id = $2`,
				scheduleID, clusterID).Scan(&schedule.ID, &schedule.ProviderID,
				&schedule.CustomerID, &schedule.ClusterID, &schedule.IntervalHours,
				&schedule.Enabled, &schedule.NextRunAt, &createdByScanned,
				&lastReportScanned, &schedule.CreatedAt)
			if err != nil {
				return err
			}
			if createdByScanned.Valid {
				schedule.CreatedBy = &createdByScanned.String
			}
			if lastReportScanned.Valid {
				schedule.LastReportID = &lastReportScanned.String
			}
			return nil
		})
		if err != nil {
			writeServiceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, schedule)
	})
}

func parseLimit(raw string) (int, error) {
	if raw == "" {
		return DefaultListLimit, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > MaxListLimit {
		return 0, ErrInvalidInput
	}
	return n, nil
}

func writeServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrClusterNotFound), errors.Is(err, ErrReportNotFound),
		errors.Is(err, ErrScheduleNotFound):
		writeError(w, http.StatusNotFound, "not_found")
	case errors.Is(err, ErrInvalidInput):
		writeError(w, http.StatusBadRequest, "invalid_request")
	default:
		log.Printf("reports: service error: %v", err)
		writeError(w, http.StatusServiceUnavailable, "service_unavailable")
	}
}

func writeError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
