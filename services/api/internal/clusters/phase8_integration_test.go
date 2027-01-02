//go:build integration

package clusters_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/hamadalikhan8770/kubernets/services/api/internal/auth"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/authz"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/remediation"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/reports"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/tenanttx"
)

func phase8Mux(fixture *clFixture, db *sql.DB, svc *reports.Service) *http.ServeMux {
	mux := http.NewServeMux()
	writeAny := func(next http.Handler) http.Handler {
		return auth.Middleware(fixture.verifier)(
			authz.RequireAny(authz.PermissionDataWrite, authz.PermissionProviderAdminister)(next))
	}
	read := func(next http.Handler) http.Handler {
		return auth.Middleware(fixture.verifier)(
			authz.Require(authz.PermissionReportsRead)(next))
	}
	mux.Handle("POST /api/v1/clusters/{id}/reports", writeAny(reports.CreateHandler(svc)))
	mux.Handle("GET /api/v1/clusters/{id}/reports", read(reports.ListHandler(svc)))
	mux.Handle("GET /api/v1/clusters/{id}/reports/{reportId}", read(reports.DetailHandler(svc)))
	mux.Handle("GET /api/v1/clusters/{id}/reports/{reportId}/export", read(reports.ExportHandler(svc)))
	mux.Handle("POST /api/v1/clusters/{id}/report-schedules", writeAny(reports.CreateScheduleHandler(svc)))
	mux.Handle("GET /api/v1/clusters/{id}/report-schedules", read(reports.ListSchedulesHandler(svc)))
	mux.Handle("POST /api/v1/clusters/{id}/report-schedules/{scheduleId}/disable", writeAny(reports.DisableScheduleHandler(svc)))
	mux.Handle("GET /api/v1/clusters/{id}/remediation", read(remediation.ListHandler(db)))
	mux.Handle("POST /api/v1/clusters/{id}/remediation", writeAny(remediation.CreateHandler(db)))
	mux.Handle("GET /api/v1/clusters/{id}/remediation/{itemId}", read(remediation.DetailHandler(db)))
	mux.Handle("GET /api/v1/clusters/{id}/remediation/assignees", writeAny(remediation.AssigneesHandler(db)))
	mux.Handle("POST /api/v1/clusters/{id}/remediation/{itemId}/transition", writeAny(remediation.TransitionHandler(db)))
	mux.Handle("POST /api/v1/clusters/{id}/remediation/{itemId}/assign", writeAny(remediation.AssignHandler(db)))
	mux.Handle("POST /api/v1/clusters/{id}/remediation/{itemId}/comments", writeAny(remediation.CommentHandler(db)))
	mux.Handle("POST /api/v1/clusters/{id}/remediation/{itemId}/due", writeAny(remediation.DueHandler(db)))
	return mux
}

func p8Do(t *testing.T, handler http.Handler, method, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func p8Decode(t *testing.T, rec *httptest.ResponseRecorder, v any) {
	t.Helper()
	if err := json.Unmarshal(rec.Body.Bytes(), v); err != nil {
		t.Fatalf("decode %T: %v (body: %s)", v, err, rec.Body.String())
	}
}

func TestIntegrationPhase8ReportsAndRemediation(t *testing.T) {
	db := clSetup(t)
	super := clOpen(t, os.Getenv("TENANTTX_TEST_DATABASE_URL"))
	svc := reports.NewService(db)
	fixture := newClFixture(t)
	mux := phase8Mux(fixture, db, svc)

	admin := fixture.token(t, "cl-admin-p1", clProvider1, "", "provider_admin")
	operator := fixture.token(t, "cl-operator-p1", clProvider1, "", "provider_operator")
	viewer := fixture.token(t, "cl-viewer-c1a", clProvider1, clCustomer1a, "customer_viewer")

	// Seed Module 1-4 data: fresh alpha snapshot with security
	// capability, stale beta snapshot, one drift, one security
	// finding, one upgrade assessment.
	clExec(t, super, `
		INSERT INTO cluster_health_snapshots (provider_id, customer_id, cluster_id, collected_at, status, summary)
		VALUES ($1, $2, $3, now() - interval '2 minutes', 'healthy',
		        '{"nodes":3,"security_metadata":true,"collector_version":"0.4.0","schema_version":1}'),
		       ($1, $4, $5, now() - interval '2 hours', 'degraded',
		        '{"nodes":1}')`,
		clProvider1, clCustomer1a, clClusterAlpha, clCustomer1b, clClusterBeta)
	// collector_version/schema_version are real columns; backfill.
	clExec(t, super, `UPDATE cluster_health_snapshots SET collector_version = '0.4.0', schema_version = 1 WHERE cluster_id = $1`, clClusterAlpha)
	clExec(t, super, `
		INSERT INTO configuration_drift (provider_id, customer_id, cluster_id, resource_kind, resource_name, severity, message, status)
		VALUES ($1, $2, $3, 'Deployment', 'api', 'warning', 'replicas differ', 'open')`,
		clProvider1, clCustomer1a, clClusterAlpha)
	clExec(t, super, `
		INSERT INTO upgrade_readiness (provider_id, customer_id, cluster_id, current_version, target_version, status, blockers, findings, evidence, dataset_version, evaluated_at)
		VALUES ($1, $2, $3, '1.30.0', '1.31.0', 'blocked', '[{"id":"b1"}]', '[]', '{}', '2026-01-01', now() - interval '1 hour')`,
		clProvider1, clCustomer1a, clClusterAlpha)
	var findingID string
	clExec(t, super, `
		INSERT INTO security_findings (provider_id, customer_id, cluster_id, check_id, category, severity, title, resource_kind, resource_name, status)
		VALUES ($1, $2, $3, 'KSR-RES-001', 'resource', 'high', 'Missing CPU request', 'Pod', 'api-0', 'open')
		RETURNING id`, clProvider1, clCustomer1a, clClusterAlpha)
	// RETURNING via Exec doesn't work; fetch the id.
	if err := super.QueryRow(`SELECT id::text FROM security_findings WHERE cluster_id = $1`, clClusterAlpha).Scan(&findingID); err != nil {
		t.Fatalf("fetch security finding id: %v", err)
	}

	// Diagnostic: surface the exact write-path error (scope /
	// actor / audit) instead of a generic 503 if any component
	// regresses. Also proves the audit definer works end to end.
	t.Run("diagnose write path components", func(t *testing.T) {
		opClaims := &auth.Claims{Subject: "cl-operator-p1", ProviderID: clProvider1, Role: "provider_operator"}
		err := tenanttx.WithTx(context.Background(), db, opClaims, func(tx *sql.Tx) error {
			scope, err := reports.ClusterScope(tx, clClusterAlpha)
			if err != nil {
				return fmt.Errorf("scope: %w", err)
			}
			actor, err := reports.ActorFor(tx, clProvider1, "cl-operator-p1")
			if err != nil {
				return fmt.Errorf("actor: %w", err)
			}
			if err := reports.WriteAudit(tx, scope, actor, "report.generated", "report", clClusterAlpha, map[string]any{"diag": true}); err != nil {
				return fmt.Errorf("audit: %w", err)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("write-path diagnostic: %v", err)
		}
	})

	alphaReports := "/api/v1/clusters/" + clClusterAlpha + "/reports"

	t.Run("operator generates deterministic report with all sections", func(t *testing.T) {
		rec := p8Do(t, mux, "POST", alphaReports, operator, `{"title":"Weekly","idempotency_key":"wk-1"}`)
		if rec.Code != http.StatusCreated {
			t.Fatalf("status = %d, want 201: %s", rec.Code, rec.Body.String())
		}
		var report reports.Report
		p8Decode(t, rec, &report)
		var content reports.ReportContent
		if err := json.Unmarshal(report.Content, &content); err != nil {
			t.Fatalf("content decode: %v", err)
		}
		if content.Health.Availability != "available" || content.Health.Status != "healthy" {
			t.Fatalf("health section wrong: %+v", content.Health)
		}
		if content.Health.Stale {
			t.Fatal("fresh snapshot marked stale")
		}
		if content.Health.SecurityCapability != "present" {
			t.Fatalf("security capability = %q, want present", content.Health.SecurityCapability)
		}
		if content.Drift.Total != 1 || content.Drift.Open != 1 {
			t.Fatalf("drift counts wrong: %+v", content.Drift)
		}
		if content.Upgrade.Status != "blocked" || content.Upgrade.CurrentVersion != "1.30.0" {
			t.Fatalf("upgrade section wrong: %+v", content.Upgrade)
		}
		if content.Security.Total != 1 || content.Security.Open != 1 {
			t.Fatalf("security counts wrong: %+v", content.Security)
		}
		// Audit + outbox attribution inside the same tx.
		var audited int
		if err := super.QueryRow(`SELECT count(*) FROM audit_log WHERE action = 'report.generated' AND target_id = $1::uuid`, report.ID).Scan(&audited); err != nil {
			t.Fatal(err)
		}
		if audited != 1 {
			t.Fatalf("audit rows = %d, want 1", audited)
		}
		var pending int
		if err := super.QueryRow(`SELECT count(*) FROM notification_outbox WHERE event_type = 'report.generated' AND subject_id = $1::uuid AND status = 'pending'`, report.ID).Scan(&pending); err != nil {
			t.Fatal(err)
		}
		if pending != 1 {
			t.Fatalf("outbox pending rows = %d, want 1", pending)
		}
	})

	t.Run("idempotent replay returns existing revision", func(t *testing.T) {
		rec1 := p8Do(t, mux, "POST", alphaReports, operator, `{"idempotency_key":"wk-1"}`)
		rec2 := p8Do(t, mux, "POST", alphaReports, operator, `{"idempotency_key":"wk-1"}`)
		if rec1.Code != http.StatusOK || rec2.Code != http.StatusOK {
			t.Fatalf("replay statuses = %d, %d; want 200, 200: %s %s", rec1.Code, rec2.Code, rec1.Body.String(), rec2.Body.String())
		}
		var a, b reports.Report
		p8Decode(t, rec1, &a)
		p8Decode(t, rec2, &b)
		if a.ID != b.ID {
			t.Fatalf("replay returned different ids: %s vs %s", a.ID, b.ID)
		}
		var count int
		if err := super.QueryRow(`SELECT count(*) FROM reports WHERE cluster_id = $1 AND idempotency_key = 'wk-1'`, clClusterAlpha).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 1 {
			t.Fatalf("report rows for key = %d, want 1", count)
		}
	})

	t.Run("viewer cannot generate but can read own-tenant reports", func(t *testing.T) {
		if rec := p8Do(t, mux, "POST", alphaReports, viewer, `{}`); rec.Code != http.StatusForbidden {
			t.Fatalf("viewer generate = %d, want 403: %s", rec.Code, rec.Body.String())
		}
		rec := p8Do(t, mux, "GET", alphaReports, viewer, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("viewer list = %d: %s", rec.Code, rec.Body.String())
		}
		// Sibling customer cluster must be invisible (404).
		betaReports := "/api/v1/clusters/" + clClusterBeta + "/reports"
		if rec := p8Do(t, mux, "GET", betaReports, viewer, ""); rec.Code != http.StatusNotFound {
			t.Fatalf("viewer sibling list = %d, want 404: %s", rec.Code, rec.Body.String())
		}
		// Cross-provider cluster must be invisible too.
		gammaReports := "/api/v1/clusters/" + clClusterGamma + "/reports"
		if rec := p8Do(t, mux, "GET", gammaReports, operator, ""); rec.Code != http.StatusNotFound {
			t.Fatalf("operator cross-provider list = %d, want 404: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("admin can also generate (write-any)", func(t *testing.T) {
		rec := p8Do(t, mux, "POST", "/api/v1/clusters/"+clClusterBeta+"/reports", admin, `{"title":"Beta"}`)
		if rec.Code != http.StatusCreated {
			t.Fatalf("admin generate = %d, want 201: %s", rec.Code, rec.Body.String())
		}
		var report reports.Report
		p8Decode(t, rec, &report)
		var content reports.ReportContent
		if err := json.Unmarshal(report.Content, &content); err != nil {
			t.Fatal(err)
		}
		if !content.Health.Stale {
			t.Fatal("2-hour-old snapshot must be stale")
		}
		if content.Security.Availability != "unavailable" {
			t.Fatalf("beta security availability = %q, want unavailable (no capability)", content.Security.Availability)
		}
	})

	t.Run("exports render and are audited", func(t *testing.T) {
		rec := p8Do(t, mux, "GET", alphaReports, viewer, "")
		var list struct {
			Reports []reports.ReportSummary `json:"reports"`
		}
		p8Decode(t, rec, &list)
		if len(list.Reports) == 0 {
			t.Fatal("expected at least one report in list")
		}
		reportID := list.Reports[0].ID
		for _, format := range []string{"html", "csv"} {
			exportRec := p8Do(t, mux, "GET", alphaReports+"/"+reportID+"/export?format="+format, viewer, "")
			if exportRec.Code != http.StatusOK {
				t.Fatalf("%s export = %d: %s", format, exportRec.Code, exportRec.Body.String())
			}
			body := exportRec.Body.String()
			if format == "html" && !strings.Contains(body, "Cluster health") {
				t.Fatalf("html export missing health section:\n%.400s", body)
			}
			if format == "csv" && !strings.Contains(body, "security_finding") {
				t.Fatalf("csv export missing security section:\n%.400s", body)
			}
		}
		var exported int
		if err := super.QueryRow(`SELECT count(*) FROM audit_log WHERE action = 'report.exported' AND target_id = $1::uuid`, reportID).Scan(&exported); err != nil {
			t.Fatal(err)
		}
		if exported != 2 {
			t.Fatalf("export audit rows = %d, want 2", exported)
		}
		// Sibling-tenant export must 404.
		if rec := p8Do(t, mux, "GET", "/api/v1/clusters/"+clClusterBeta+"/reports/"+reportID+"/export", viewer, ""); rec.Code != http.StatusNotFound {
			t.Fatalf("cross-cluster export = %d, want 404", rec.Code)
		}
	})

	t.Run("reports table is immutable for the app role", func(t *testing.T) {
		if _, err := db.Exec(`UPDATE reports SET title = 'tampered' WHERE cluster_id = $1`, clClusterAlpha); err == nil {
			t.Fatal("app role UPDATE on reports succeeded; want permission denied")
		}
		if _, err := db.Exec(`DELETE FROM reports WHERE cluster_id = $1`, clClusterAlpha); err == nil {
			t.Fatal("app role DELETE on reports succeeded; want permission denied")
		}
		// The audit definer function must reject a scope that does
		// not match the transaction GUCs (here: no GUCs set at all).
		if _, err := db.Exec(`SELECT append_audit_event($1,$2,NULL,'x@y.example','report.exported','report','t','{}'::jsonb)`, clProvider1, clCustomer1a); err == nil {
			t.Fatal("append_audit_event without tenant GUCs succeeded; want scope-mismatch denial")
		}
		if _, err := db.Exec(`UPDATE remediation_events SET note = 'tampered' WHERE cluster_id = $1`, clClusterAlpha); err == nil {
			t.Fatal("app role UPDATE on remediation_events succeeded; want permission denied")
		}
	})

	// ---- remediation lifecycle ----
	alphaRem := "/api/v1/clusters/" + clClusterAlpha + "/remediation"
	var itemID string

	t.Run("create manual and finding-linked items", func(t *testing.T) {
		rec := p8Do(t, mux, "POST", alphaRem, operator,
			`{"title":"Rotate cert","description":"expiring","priority":"high"}`)
		if rec.Code != http.StatusCreated {
			t.Fatalf("manual create = %d: %s", rec.Code, rec.Body.String())
		}
		var item remediation.Item
		p8Decode(t, rec, &item)
		itemID = item.ID
		if item.Status != "open" || item.CreatedBy == nil {
			t.Fatalf("created item wrong: %+v", item)
		}

		body := fmt.Sprintf(`{"title":"Fix finding","description":"from security","priority":"critical","source_type":"security_finding","source_id":%q}`, findingID)
		rec = p8Do(t, mux, "POST", alphaRem, operator, body)
		if rec.Code != http.StatusCreated {
			t.Fatalf("finding-linked create = %d: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("invalid source and assignee references rejected", func(t *testing.T) {
		// Finding lives in alpha; referencing it from beta must fail.
		body := fmt.Sprintf(`{"title":"x","description":"y","priority":"low","source_type":"security_finding","source_id":%q}`, findingID)
		rec := p8Do(t, mux, "POST", "/api/v1/clusters/"+clClusterBeta+"/remediation", operator, body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("cross-cluster source create = %d, want 400: %s", rec.Code, rec.Body.String())
		}
		// Assignee from another provider must fail.
		rec = p8Do(t, mux, "POST", alphaRem, operator,
			fmt.Sprintf(`{"title":"x","description":"y","priority":"low","assignee_user_id":%q}`, clAdmin2))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("cross-provider assignee create = %d, want 400: %s", rec.Code, rec.Body.String())
		}
		// Viewer cannot create at all.
		rec = p8Do(t, mux, "POST", alphaRem, viewer, `{"title":"x","description":"y","priority":"low"}`)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("viewer create = %d, want 403: %s", rec.Code, rec.Body.String())
		}
	})

	transition := func(token, to, key string) *httptest.ResponseRecorder {
		body := fmt.Sprintf(`{"to_status":%q,"idempotency_key":%q}`, to, key)
		return p8Do(t, mux, "POST", alphaRem+"/"+itemID+"/transition", token, body)
	}

	t.Run("lifecycle transitions enforced with idempotent replays", func(t *testing.T) {
		// open -> resolved is illegal.
		if rec := transition(operator, "resolved", "k-bad"); rec.Code != http.StatusConflict {
			t.Fatalf("open->resolved = %d, want 409: %s", rec.Code, rec.Body.String())
		}
		// Legal path.
		for _, step := range []struct{ to, key string }{
			{"acknowledged", "k-1"}, {"blocked", "k-2"}, {"in_progress", "k-3"}, {"resolved", "k-4"},
		} {
			rec := transition(operator, step.to, step.key)
			if rec.Code != http.StatusOK {
				t.Fatalf("transition to %s = %d: %s", step.to, rec.Code, rec.Body.String())
			}
			var item remediation.Item
			p8Decode(t, rec, &item)
			if item.Status != step.to {
				t.Fatalf("status = %q, want %q", item.Status, step.to)
			}
			if step.to == "resolved" && item.ResolvedAt == nil {
				t.Fatal("resolved_at not set on resolve")
			}
		}
		// Replay of the resolve (same key, same target) is a no-op.
		var eventsBefore int
		if err := super.QueryRow(`SELECT count(*) FROM remediation_events WHERE remediation_id = $1`, itemID).Scan(&eventsBefore); err != nil {
			t.Fatal(err)
		}
		if rec := transition(operator, "resolved", "k-4"); rec.Code != http.StatusOK {
			t.Fatalf("resolve replay = %d, want 200: %s", rec.Code, rec.Body.String())
		}
		var eventsAfter int
		if err := super.QueryRow(`SELECT count(*) FROM remediation_events WHERE remediation_id = $1`, itemID).Scan(&eventsAfter); err != nil {
			t.Fatal(err)
		}
		if eventsAfter != eventsBefore {
			t.Fatalf("replay wrote events: before=%d after=%d", eventsBefore, eventsAfter)
		}
		// Reopen: resolved -> open clears resolved_at, keeps history.
		rec := transition(operator, "open", "k-5")
		if rec.Code != http.StatusOK {
			t.Fatalf("reopen = %d: %s", rec.Code, rec.Body.String())
		}
		var item remediation.Item
		p8Decode(t, rec, &item)
		if item.ResolvedAt != nil {
			t.Fatal("resolved_at not cleared on reopen")
		}
	})

	t.Run("assign, due date, comments, filters", func(t *testing.T) {
		// Assignees list: operator yes, viewer no.
		rec := p8Do(t, mux, "GET", alphaRem+"/assignees", operator, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("assignees = %d: %s", rec.Code, rec.Body.String())
		}
		var list struct {
			Assignees []remediation.Assignee `json:"assignees"`
		}
		p8Decode(t, rec, &list)
		if len(list.Assignees) != 3 {
			t.Fatalf("assignees = %d, want 3 provider-1 users", len(list.Assignees))
		}
		if rec := p8Do(t, mux, "GET", alphaRem+"/assignees", viewer, ""); rec.Code != http.StatusForbidden {
			t.Fatalf("viewer assignees = %d, want 403", rec.Code)
		}

		// Assign to admin1 (same provider) by operator.
		rec = p8Do(t, mux, "POST", alphaRem+"/"+itemID+"/assign", operator,
			fmt.Sprintf(`{"assignee_user_id":%q}`, clAdmin1))
		if rec.Code != http.StatusOK {
			t.Fatalf("assign = %d: %s", rec.Code, rec.Body.String())
		}
		// Due date in the past -> overdue filter finds it.
		past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
		rec = p8Do(t, mux, "POST", alphaRem+"/"+itemID+"/due", operator,
			fmt.Sprintf(`{"due_at":%q}`, past))
		if rec.Code != http.StatusOK {
			t.Fatalf("due = %d: %s", rec.Code, rec.Body.String())
		}
		rec = p8Do(t, mux, "GET", alphaRem+"?overdue=true&status=open", operator, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("overdue filter = %d: %s", rec.Code, rec.Body.String())
		}
		var filtered struct {
			Items []remediation.Item `json:"items"`
		}
		p8Decode(t, rec, &filtered)
		found := false
		for _, it := range filtered.Items {
			if it.ID == itemID {
				found = true
			}
		}
		if !found {
			t.Fatalf("overdue+open filter missed item %s: %+v", itemID, filtered.Items)
		}

		// Comment + detail history.
		rec = p8Do(t, mux, "POST", alphaRem+"/"+itemID+"/comments", operator, `{"body":"looking into it"}`)
		if rec.Code != http.StatusCreated {
			t.Fatalf("comment = %d: %s", rec.Code, rec.Body.String())
		}
		rec = p8Do(t, mux, "GET", alphaRem+"/"+itemID, viewer, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("detail = %d: %s", rec.Code, rec.Body.String())
		}
		var detail struct {
			Item   remediation.Item    `json:"item"`
			Events []remediation.Event `json:"events"`
		}
		p8Decode(t, rec, &detail)
		types := map[string]int{}
		for _, ev := range detail.Events {
			types[ev.EventType]++
		}
		for _, want := range []string{"created", "status_changed", "assigned", "commented", "due_changed"} {
			if types[want] == 0 {
				t.Errorf("history missing %q events: %v", want, types)
			}
		}
		// Audit attribution: every mutation recorded.
		for _, action := range []string{"remediation.created", "remediation.status_changed", "remediation.assigned", "remediation.commented", "remediation.due_changed"} {
			var n int
			if err := super.QueryRow(`SELECT count(*) FROM audit_log WHERE action = $1 AND target_id = $2::uuid`, action, itemID).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n == 0 {
				t.Errorf("audit action %q missing for item", action)
			}
		}
		// Viewer cannot mutate.
		if rec := transition(viewer, "acknowledged", "kv"); rec.Code != http.StatusForbidden {
			t.Fatalf("viewer transition = %d, want 403", rec.Code)
		}
		// Sibling cluster detail must 404 for viewer.
		if rec := p8Do(t, mux, "GET", "/api/v1/clusters/"+clClusterBeta+"/remediation/"+itemID, viewer, ""); rec.Code != http.StatusNotFound {
			t.Fatalf("sibling detail = %d, want 404", rec.Code)
		}
	})

	t.Run("dismissed is terminal and rejects comments", func(t *testing.T) {
		rec := p8Do(t, mux, "POST", alphaRem, operator, `{"title":"temp","description":"d","priority":"low"}`)
		var item remediation.Item
		p8Decode(t, rec, &item)
		body := fmt.Sprintf(`{"to_status":"dismissed"}`)
		rec = p8Do(t, mux, "POST", alphaRem+"/"+item.ID+"/transition", operator, body)
		if rec.Code != http.StatusOK {
			t.Fatalf("dismiss = %d: %s", rec.Code, rec.Body.String())
		}
		rec = p8Do(t, mux, "POST", alphaRem+"/"+item.ID+"/comments", operator, `{"body":"note"}`)
		if rec.Code != http.StatusConflict {
			t.Fatalf("comment on dismissed = %d, want 409: %s", rec.Code, rec.Body.String())
		}
		rec = p8Do(t, mux, "POST", alphaRem+"/"+item.ID+"/transition", operator, `{"to_status":"open"}`)
		if rec.Code != http.StatusConflict {
			t.Fatalf("dismissed->open = %d, want 409: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("scheduled generation is idempotent and advances", func(t *testing.T) {
		rec := p8Do(t, mux, "POST", "/api/v1/clusters/"+clClusterAlpha+"/report-schedules", operator,
			`{"interval_hours":24}`)
		if rec.Code != http.StatusCreated {
			t.Fatalf("schedule create = %d: %s", rec.Code, rec.Body.String())
		}
		var schedule reports.Schedule
		p8Decode(t, rec, &schedule)
		// Make it due now; capture the exact instant for replay.
		clExec(t, super, `UPDATE report_schedules SET next_run_at = now() - interval '1 minute' WHERE id = $1`, schedule.ID)
		var dueInstant time.Time
		if err := super.QueryRow(`SELECT next_run_at FROM report_schedules WHERE id = $1`, schedule.ID).Scan(&dueInstant); err != nil {
			t.Fatal(err)
		}

		due, err := svc.ListDueSchedules()
		if err != nil {
			t.Fatalf("ListDueSchedules: %v", err)
		}
		mine := 0
		for _, d := range due {
			if d.ScheduleID == schedule.ID {
				mine++
				if err := svc.RunDueSchedule(context.Background(), d); err != nil {
					t.Fatalf("RunDueSchedule: %v", err)
				}
			}
		}
		if mine != 1 {
			t.Fatalf("schedule found %d times in due list", mine)
		}
		var reportCount int
		if err := super.QueryRow(`SELECT count(*) FROM reports WHERE cluster_id = $1 AND idempotency_key LIKE 'schedule:%'`, clClusterAlpha).Scan(&reportCount); err != nil {
			t.Fatal(err)
		}
		if reportCount != 1 {
			t.Fatalf("scheduled reports = %d, want 1", reportCount)
		}
		var nextRun time.Time
		var lastReport sql.NullString
		if err := super.QueryRow(`SELECT next_run_at, last_report_id::text FROM report_schedules WHERE id = $1`, schedule.ID).Scan(&nextRun, &lastReport); err != nil {
			t.Fatal(err)
		}
		if !nextRun.After(time.Now().Add(23 * time.Hour)) {
			t.Fatalf("next_run_at not advanced by interval: %v", nextRun)
		}
		if !lastReport.Valid {
			t.Fatal("last_report_id not recorded")
		}
		// Replay: reset next_run_at to the same instant; the
		// idempotency key must prevent a duplicate report.
		clExec(t, super, `UPDATE report_schedules SET next_run_at = $2, last_report_id = NULL WHERE id = $1`, schedule.ID, dueInstant)
		due, err = svc.ListDueSchedules()
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range due {
			if d.ScheduleID == schedule.ID {
				if err := svc.RunDueSchedule(context.Background(), d); err != nil {
					t.Fatalf("replay RunDueSchedule: %v", err)
				}
			}
		}
		if err := super.QueryRow(`SELECT count(*) FROM reports WHERE cluster_id = $1 AND idempotency_key LIKE 'schedule:%'`, clClusterAlpha).Scan(&reportCount); err != nil {
			t.Fatal(err)
		}
		if reportCount != 1 {
			t.Fatalf("after replay scheduled reports = %d, want 1 (duplicate generated)", reportCount)
		}
		// Disable works and is idempotent.
		path := "/api/v1/clusters/" + clClusterAlpha + "/report-schedules/" + schedule.ID + "/disable"
		for i := 0; i < 2; i++ {
			if rec := p8Do(t, mux, "POST", path, operator, ""); rec.Code != http.StatusOK {
				t.Fatalf("disable #%d = %d: %s", i, rec.Code, rec.Body.String())
			}
		}
		var enabled bool
		if err := super.QueryRow(`SELECT enabled FROM report_schedules WHERE id = $1`, schedule.ID).Scan(&enabled); err != nil {
			t.Fatal(err)
		}
		if enabled {
			t.Fatal("schedule still enabled after disable")
		}
	})
}
