// Command server is the KubeService Report API. /healthz is
// public infrastructure health; every other route requires a
// verified OIDC bearer token (KUB-40 middleware over the KUB-41
// verifier) and then a role-based permission check (KUB-42
// authz.Require) before any handler runs. Database access goes
// through the PostgreSQL pool opened from DATABASE_URL (the
// restricted kubeservice_app runtime DSN) and every query runs
// inside internal/tenanttx (KUB-43, hardened by KUB-44/KUB-47);
// handlers never query the pool directly.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	_ "github.com/lib/pq"

	"github.com/hamadalikhan8770/kubernets/services/api/internal/auth"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/authz"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/clusters"
	collectorapi "github.com/hamadalikhan8770/kubernets/services/api/internal/collector"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/drift"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/health"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/modules"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/remediation"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/reports"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/upgrade"
)

func main() {
	port := os.Getenv("API_PORT")
	if port == "" {
		port = "8080"
	}
	verifier := loadVerifier()
	db := loadDB()
	switch {
	case verifier == nil && db == nil:
		log.Printf("kubeservice-api listening on :%s (OIDC and database not configured; protected/database routes fail closed)", port)
	case verifier == nil:
		log.Printf("kubeservice-api listening on :%s (OIDC not configured; database pool open; protected routes fail closed)", port)
	case db == nil:
		log.Printf("kubeservice-api listening on :%s (OIDC bearer auth enabled; database not configured; database routes fail closed)", port)
	default:
		log.Printf("kubeservice-api listening on :%s (OIDC bearer auth and database pool enabled)", port)
	}
	// Phase 8 report scheduler: env-gated poller (default off).
	// Runs due schedules through the same tenanttx generation
	// path as on-demand reports; idempotent and recoverable.
	if os.Getenv("REPORT_SCHEDULER_ENABLED") == "true" && db != nil {
		svc := reports.NewService(db)
		go reports.StartScheduler(context.Background(), svc)
		log.Println("reports: scheduler enabled")
	}
	log.Fatal(http.ListenAndServe(":"+port, newHandler(verifier, db)))
}

// loadVerifier builds the token verifier from OIDC_* environment
// variables. On any configuration error it logs the problem and
// returns nil, leaving protected routes fail-closed (generic
// 401) while /healthz stays up. Configuration errors never
// involve token material, so logging them is safe.
func loadVerifier() *auth.Verifier {
	cfg, err := auth.ConfigFromEnv()
	if err != nil {
		log.Printf("auth disabled (fail-closed): %v", err)
		return nil
	}
	v, err := auth.NewVerifier(cfg, nil)
	if err != nil {
		log.Printf("auth disabled (fail-closed): %v", err)
		return nil
	}
	return v
}

// loadDB opens the PostgreSQL connection pool from
// DATABASE_URL. The DSN must connect as the restricted
// kubeservice_app role (see .env.example); tenanttx verifies
// the connection identity on every transaction and fails
// closed for any other role, so there is deliberately no
// fallback to a privileged connection here. Unset DATABASE_URL
// or an unreachable database returns nil — the same fail-closed
// posture as an unconfigured verifier: the server still starts,
// /healthz stays up, and database-backed routes answer 503.
func loadDB() *sql.DB {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		log.Printf("database not configured (DATABASE_URL unset); database routes fail closed")
		return nil
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		log.Printf("database disabled (fail-closed): %v", err)
		return nil
	}
	// Modest pool caps: enough concurrency for this API's
	// read-mostly surface without letting the pool exhaust the
	// database's connection budget.
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(2)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		log.Printf("database disabled (fail-closed): ping failed: %v", err)
		_ = db.Close()
		return nil
	}
	return db
}

// newHandler builds the routing table. /healthz is registered
// outside the auth middleware because probes must reach it
// before any identity exists. All other paths go through
// authentication first (unauthenticated callers get 401 before
// any 404, so route existence is not leaked) and then through
// per-route authorization (authz.Require): an authenticated
// caller without the required permission gets a generic 403.
// A nil db is valid: database-backed handlers fail closed with
// 503 while claims-only routes (e.g. /api/v1/me) keep working.
func newHandler(verifier *auth.Verifier, db *sql.DB) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok", "service": "kubeservice-api", "stage": "groundwork"})
	})

	protected := http.NewServeMux()
	protected.Handle("/api/v1/me", authz.Require(authz.PermissionMeRead)(http.HandlerFunc(meHandler)))
	// First database-backed route (KUB-49 Phase 1): JWT auth,
	// then reports.read authorization, then a tenant-scoped
	// read-only listing via tenanttx + forced RLS. Registered
	// with the GET method pattern (which also matches HEAD),
	// so unsupported methods answer 405.
	protected.Handle("GET /api/v1/clusters", authz.Require(authz.PermissionReportsRead)(clusters.NewHandler(db)))
	protected.Handle("GET /api/v1/clusters/{id}/health", authz.Require(authz.PermissionReportsRead)(health.NewHandler(db)))
	protected.Handle("GET /api/v1/clusters/{id}/drift", authz.Require(authz.PermissionReportsRead)(modules.DriftHandler(db)))
	protected.Handle("GET /api/v1/clusters/{id}/drift-baselines", authz.Require(authz.PermissionReportsRead)(drift.GetBaselineHandler(db)))
	protected.Handle("POST /api/v1/clusters/{id}/drift-baselines",
		authz.Require(authz.PermissionProviderAdminister)(drift.CreateBaselineHandler(db)))
	protected.Handle("GET /api/v1/clusters/{id}/upgrade", authz.Require(authz.PermissionReportsRead)(modules.UpgradeHandler(db)))
	protected.Handle("POST /api/v1/clusters/{id}/upgrade/evaluations",
		authz.Require(authz.PermissionProviderAdminister)(upgrade.CreateEvaluationHandler(db)))
	protected.Handle("GET /api/v1/clusters/{id}/security", authz.Require(authz.PermissionReportsRead)(modules.SecurityHandler(db)))
	protected.Handle("GET /api/v1/clusters/{id}/remediation", authz.Require(authz.PermissionReportsRead)(remediation.ListHandler(db)))
	// Phase 8 (Module 5): customer reports + remediation tracking.
	// Reads require reports.read; every write accepts data.write
	// (operator) or provider.administer (admin) via RequireAny —
	// customer_viewer holds neither and stays read-only, with the
	// SELECT-only kubeservice_viewer database role as backstop.
	reportSvc := reports.NewService(db)
	protected.Handle("POST /api/v1/clusters/{id}/reports",
		authz.RequireAny(authz.PermissionDataWrite, authz.PermissionProviderAdminister)(reports.CreateHandler(reportSvc)))
	protected.Handle("GET /api/v1/clusters/{id}/reports",
		authz.Require(authz.PermissionReportsRead)(reports.ListHandler(reportSvc)))
	protected.Handle("GET /api/v1/clusters/{id}/reports/{reportId}",
		authz.Require(authz.PermissionReportsRead)(reports.DetailHandler(reportSvc)))
	protected.Handle("GET /api/v1/clusters/{id}/reports/{reportId}/export",
		authz.Require(authz.PermissionReportsRead)(reports.ExportHandler(reportSvc)))
	protected.Handle("POST /api/v1/clusters/{id}/report-schedules",
		authz.RequireAny(authz.PermissionDataWrite, authz.PermissionProviderAdminister)(reports.CreateScheduleHandler(reportSvc)))
	protected.Handle("GET /api/v1/clusters/{id}/report-schedules",
		authz.Require(authz.PermissionReportsRead)(reports.ListSchedulesHandler(reportSvc)))
	protected.Handle("POST /api/v1/clusters/{id}/report-schedules/{scheduleId}/disable",
		authz.RequireAny(authz.PermissionDataWrite, authz.PermissionProviderAdminister)(reports.DisableScheduleHandler(reportSvc)))
	protected.Handle("POST /api/v1/clusters/{id}/remediation",
		authz.RequireAny(authz.PermissionDataWrite, authz.PermissionProviderAdminister)(remediation.CreateHandler(db)))
	protected.Handle("GET /api/v1/clusters/{id}/remediation/{itemId}",
		authz.Require(authz.PermissionReportsRead)(remediation.DetailHandler(db)))
	protected.Handle("GET /api/v1/clusters/{id}/remediation/assignees",
		authz.RequireAny(authz.PermissionDataWrite, authz.PermissionProviderAdminister)(remediation.AssigneesHandler(db)))
	protected.Handle("POST /api/v1/clusters/{id}/remediation/{itemId}/transition",
		authz.RequireAny(authz.PermissionDataWrite, authz.PermissionProviderAdminister)(remediation.TransitionHandler(db)))
	protected.Handle("POST /api/v1/clusters/{id}/remediation/{itemId}/assign",
		authz.RequireAny(authz.PermissionDataWrite, authz.PermissionProviderAdminister)(remediation.AssignHandler(db)))
	protected.Handle("POST /api/v1/clusters/{id}/remediation/{itemId}/comments",
		authz.RequireAny(authz.PermissionDataWrite, authz.PermissionProviderAdminister)(remediation.CommentHandler(db)))
	protected.Handle("POST /api/v1/clusters/{id}/remediation/{itemId}/due",
		authz.RequireAny(authz.PermissionDataWrite, authz.PermissionProviderAdminister)(remediation.DueHandler(db)))
	collectorHandler := collectorapi.NewHandler(db)
	protected.Handle("POST /api/v1/clusters/{clusterID}/collector-credentials",
		authz.Require(authz.PermissionProviderAdminister)(http.HandlerFunc(collectorHandler.CreateCredential)))
	protected.Handle("DELETE /api/v1/clusters/{clusterID}/collector-credentials/{credentialID}",
		authz.Require(authz.PermissionProviderAdminister)(http.HandlerFunc(collectorHandler.RevokeCredential)))
	mux.Handle("/", auth.Middleware(verifier)(protected))
	mux.Handle("POST /api/v1/collector/snapshots",
		collectorapi.MachineAuth(http.HandlerFunc(collectorHandler.Ingest)))
	return withCORS(mux)
}

// withCORS restricts browser callers to explicit origins. The default
// is local frontend-only; production deployments must set a fixed
// allowlist rather than use wildcard origins.
func withCORS(next http.Handler) http.Handler {
	allowed := map[string]bool{}
	value := os.Getenv("CORS_ALLOWED_ORIGINS")
	if strings.TrimSpace(value) == "" {
		value = "http://localhost:3000"
	}
	for _, origin := range strings.Split(value, ",") {
		origin = strings.TrimSpace(origin)
		if origin != "" {
			allowed[origin] = true
		}
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			if !allowed[origin] {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// meHandler echoes the verified caller's identity claims. It is
// the minimal protected surface proving the middleware wiring;
// real resources land with later modules. Claims come only from
// auth.ClaimsFromContext (post-verification), never from request
// input.
func meHandler(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFromContext(r.Context())
	if !ok {
		// Unreachable when mounted behind auth.Middleware; fail
		// closed defensively rather than guess an identity.
		writeUnauthorized(w)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"subject":     claims.Subject,
		"provider_id": claims.ProviderID,
		"customer_id": claims.CustomerID,
		"role":        claims.Role,
	})
}

func writeUnauthorized(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
}
