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
	"time"

	_ "github.com/lib/pq"

	"github.com/hamadalikhan8770/kubernets/services/api/internal/auth"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/authz"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/clusters"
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
	mux.Handle("/", auth.Middleware(verifier)(protected))
	return mux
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
