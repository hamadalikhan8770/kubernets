// Package clusters implements the first database-backed API
// surface (KUB-49 Phase 1): an authenticated, tenant-scoped,
// read-only list of clusters.
//
// Security posture (unchanged from the KUB-43–KUB-47
// foundations): the handler runs its single fixed static
// SELECT (no bind parameters, no request-controlled
// interpolation) inside tenanttx.WithTxReadOnly using only the verified
// claims from the request context. Tenant scope is therefore
// decided by the tenanttx transaction-local GUCs plus forced
// PostgreSQL row-level security — provider roles see their whole
// provider, customer_viewer is additionally confined to its own
// customer by the SELECT-only kubeservice_viewer database role.
// No tenant value is ever taken from request input, and no SQL
// is built by string concatenation.
//
// The documented limitation applies in full (see
// docs/security-tenant-context-evaluation.md): custom GUCs are
// not an unforgeable boundary against arbitrary SQL executing
// as the shared kubeservice_app role. This package stays inside
// the boundary with trusted, fixed, static, read-only SQL
// (no interpolation); it does not claim SQL-injection
// resistance beyond that discipline.
//
// Mounting (done in cmd/server): the handler must sit behind
// auth.Middleware (authentication) and authz.Require (the
// reports.read permission). It additionally fails closed
// itself: no verified claims -> 401, no database pool -> 503,
// any tenanttx/database failure -> generic 500 with no data.
package clusters

import (
	"database/sql"
	"encoding/json"
	"log"
	"net/http"

	"github.com/hamadalikhan8770/kubernets/services/api/internal/auth"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/tenanttx"
)

// listClustersQuery is the only statement this package issues.
// It is a fixed string with no placeholders: tenant scope comes
// from RLS, never from a WHERE clause built out of request
// input. Ordering is deterministic (name, then id).
const listClustersQuery = `SELECT id, provider_id, customer_id, name, kube_version, region, status FROM clusters ORDER BY name, id`

// cluster is the wire representation of one clusters row.
// kube_version and region are nullable in the schema and encode
// as JSON null when unset.
type cluster struct {
	ID          string  `json:"id"`
	ProviderID  string  `json:"provider_id"`
	CustomerID  string  `json:"customer_id"`
	Name        string  `json:"name"`
	KubeVersion *string `json:"kube_version"`
	Region      *string `json:"region"`
	Status      string  `json:"status"`
}

// Handler serves the clusters endpoints. A nil DB is valid and
// fails closed with 503 (server started without DATABASE_URL).
type Handler struct {
	db *sql.DB
}

// NewHandler returns a Handler backed by db (which must connect
// as the restricted kubeservice_app role; tenanttx verifies the
// connection identity on every transaction and fails closed
// otherwise).
func NewHandler(db *sql.DB) *Handler {
	return &Handler{db: db}
}

// ServeHTTP makes Handler an http.Handler so it can sit
// directly behind authz.Require. It serves the tenant-scoped
// cluster listing (see List).
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.List(w, r)
}

// List handles GET /api/v1/clusters: the caller's tenant-scoped
// clusters as JSON. Mount it behind auth.Middleware and
// authz.Require(authz.PermissionReportsRead); register it with
// the GET method pattern so unsupported methods answer 405
// (Go's GET pattern also matches HEAD).
func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFromContext(r.Context())
	if !ok {
		// Unreachable when mounted behind auth.Middleware; fail
		// closed defensively rather than guess an identity.
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if h.db == nil {
		writeError(w, http.StatusServiceUnavailable, "service unavailable")
		return
	}

	// Initialize to a non-nil slice so an empty tenant encodes
	// as [] rather than null.
	clusters := []cluster{}
	err := tenanttx.WithTxReadOnly(r.Context(), h.db, claims, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(r.Context(), listClustersQuery)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var c cluster
			var kubeVersion, region sql.NullString
			if err := rows.Scan(&c.ID, &c.ProviderID, &c.CustomerID, &c.Name, &kubeVersion, &region, &c.Status); err != nil {
				return err
			}
			if kubeVersion.Valid {
				c.KubeVersion = &kubeVersion.String
			}
			if region.Valid {
				c.Region = &region.String
			}
			clusters = append(clusters, c)
		}
		return rows.Err()
	})
	if err != nil {
		// Server-side log only; the client gets a generic body
		// with no tenant data and no internal detail. This
		// covers identity mismatch (valid token, no provisioned
		// user), tamper detection, untrusted pool identity and
		// plain database failures — all fail closed.
		log.Printf("clusters: list failed: %v", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"clusters": clusters})
}

func writeError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}
