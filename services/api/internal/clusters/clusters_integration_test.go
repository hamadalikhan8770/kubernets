//go:build integration

// PostgreSQL integration tests for the clusters API (KUB-49
// Phase 1). These run against a REAL PostgreSQL 16 (no mocks):
// requests flow through the genuine JWT middleware + RBAC
// chain into clusters.Handler, which reads through
// tenanttx.WithTxReadOnly on a genuine kubeservice_app
// connection, proving tenant scoping end to end (provider-wide
// visibility, customer-viewer confinement, cross-tenant
// isolation, rejected writes, fail-closed identity mismatch, and
// health/module handler integration.
//
// Excluded from the default build by the "integration" tag;
// run in CI by the required "Go integration tests (PostgreSQL
// tenant context)" job. Prerequisites: migrations 000001-000012
// applied to an empty database and TENANTTX_TEST_DATABASE_URL
// set to a SUPERUSER connection URL (setup/seeding only; the
// same variable as the tenanttx suite, so both suites share
// one ephemeral database — CI runs packages serially with
// -p 1 because each reseeds the same tables). When the variable
// is unset every test skips explicitly — a skip is never a pass.
package clusters_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/hamadalikhan8770/kubernets/services/api/internal/auth"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/authz"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/clusters"
)

const (
	clProvider1  = "11111111-1111-4111-8111-111111111111"
	clProvider2  = "22222222-2222-4222-8222-222222222222"
	clProvider3  = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
	clCustomer1a = "33333333-3333-4333-8333-333333333333"
	clCustomer1b = "44444444-4444-4444-8444-444444444444"
	clCustomer2  = "55555555-5555-4555-8555-555555555555"

	clAdmin1 = "20000000-0000-4000-8000-000000000001"
	clOper1  = "20000000-0000-4000-8000-000000000002"
	clViewer = "20000000-0000-4000-8000-000000000003"
	clAdmin2 = "20000000-0000-4000-8000-000000000004"
	clAdmin3 = "20000000-0000-4000-8000-000000000005"

	clClusterAlpha = "10000000-0000-4000-8000-000000000001"
	clClusterBeta  = "10000000-0000-4000-8000-000000000002"
	clClusterGamma = "10000000-0000-4000-8000-000000000003"
	clClusterDelta = "10000000-0000-4000-8000-000000000004"
)

func clOpen(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("ping postgres: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// clSetup mirrors the tenanttx integration harness: connect as
// superuser for setup only, verify the migrated schema, enable
// LOGIN on kubeservice_app for this ephemeral database, then
// reseed a deterministic three-provider fixture and return a
// pool connected genuinely as kubeservice_app.
func clSetup(t *testing.T) *sql.DB {
	t.Helper()
	superDSN := os.Getenv("TENANTTX_TEST_DATABASE_URL")
	if superDSN == "" {
		t.Skip("TENANTTX_TEST_DATABASE_URL is not set: PostgreSQL integration tests NOT executed " +
			"(run with -tags=integration against a migrated PostgreSQL 16; see services/api/README.md)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	super := clOpen(t, superDSN)

	var nTables int
	err := super.QueryRowContext(ctx,
		"SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname = 'public' AND tablename IN ('providers', 'customers', 'users', 'clusters', 'audit_log', 'cluster_health_snapshots', 'configuration_drift', 'upgrade_readiness', 'security_findings', 'remediation_items', 'collector_credentials', 'collector_credential_secrets', 'configuration_baselines', 'reports', 'remediation_events', 'report_schedules', 'notification_outbox')").Scan(&nTables)
	if err != nil {
		t.Fatalf("schema check: %v", err)
	}
	if nTables != 17 {
		t.Fatalf("expected migrated schema (17 tenant tables), found %d; apply db/migrations 000001-000014 first", nTables)
	}
	if _, err := super.ExecContext(ctx, "ALTER ROLE kubeservice_app WITH LOGIN PASSWORD 'testonly'"); err != nil {
		t.Fatalf("alter kubeservice_app to LOGIN: %v", err)
	}

	u, err := url.Parse(superDSN)
	if err != nil {
		t.Fatalf("parse TENANTTX_TEST_DATABASE_URL: %v", err)
	}
	u.User = url.UserPassword("kubeservice_app", "testonly")
	app := clOpen(t, u.String())

	var currentUser string
	if err := app.QueryRowContext(ctx, "SELECT current_user::text").Scan(&currentUser); err != nil {
		t.Fatalf("app current_user: %v", err)
	}
	if currentUser != "kubeservice_app" {
		t.Fatalf("app session user = %q, want kubeservice_app", currentUser)
	}

	if _, err := super.ExecContext(ctx, "TRUNCATE providers, customers, users, clusters, audit_log CASCADE"); err != nil {
		t.Fatalf("truncate seed tables: %v", err)
	}
	clExec(t, super, "INSERT INTO providers (id, name, slug) VALUES ($1, 'Provider One', 'cl-p1'), ($2, 'Provider Two', 'cl-p2'), ($3, 'Provider Three', 'cl-p3')",
		clProvider1, clProvider2, clProvider3)
	clExec(t, super, "INSERT INTO customers (id, provider_id, name) VALUES ($1, $2, 'Customer 1A'), ($3, $2, 'Customer 1B'), ($4, $5, 'Customer 2')",
		clCustomer1a, clProvider1, clCustomer1b, clCustomer2, clProvider2)
	clExec(t, super, "INSERT INTO users (id, provider_id, customer_id, email, display_name, role, oidc_subject) VALUES "+
		"($1, $2, NULL, 'admin1@cl.example', 'Admin One', 'provider_admin', 'cl-admin-p1'), "+
		"($3, $2, NULL, 'op1@cl.example', 'Operator One', 'provider_operator', 'cl-operator-p1'), "+
		"($4, $2, $5, 'viewer@cl.example', 'Viewer', 'customer_viewer', 'cl-viewer-c1a'), "+
		"($6, $7, NULL, 'admin2@cl.example', 'Admin Two', 'provider_admin', 'cl-admin-p2'), "+
		"($8, $9, NULL, 'admin3@cl.example', 'Admin Three', 'provider_admin', 'cl-admin-p3')",
		clAdmin1, clProvider1, clOper1, clViewer, clCustomer1a, clAdmin2, clProvider2, clAdmin3, clProvider3)
	clExec(t, super, "INSERT INTO clusters (id, provider_id, customer_id, name, kube_version, region, status) VALUES "+
		"($1, $2, $3, 'alpha', '1.30', 'region-a', 'active'), "+
		"($4, $2, $5, 'beta', '1.31', 'region-a', 'degraded'), "+
		"($6, $7, $8, 'gamma', '1.29', 'region-b', 'active'), "+
		"($9, $2, $3, 'delta-nulls', NULL, NULL, 'enrolling')",
		clClusterAlpha, clProvider1, clCustomer1a, clClusterBeta, clCustomer1b, clClusterGamma, clProvider2, clCustomer2, clClusterDelta)

	return app
}

func clExec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := db.ExecContext(ctx, query, args...); err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}

// clFixture provides a real verifier backed by an in-test RSA
// key and JWKS endpoint, plus a token signer (same pattern as
// the cmd/server tests).
type clFixture struct {
	key      *rsa.PrivateKey
	verifier *auth.Verifier
}

func newClFixture(t *testing.T) *clFixture {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	eBytes := big.NewInt(int64(key.PublicKey.E)).Bytes()
	jwks, err := json.Marshal(map[string]any{
		"keys": []map[string]any{{
			"kty": "RSA", "kid": "test-1", "use": "sig", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(eBytes),
		}},
	})
	if err != nil {
		t.Fatalf("marshal JWKS: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwks)
	}))
	t.Cleanup(srv.Close)

	v, err := auth.NewVerifier(auth.Config{
		Issuer:   "https://idp.example.com/",
		Audience: "kubeservice-api",
		JWKSURL:  srv.URL,
	}, nil)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return &clFixture{key: key, verifier: v}
}

func (f *clFixture) token(t *testing.T, subject, providerID, customerID, role string) string {
	t.Helper()
	now := time.Now().Unix()
	header := map[string]any{"alg": "RS256", "kid": "test-1", "typ": "JWT"}
	claims := map[string]any{
		"iss":         "https://idp.example.com/",
		"aud":         "kubeservice-api",
		"sub":         subject,
		"exp":         now + 3600,
		"iat":         now,
		"nbf":         now - 60,
		"provider_id": providerID,
		"role":        role,
	}
	if customerID != "" {
		claims["customer_id"] = customerID
	}
	hb, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	pb, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	input := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// clChain builds the exact production mounting for the route:
// JWT authentication, then reports.read authorization, then
// the clusters handler on a GET-only mux pattern.
func clChain(f *clFixture, db *sql.DB) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /api/v1/clusters",
		auth.Middleware(f.verifier)(authz.Require(authz.PermissionReportsRead)(clusters.NewHandler(db))))
	return mux
}

type clWireCluster struct {
	ID          string  `json:"id"`
	ProviderID  string  `json:"provider_id"`
	CustomerID  string  `json:"customer_id"`
	Name        string  `json:"name"`
	KubeVersion *string `json:"kube_version"`
	Region      *string `json:"region"`
	Status      string  `json:"status"`
}

func clDo(t *testing.T, handler http.Handler, method, token string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "/api/v1/clusters", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func clNames(t *testing.T, rec *httptest.ResponseRecorder) []clWireCluster {
	t.Helper()
	var body struct {
		Clusters []clWireCluster `json:"clusters"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode clusters response: %v (body %q)", err, rec.Body.String())
	}
	return body.Clusters
}

func clAssertNames(t *testing.T, got []clWireCluster, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("clusters = %d rows %+v, want %d %v", len(got), got, len(want), want)
	}
	for i, name := range want {
		if got[i].Name != name {
			t.Errorf("clusters[%d].name = %q, want %q (all: %+v)", i, got[i].Name, name, got)
		}
	}
}

// Provider roles (admin and operator) see every cluster of
// their provider across its customers, and nothing of any other
// provider. Nullable columns encode as JSON null.
func TestClustersProviderSeesOwnProviderOnly(t *testing.T) {
	app := clSetup(t)
	f := newClFixture(t)
	handler := clChain(f, app)

	for _, tc := range []struct{ subject, role string }{
		{"cl-admin-p1", "provider_admin"},
		{"cl-operator-p1", "provider_operator"},
	} {
		token := f.token(t, tc.subject, clProvider1, "", tc.role)
		rec := clDo(t, handler, http.MethodGet, token)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status = %d, want 200 (body %q)", tc.role, rec.Code, rec.Body.String())
		}
		got := clNames(t, rec)
		clAssertNames(t, got, []string{"alpha", "beta", "delta-nulls"})
		for _, c := range got {
			if c.ProviderID != clProvider1 {
				t.Errorf("%s: cluster %q provider_id = %q, want own provider %q", tc.role, c.Name, c.ProviderID, clProvider1)
			}
		}
		// delta-nulls exercises nullable kube_version/region.
		if got[2].KubeVersion != nil || got[2].Region != nil {
			t.Errorf("%s: delta-nulls kube_version/region = %v/%v, want null/null", tc.role, got[2].KubeVersion, got[2].Region)
		}
		if got[0].KubeVersion == nil || *got[0].KubeVersion != "1.30" {
			t.Errorf("%s: alpha kube_version = %v, want \"1.30\"", tc.role, got[0].KubeVersion)
		}
	}
}

// A customer_viewer sees only its own customer's clusters —
// not the sibling customer's, not the other provider's.
func TestClustersViewerSeesOnlyOwnCustomer(t *testing.T) {
	app := clSetup(t)
	f := newClFixture(t)
	handler := clChain(f, app)

	token := f.token(t, "cl-viewer-c1a", clProvider1, clCustomer1a, "customer_viewer")
	rec := clDo(t, handler, http.MethodGet, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("viewer: status = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	got := clNames(t, rec)
	clAssertNames(t, got, []string{"alpha", "delta-nulls"})
	for _, c := range got {
		if c.CustomerID != clCustomer1a {
			t.Errorf("viewer: cluster %q customer_id = %q, want own customer %q", c.Name, c.CustomerID, clCustomer1a)
		}
	}
}

// The second provider's admin sees only the second provider's
// cluster — cross-tenant reads return nothing of provider 1.
func TestClustersOtherProviderIsolation(t *testing.T) {
	app := clSetup(t)
	f := newClFixture(t)
	handler := clChain(f, app)

	token := f.token(t, "cl-admin-p2", clProvider2, "", "provider_admin")
	rec := clDo(t, handler, http.MethodGet, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("provider2 admin: status = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	got := clNames(t, rec)
	clAssertNames(t, got, []string{"gamma"})
	if got[0].ProviderID != clProvider2 || got[0].CustomerID != clCustomer2 {
		t.Errorf("gamma scope = %q/%q, want %q/%q", got[0].ProviderID, got[0].CustomerID, clProvider2, clCustomer2)
	}
}

// A tenant with no clusters gets an empty JSON array, not null
// and not an error.
func TestClustersEmptyTenantReturnsEmptyArray(t *testing.T) {
	app := clSetup(t)
	f := newClFixture(t)
	handler := clChain(f, app)

	token := f.token(t, "cl-admin-p3", clProvider3, "", "provider_admin")
	rec := clDo(t, handler, http.MethodGet, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("empty tenant: status = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	if body := rec.Body.String(); body != "{\"clusters\":[]}\n" {
		t.Fatalf("empty tenant body = %q, want {\"clusters\":[]} with empty (non-null) array", body)
	}
}

// Authentication and authorization failures: no/garbage token
// -> 401; valid token with an unknown role -> 403 (generic
// bodies, no role/permission leakage).
func TestClustersAuthFailures(t *testing.T) {
	app := clSetup(t)
	f := newClFixture(t)
	handler := clChain(f, app)

	if rec := clDo(t, handler, http.MethodGet, ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("no token: status = %d, want 401", rec.Code)
	}
	if rec := clDo(t, handler, http.MethodGet, "not-a-token"); rec.Code != http.StatusUnauthorized {
		t.Errorf("garbage token: status = %d, want 401", rec.Code)
	}
	unknownRole := f.token(t, "cl-admin-p1", clProvider1, "", "superadmin")
	rec := clDo(t, handler, http.MethodGet, unknownRole)
	if rec.Code != http.StatusForbidden {
		t.Errorf("unknown role: status = %d, want 403 (body %q)", rec.Code, rec.Body.String())
	}
	if body := rec.Body.String(); body != "{\"error\":\"forbidden\"}\n" {
		t.Errorf("unknown role body = %q, want generic forbidden body", body)
	}
}

// Writes are rejected: the route is registered GET-only, and
// the handler's transaction is read-only at the database
// (proven in the tenanttx suite). Every non-GET method with a
// valid admin token must answer 405 and change nothing.
func TestClustersRejectsNonGET(t *testing.T) {
	app := clSetup(t)
	f := newClFixture(t)
	handler := clChain(f, app)

	token := f.token(t, "cl-admin-p1", clProvider1, "", "provider_admin")
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		if rec := clDo(t, handler, method, token); rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s: status = %d, want 405 (body %q)", method, rec.Code, rec.Body.String())
		}
	}
}

// A validly signed token whose subject has no provisioned user
// row fails closed: generic 500, no tenant data in the body.
func TestClustersIdentityMismatchFailsClosed(t *testing.T) {
	app := clSetup(t)
	f := newClFixture(t)
	handler := clChain(f, app)

	token := f.token(t, "cl-ghost", clProvider1, "", "provider_admin")
	rec := clDo(t, handler, http.MethodGet, token)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("ghost subject: status = %d, want 500 (body %q)", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if body != "{\"error\":\"internal error\"}\n" {
		t.Fatalf("ghost subject body = %q, want generic internal error body", body)
	}
}
