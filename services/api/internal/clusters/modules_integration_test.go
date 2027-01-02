//go:build integration

package clusters_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/hamadalikhan8770/kubernets/services/api/internal/auth"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/authz"
	clusterhealth "github.com/hamadalikhan8770/kubernets/services/api/internal/health"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/modules"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/remediation"
)

func TestIntegrationHealthAndModuleRoutesEnforceFreshnessAndTenantScope(t *testing.T) {
	db := clSetup(t)
	super := clOpen(t, os.Getenv("TENANTTX_TEST_DATABASE_URL"))

	clExec(t, super, `
		INSERT INTO cluster_health_snapshots
			(provider_id, customer_id, cluster_id, collected_at, status, summary)
		VALUES
			($1, $2, $3, '2026-01-01T00:00:00Z', 'healthy', '{"nodes":1}'),
			($1, $2, $3, '2026-01-02T00:00:00Z', 'degraded', '{"nodes":2}'),
			($4, $5, $6, '2026-01-02T00:00:00Z', 'healthy', '{"nodes":3}')`,
		clProvider1, clCustomer1a, clClusterAlpha,
		clProvider2, clCustomer2, clClusterGamma)
	clExec(t, super, `
		INSERT INTO configuration_drift
			(provider_id, customer_id, cluster_id, resource_kind, resource_name, severity, message)
		VALUES
			($1, $2, $3, 'Deployment', 'alpha', 'warning', 'test'),
			($1, $4, $5, 'Deployment', 'beta', 'warning', 'test'),
			($6, $7, $8, 'Deployment', 'gamma', 'warning', 'test')`,
		clProvider1, clCustomer1a, clClusterAlpha, clCustomer1b, clClusterBeta,
		clProvider2, clCustomer2, clClusterGamma)
	clExec(t, super, `
		INSERT INTO upgrade_readiness (provider_id, customer_id, cluster_id, target_version, status)
		VALUES
			($1, $2, $3, '1.31', 'ready'),
			($1, $4, $5, '1.31', 'blocked'),
			($6, $7, $8, '1.31', 'ready')`,
		clProvider1, clCustomer1a, clClusterAlpha, clCustomer1b, clClusterBeta,
		clProvider2, clCustomer2, clClusterGamma)
	clExec(t, super, `
		INSERT INTO security_findings (provider_id, customer_id, cluster_id, category, severity, title)
		VALUES
			($1, $2, $3, 'test', 'low', 'alpha'),
			($1, $4, $5, 'test', 'low', 'beta'),
			($6, $7, $8, 'test', 'low', 'gamma')`,
		clProvider1, clCustomer1a, clClusterAlpha, clCustomer1b, clClusterBeta,
		clProvider2, clCustomer2, clClusterGamma)
	clExec(t, super, `
		INSERT INTO remediation_items (provider_id, customer_id, cluster_id, title, description, priority)
		VALUES
			($1, $2, $3, 'alpha', 'test', 'low'),
			($1, $4, $5, 'beta', 'test', 'low'),
			($6, $7, $8, 'gamma', 'test', 'low')`,
		clProvider1, clCustomer1a, clClusterAlpha, clCustomer1b, clClusterBeta,
		clProvider2, clCustomer2, clClusterGamma)

	fixture := newClFixture(t)
	mux := http.NewServeMux()
	register := func(pattern string, handler http.Handler) {
		mux.Handle(pattern, auth.Middleware(fixture.verifier)(
			authz.Require(authz.PermissionReportsRead)(handler)))
	}
	register("GET /api/v1/clusters/{id}/health", clusterhealth.NewHandler(db))
	register("GET /api/v1/clusters/{id}/drift", modules.DriftHandler(db))
	register("GET /api/v1/clusters/{id}/upgrade", modules.UpgradeHandler(db))
	register("GET /api/v1/clusters/{id}/security", modules.SecurityHandler(db))
	// Phase 8: the remediation list moved to the lifecycle-aware
	// handler ({items} envelope, 404 outside tenant scope).
	register("GET /api/v1/clusters/{id}/remediation", remediation.ListHandler(db))

	admin := fixture.token(t, "cl-admin-p1", clProvider1, "", "provider_admin")
	viewer := fixture.token(t, "cl-viewer-c1a", clProvider1, clCustomer1a, "customer_viewer")

	t.Run("protected routes reject missing authentication", func(t *testing.T) {
		for _, path := range []string{
			"/api/v1/clusters/" + clClusterAlpha + "/health",
			"/api/v1/clusters/" + clClusterAlpha + "/drift",
		} {
			rec := clDoModuleRoute(t, mux, "", path)
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("%s returned %d, want 401", path, rec.Code)
			}
		}
	})

	t.Run("health uses latest snapshot rather than cluster metadata", func(t *testing.T) {
		rec := clDoModuleRoute(t, mux, admin, "/api/v1/clusters/"+clClusterAlpha+"/health")
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
		}
		var got struct {
			Status      string          `json:"status"`
			UpdatedAt   time.Time       `json:"updated_at"`
			HasSnapshot bool            `json:"has_snapshot"`
			Stale       bool            `json:"stale"`
			Summary     json.RawMessage `json:"summary"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		var summary struct {
			Nodes int `json:"nodes"`
		}
		if err := json.Unmarshal(got.Summary, &summary); err != nil {
			t.Fatal(err)
		}
		if got.Status != "degraded" || !got.HasSnapshot || !got.Stale ||
			!got.UpdatedAt.Equal(time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)) ||
			summary.Nodes != 2 {
			t.Fatalf("health response = %+v, want latest degraded snapshot", got)
		}
	})

	t.Run("missing snapshot is explicit and never reports healthy", func(t *testing.T) {
		rec := clDoModuleRoute(t, mux, admin, "/api/v1/clusters/"+clClusterDelta+"/health")
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
		}
		var got struct {
			Status      string `json:"status"`
			HasSnapshot bool   `json:"has_snapshot"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status != "unknown" || got.HasSnapshot {
			t.Fatalf("health response = %+v, want unknown status and no snapshot", got)
		}
	})

	t.Run("all module list handlers obey provider and customer RLS", func(t *testing.T) {
		for _, route := range []struct {
			name string
			key  string
		}{
			{name: "drift", key: "drift"},
			{name: "upgrade", key: "upgrade"},
			{name: "security", key: "security"},
		} {
			t.Run(route.name, func(t *testing.T) {
				path := "/api/v1/clusters/" + clClusterAlpha + "/" + route.name
				assertModuleCount(t, mux, admin, path, route.key, 1)
				assertModuleCount(t, mux, viewer, path, route.key, 1)

				siblingPath := "/api/v1/clusters/" + clClusterBeta + "/" + route.name
				assertModuleCount(t, mux, viewer, siblingPath, route.key, 0)
				otherProviderPath := "/api/v1/clusters/" + clClusterGamma + "/" + route.name
				assertModuleCount(t, mux, admin, otherProviderPath, route.key, 0)
			})
		}
	})

	t.Run("remediation list obeys tenant scope with 404 semantics", func(t *testing.T) {
		alphaRem := "/api/v1/clusters/" + clClusterAlpha + "/remediation"
		assertModuleCount(t, mux, admin, alphaRem, "items", 1)
		assertModuleCount(t, mux, viewer, alphaRem, "items", 1)
		// Sibling-customer and cross-provider clusters are 404,
		// never an empty list that could look like "no items".
		if rec := clDoModuleRoute(t, mux, viewer, "/api/v1/clusters/"+clClusterBeta+"/remediation"); rec.Code != http.StatusNotFound {
			t.Fatalf("sibling remediation list = %d, want 404: %s", rec.Code, rec.Body.String())
		}
		if rec := clDoModuleRoute(t, mux, admin, "/api/v1/clusters/"+clClusterGamma+"/remediation"); rec.Code != http.StatusNotFound {
			t.Fatalf("cross-provider remediation list = %d, want 404: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("cross-tenant health lookup is indistinguishable from missing cluster", func(t *testing.T) {
		rec := clDoModuleRoute(t, mux, admin, "/api/v1/clusters/"+clClusterGamma+"/health")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d, want 404: %s", rec.Code, rec.Body.String())
		}
	})
}

func clDoModuleRoute(t *testing.T, handler http.Handler, token, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func assertModuleCount(t *testing.T, handler http.Handler, token, path, key string, want int) {
	t.Helper()
	rec := clDoModuleRoute(t, handler, token, path)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s returned %d, want 200: %s", path, rec.Code, rec.Body.String())
	}
	var response map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	var items []json.RawMessage
	if err := json.Unmarshal(response[key], &items); err != nil {
		t.Fatalf("decode %s: %v (response %s)", key, err, rec.Body.String())
	}
	if len(items) != want {
		t.Fatalf("%s returned %d %s rows, want %d", path, len(items), key, want)
	}
}
