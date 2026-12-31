package clusters

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Without verified claims in the context the handler must fail
// closed (401) before touching any database — this is the
// defensive branch for incorrect mounting (the auth middleware
// normally guarantees claims are present). The 503-with-valid-
// claims and full tenant-scoping paths are covered end to end
// in cmd/server tests and the PostgreSQL integration tests.
func TestListRejectsMissingClaims(t *testing.T) {
	h := NewHandler(nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/clusters", nil)
	rec := httptest.NewRecorder()
	h.List(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 (body %q)", rec.Code, rec.Body.String())
	}
	if body := rec.Body.String(); body != "{\"error\":\"unauthorized\"}\n" {
		t.Fatalf("body = %q, want generic unauthorized body", body)
	}
}
