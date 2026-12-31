package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// /healthz is infrastructure health for probes and must stay
// reachable without any identity, even when auth is not
// configured.
func TestHealthzIsPublic(t *testing.T) {
	handler := newHandler(nil)
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz without auth: status = %d, want 200", rec.Code)
	}
}

// Protected routes must reject unauthenticated requests and fail
// closed when no verifier is configured. (The valid-token path
// is covered by the auth package middleware tests.)
func TestMeRejectsUnauthenticated(t *testing.T) {
	handler := newHandler(nil)
	cases := []struct {
		name   string
		header string
	}{
		{"no Authorization header", ""},
		{"garbage bearer token", "Bearer not-a-token"},
		{"wrong scheme", "Basic abc"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
			if tc.header != "" {
				req.Header.Set("Authorization", tc.header)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("/api/v1/me: status = %d, want 401", rec.Code)
			}
			if body := rec.Body.String(); body != "{\"error\":\"unauthorized\"}\n" {
				t.Fatalf("/api/v1/me: body = %q, want generic unauthorized body", body)
			}
		})
	}
}
