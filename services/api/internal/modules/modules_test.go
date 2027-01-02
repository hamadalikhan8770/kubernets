package modules

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestModuleHandlersRequireVerifiedClaims(t *testing.T) {
	handlers := map[string]http.Handler{
		"drift":       DriftHandler(nil),
		"upgrade":     UpgradeHandler(nil),
		"security":    SecurityHandler(nil),
	}
	for name, handler := range handlers {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/clusters/test/"+name, nil)
			req.SetPathValue("id", "test")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rec.Code)
			}
		})
	}
}
