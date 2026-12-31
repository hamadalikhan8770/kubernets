// Command server is the KubeService Report API. /healthz is
// public infrastructure health; every other route requires a
// verified OIDC bearer token (KUB-40 middleware over the KUB-41
// verifier) and then a role-based permission check (KUB-42
// authz.Require) before any handler runs. Database work, when
// routes gain it, must go through internal/tenanttx (KUB-43,
// hardened by KUB-44); this binary opens no database yet.
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"

	"github.com/hamadalikhan8770/kubernets/services/api/internal/auth"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/authz"
)

func main() {
	port := os.Getenv("API_PORT")
	if port == "" {
		port = "8080"
	}
	verifier := loadVerifier()
	if verifier == nil {
		log.Printf("kubeservice-api listening on :%s (OIDC not configured; protected routes fail closed)", port)
	} else {
		log.Printf("kubeservice-api listening on :%s (OIDC bearer auth enabled)", port)
	}
	log.Fatal(http.ListenAndServe(":"+port, newHandler(verifier)))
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

// newHandler builds the routing table. /healthz is registered
// outside the auth middleware because probes must reach it
// before any identity exists. All other paths go through
// authentication first (unauthenticated callers get 401 before
// any 404, so route existence is not leaked) and then through
// per-route authorization (authz.Require): an authenticated
// caller without the required permission gets a generic 403.
func newHandler(verifier *auth.Verifier) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok", "service": "kubeservice-api", "stage": "groundwork"})
	})

	protected := http.NewServeMux()
	protected.Handle("/api/v1/me", authz.Require(authz.PermissionMeRead)(http.HandlerFunc(meHandler)))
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
