package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hamadalikhan8770/kubernets/services/api/internal/auth"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/authz"
)

// /healthz is infrastructure health for probes and must stay
// reachable without any identity, even when auth is not
// configured.
func TestHealthzIsPublic(t *testing.T) {
	handler := newHandler(nil, nil)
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
	handler := newHandler(nil, nil)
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

// handlerFixture provides a real verifier backed by an in-test
// RSA key and JWKS endpoint, plus a token signer, for exercising
// newHandler end to end.
type handlerFixture struct {
	key      *rsa.PrivateKey
	verifier *auth.Verifier
}

func newHandlerFixture(t *testing.T) *handlerFixture {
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
	return &handlerFixture{key: key, verifier: v}
}

func (f *handlerFixture) token(t *testing.T) string {
	t.Helper()
	return f.tokenWithRole(t, "customer_viewer")
}

// tokenWithRole mints a validly signed token carrying the given
// role claim, for exercising the authorization matrix end to end.
func (f *handlerFixture) tokenWithRole(t *testing.T, role string) string {
	t.Helper()
	now := time.Now().Unix()
	header := map[string]any{"alg": "RS256", "kid": "test-1", "typ": "JWT"}
	claims := map[string]any{
		"iss":         "https://idp.example.com/",
		"aud":         "kubeservice-api",
		"sub":         "user-123",
		"exp":         now + 3600,
		"iat":         now,
		"nbf":         now - 60,
		"provider_id": "provider-uuid-1",
		"customer_id": "customer-uuid-1",
		"role":        role,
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

func decodeMe(t *testing.T, rec *httptest.ResponseRecorder) map[string]string {
	t.Helper()
	var body map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode /me response: %v (body %q)", err, rec.Body.String())
	}
	return body
}

func assertVerifiedIdentity(t *testing.T, body map[string]string) {
	t.Helper()
	if body["subject"] != "user-123" {
		t.Errorf("subject = %q, want user-123 (verified claims)", body["subject"])
	}
	if body["provider_id"] != "provider-uuid-1" {
		t.Errorf("provider_id = %q, want provider-uuid-1 (verified claims)", body["provider_id"])
	}
	if body["customer_id"] != "customer-uuid-1" {
		t.Errorf("customer_id = %q, want customer-uuid-1 (verified claims)", body["customer_id"])
	}
	if body["role"] != "customer_viewer" {
		t.Errorf("role = %q, want customer_viewer (verified claims)", body["role"])
	}
}

func TestHandlerHealthzPublicWithVerifier(t *testing.T) {
	f := newHandlerFixture(t)
	handler := newHandler(f.verifier, nil)
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz with verifier, no auth: status = %d, want 200", rec.Code)
	}
}

func TestMeAcceptsValidToken(t *testing.T) {
	f := newHandlerFixture(t)
	handler := newHandler(f.verifier, nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
	req.Header.Set("Authorization", "Bearer "+f.token(t))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/v1/me valid token: status = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	assertVerifiedIdentity(t, decodeMe(t, rec))
}

func TestMeRejectsDuplicateAuthorizationHeaders(t *testing.T) {
	f := newHandlerFixture(t)
	handler := newHandler(f.verifier, nil)
	token := f.token(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
	req.Header.Add("Authorization", "Bearer "+token)
	req.Header.Add("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("/api/v1/me duplicate Authorization headers: status = %d, want 401", rec.Code)
	}
}

// Identity values supplied through unverified input (custom
// headers, query parameters, JSON body) must never override the
// verified claims, and must never authenticate on their own.
func TestMeIgnoresUnverifiedIdentityInput(t *testing.T) {
	f := newHandlerFixture(t)
	handler := newHandler(f.verifier, nil)

	body := strings.NewReader(`{"provider_id":"evil-provider","customer_id":"evil-customer","role":"provider_admin","subject":"evil-user"}`)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/me?provider_id=evil-provider&customer_id=evil-customer&role=provider_admin&subject=evil-user", body)
	req.Header.Set("Authorization", "Bearer "+f.token(t))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Provider-Id", "evil-provider")
	req.Header.Set("X-Customer-Id", "evil-customer")
	req.Header.Set("X-Role", "provider_admin")
	req.Header.Set("X-Subject", "evil-user")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	assertVerifiedIdentity(t, decodeMe(t, rec))

	// Decoy identity input without a token must not authenticate.
	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/me?provider_id=evil-provider&role=provider_admin", nil)
	req2.Header.Set("X-Provider-Id", "evil-provider")
	req2.Header.Set("X-Role", "provider_admin")
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("decoy identity without token: status = %d, want 401", rec2.Code)
	}
}

// serve issues req against handler and returns the recorder.
func serve(handler http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

// TestMeAuthorizationMatrix proves the shipped /api/v1/me guard
// end to end with real signed tokens: every known role may
// read its own identity (me.read), while a validly authenticated
// token carrying an unknown role is authenticated but not
// authorized (403, never 401, never 200).
func TestMeAuthorizationMatrix(t *testing.T) {
	f := newHandlerFixture(t)
	handler := newHandler(f.verifier, nil)

	for _, role := range []string{"provider_admin", "provider_operator", "customer_viewer"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
		req.Header.Set("Authorization", "Bearer "+f.tokenWithRole(t, role))
		rec := serve(handler, req)
		if rec.Code != http.StatusOK {
			t.Errorf("role %q: /api/v1/me status = %d, want 200 (body %q)", role, rec.Code, rec.Body.String())
			continue
		}
		if body := decodeMe(t, rec); body["role"] != role {
			t.Errorf("role %q: echoed role = %q, want the verified claim role", role, body["role"])
		}
	}

	for _, role := range []string{"", "superadmin", "Provider_Admin", "provider-admin", "admin"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
		req.Header.Set("Authorization", "Bearer "+f.tokenWithRole(t, role))
		rec := serve(handler, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("unknown role %q: /api/v1/me status = %d, want 403", role, rec.Code)
		}
		if body := rec.Body.String(); body != "{\"error\":\"forbidden\"}\n" {
			t.Errorf("unknown role %q: body = %q, want generic forbidden body", role, body)
		}
	}
}

// TestRequirePermissionChain exercises authz.Require directly
// (inside the authentication middleware, as routes must mount
// it) against an admin-only permission. No such route ships
// yet; the chain is wired only in this test to prove the
// middleware the future handlers will rely on. It covers:
// admin allowed; operator and viewer denied with 403 (the
// KUB-42 criterion: valid identity, insufficient permission —
// 403, not 401); missing/garbage credentials at the auth layer
// answering 401 before authorization is consulted (ordering);
// escalation attempts through headers, query and body having
// no effect; HTTP method variations not skipping the check;
// and an unknown permission denying even provider_admin
// (fail closed on misconfiguration).
func TestRequirePermissionChain(t *testing.T) {
	f := newHandlerFixture(t)
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	adminChain := auth.Middleware(f.verifier)(authz.Require(authz.PermissionProviderAdminister)(ok))

	cases := []struct {
		name  string
		token string // empty = no Authorization header
		want  int
	}{
		{"provider_admin allowed", f.tokenWithRole(t, "provider_admin"), http.StatusOK},
		{"provider_operator denied", f.tokenWithRole(t, "provider_operator"), http.StatusForbidden},
		{"customer_viewer denied", f.tokenWithRole(t, "customer_viewer"), http.StatusForbidden},
		{"unknown role denied", f.tokenWithRole(t, "superadmin"), http.StatusForbidden},
		{"no credentials", "", http.StatusUnauthorized},
		{"garbage token", "not-a-token", http.StatusUnauthorized},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "/admin-only", nil)
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		rec := serve(adminChain, req)
		if rec.Code != tc.want {
			t.Errorf("%s: status = %d, want %d (body %q)", tc.name, rec.Code, tc.want, rec.Body.String())
		}
		if tc.want == http.StatusForbidden {
			// Generic body: no role or permission names leak.
			if body := rec.Body.String(); body != "{\"error\":\"forbidden\"}\n" {
				t.Errorf("%s: body = %q, want generic forbidden body", tc.name, body)
			}
		}
	}

	// Escalation attempts: a viewer token plus decoy identity
	// input in headers, query string and JSON body must still
	// be denied — authorization reads verified claims only.
	body := strings.NewReader(`{"role":"provider_admin","provider_id":"evil-provider"}`)
	req := httptest.NewRequest(http.MethodPost, "/admin-only?role=provider_admin&provider_id=evil-provider", body)
	req.Header.Set("Authorization", "Bearer "+f.tokenWithRole(t, "customer_viewer"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Role", "provider_admin")
	req.Header.Set("X-Provider-Id", "evil-provider")
	if rec := serve(adminChain, req); rec.Code != http.StatusForbidden {
		t.Errorf("escalation attempt: status = %d, want 403 (body %q)", rec.Code, rec.Body.String())
	}

	// Method variations cannot skip the check: every method is
	// denied for viewer/operator and allowed for admin.
	methods := []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}
	for _, method := range methods {
		for role, want := range map[string]int{
			"provider_admin":    http.StatusOK,
			"provider_operator": http.StatusForbidden,
			"customer_viewer":   http.StatusForbidden,
		} {
			req := httptest.NewRequest(method, "/admin-only", nil)
			req.Header.Set("Authorization", "Bearer "+f.tokenWithRole(t, role))
			if rec := serve(adminChain, req); rec.Code != want {
				t.Errorf("%s role %q: status = %d, want %d", method, role, rec.Code, want)
			}
		}
	}

	// Unknown permission fails closed even for provider_admin.
	bogusChain := auth.Middleware(f.verifier)(authz.Require(authz.Permission("bogus.permission"))(ok))
	req = httptest.NewRequest(http.MethodGet, "/anything", nil)
	req.Header.Set("Authorization", "Bearer "+f.tokenWithRole(t, "provider_admin"))
	if rec := serve(bogusChain, req); rec.Code != http.StatusForbidden {
		t.Errorf("unknown permission with admin token: status = %d, want 403 (fail closed)", rec.Code)
	}
}

// TestConcurrentMixedRoleAuthorization proves concurrent
// requests with different verified roles cannot share or leak
// authorization state: each response reflects only its own
// token's identity. Run under -race in CI.
func TestConcurrentMixedRoleAuthorization(t *testing.T) {
	f := newHandlerFixture(t)
	handler := newHandler(f.verifier, nil)
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	adminChain := auth.Middleware(f.verifier)(authz.Require(authz.PermissionProviderAdminister)(ok))

	roles := []string{"provider_admin", "provider_operator", "customer_viewer"}
	// Mint tokens on the test goroutine (t.Fatalf is not safe
	// to call from worker goroutines); workers then exercise
	// only concurrent verification and authorization.
	tokens := make(map[string]string, len(roles))
	for _, role := range roles {
		tokens[role] = f.tokenWithRole(t, role)
	}
	const workers = 30
	errs := make(chan string, workers*3)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			role := roles[n%len(roles)]
			token := tokens[role]

			req := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			if rec := serve(handler, req); rec.Code != http.StatusOK {
				errs <- "worker " + role + ": /api/v1/me status " + rec.Body.String()
				return
			}

			want := http.StatusForbidden
			if role == "provider_admin" {
				want = http.StatusOK
			}
			req2 := httptest.NewRequest(http.MethodGet, "/admin-only", nil)
			req2.Header.Set("Authorization", "Bearer "+token)
			if rec := serve(adminChain, req2); rec.Code != want {
				errs <- "worker " + role + ": admin chain status mismatch"
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Error(msg)
	}
}

// --- KUB-49 Phase 1: /api/v1/clusters wiring (no database) ---
// These tests pin the fail-closed and authorization behavior of
// the first database-backed route using a nil pool. Full
// tenant-scoping against a real database is proven by the
// PostgreSQL integration tests in internal/clusters.

func clustersRequest(method, token string) *http.Request {
	req := httptest.NewRequest(method, "/api/v1/clusters", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req
}

// Unauthenticated callers get a generic 401 before authorization
// or any database work — identical to /api/v1/me.
func TestClustersRejectsUnauthenticated(t *testing.T) {
	f := newHandlerFixture(t)
	handler := newHandler(f.verifier, nil)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, clustersRequest(http.MethodGet, ""))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/clusters without token: status = %d, want 401", rec.Code)
	}
	if body := rec.Body.String(); body != "{\"error\":\"unauthorized\"}\n" {
		t.Fatalf("body = %q, want generic unauthorized body", body)
	}
}

// A valid token whose role is unknown to authz is rejected with
// a generic 403 before the handler (and thus the nil pool) is
// ever reached.
func TestClustersRejectsUnknownRole(t *testing.T) {
	f := newHandlerFixture(t)
	handler := newHandler(f.verifier, nil)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, clustersRequest(http.MethodGet, f.tokenWithRole(t, "superadmin")))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET /api/v1/clusters unknown role: status = %d, want 403 (body %q)", rec.Code, rec.Body.String())
	}
	if body := rec.Body.String(); body != "{\"error\":\"forbidden\"}\n" {
		t.Fatalf("body = %q, want generic forbidden body", body)
	}
}

// With authentication configured but no database pool
// (DATABASE_URL unset/unreachable), an authorized caller gets
// a fail-closed 503 with a generic body — while /healthz and
// the claims-only /api/v1/me probe keep working.
func TestClustersFailsClosedWithoutDatabase(t *testing.T) {
	f := newHandlerFixture(t)
	handler := newHandler(f.verifier, nil)
	token := f.tokenWithRole(t, "provider_admin")

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, clustersRequest(http.MethodGet, token))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /api/v1/clusters nil pool: status = %d, want 503 (body %q)", rec.Code, rec.Body.String())
	}
	if body := rec.Body.String(); body != "{\"error\":\"service unavailable\"}\n" {
		t.Fatalf("body = %q, want generic service-unavailable body", body)
	}

	health := httptest.NewRecorder()
	handler.ServeHTTP(health, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if health.Code != http.StatusOK {
		t.Fatalf("/healthz nil pool: status = %d, want 200", health.Code)
	}

	me := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	handler.ServeHTTP(me, req)
	if me.Code != http.StatusOK {
		t.Fatalf("/api/v1/me nil pool: status = %d, want 200 (body %q)", me.Code, me.Body.String())
	}
}

// The route is registered GET-only: every non-GET method with a
// valid administrator token answers 405, so no write path exists
// at the HTTP layer (the database transaction is additionally
// read-only).
func TestClustersRejectsNonGETMethods(t *testing.T) {
	f := newHandlerFixture(t)
	handler := newHandler(f.verifier, nil)
	token := f.tokenWithRole(t, "provider_admin")

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, clustersRequest(method, token))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s /api/v1/clusters: status = %d, want 405 (body %q)", method, rec.Code, rec.Body.String())
		}
	}
}

// loadDB must return nil (fail-closed) when DATABASE_URL is
// unset, mirroring loadVerifier's posture for OIDC.
func TestLoadDBNilWhenUnset(t *testing.T) {
	t.Setenv("DATABASE_URL", "")
	if db := loadDB(); db != nil {
		t.Fatalf("loadDB with empty DATABASE_URL = %v, want nil (fail-closed)", db)
	}
}
