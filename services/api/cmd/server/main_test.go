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
	"testing"
	"time"

	"github.com/hamadalikhan8770/kubernets/services/api/internal/auth"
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
		"role":        "customer_viewer",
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
	handler := newHandler(f.verifier)
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz with verifier, no auth: status = %d, want 200", rec.Code)
	}
}

func TestMeAcceptsValidToken(t *testing.T) {
	f := newHandlerFixture(t)
	handler := newHandler(f.verifier)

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
	handler := newHandler(f.verifier)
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
	handler := newHandler(f.verifier)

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
