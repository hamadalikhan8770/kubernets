package auth_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hamadalikhan8770/kubernets/services/api/internal/auth"
)

// captureHandler records whether it was called and what claims it
// saw, letting tests prove downstream isolation on failure.
type captureHandler struct {
	called     bool
	claims     *auth.Claims
	ok         bool
	authHeader string
}

func (h *captureHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.called = true
	h.authHeader = r.Header.Get("Authorization")
	h.claims, h.ok = auth.ClaimsFromContext(r.Context())
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func runMiddlewareRequest(handler http.Handler, configure func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	if configure != nil {
		configure(req)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func setAuth(value string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Authorization", value) }
}

func strPtr(s string) *string { return &s }

// assertGeneric401 checks the single generic failure response:
// every rejection must look identical and must not leak which
// verification check failed.
func assertGeneric401(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 (body %q)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("WWW-Authenticate"); got != "Bearer" {
		t.Fatalf("WWW-Authenticate = %q, want Bearer", got)
	}
	body := rec.Body.String()
	if body != "{\"error\":\"unauthorized\"}\n" {
		t.Fatalf("body = %q, want generic unauthorized body", body)
	}
	lower := strings.ToLower(body)
	for _, leak := range []string{"expired", "signature", "issuer", "audience", "kid", "jwks", "malformed", "algorithm"} {
		if strings.Contains(lower, leak) {
			t.Fatalf("401 body leaks verifier detail %q: %q", leak, body)
		}
	}
}

func TestMiddlewareValidToken(t *testing.T) {
	f := newFixture(t)
	v := newVerifier(t, f)
	next := &captureHandler{}
	handler := auth.Middleware(v)(next)

	token := signToken(t, rsaHeader("rsa-1"), baseClaims(), rsaSigner(f.rsaKey))
	rec := runMiddlewareRequest(handler, setAuth("Bearer "+token))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	if !next.called || !next.ok {
		t.Fatalf("downstream called=%v claimsOK=%v, want true/true", next.called, next.ok)
	}
	if next.authHeader != "" {
		t.Fatalf("Authorization header reached downstream handler: %q, want stripped", next.authHeader)
	}
	if next.claims.Subject != "user-123" {
		t.Errorf("Subject = %q, want user-123", next.claims.Subject)
	}
	if next.claims.ProviderID != "provider-uuid-1" {
		t.Errorf("ProviderID = %q, want provider-uuid-1", next.claims.ProviderID)
	}
	if next.claims.CustomerID != "customer-uuid-1" {
		t.Errorf("CustomerID = %q, want customer-uuid-1", next.claims.CustomerID)
	}
	if next.claims.Role != "customer_viewer" {
		t.Errorf("Role = %q, want customer_viewer", next.claims.Role)
	}
}

func TestMiddlewareSchemeCaseInsensitive(t *testing.T) {
	f := newFixture(t)
	v := newVerifier(t, f)
	next := &captureHandler{}
	handler := auth.Middleware(v)(next)

	token := signToken(t, rsaHeader("rsa-1"), baseClaims(), rsaSigner(f.rsaKey))
	rec := runMiddlewareRequest(handler, setAuth("bearer "+token))
	if rec.Code != http.StatusOK {
		t.Fatalf("lowercase bearer scheme: status = %d, want 200", rec.Code)
	}
	if !next.ok {
		t.Fatal("claims not available after lowercase bearer authentication")
	}
}

func TestMiddlewareRejections(t *testing.T) {
	f := newFixture(t)
	v := newVerifier(t, f)

	validToken := signToken(t, rsaHeader("rsa-1"), baseClaims(), rsaSigner(f.rsaKey))

	otherRSA, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate other RSA key: %v", err)
	}
	badSigToken := signToken(t, rsaHeader("rsa-1"), baseClaims(), rsaSigner(otherRSA))

	expiredClaims := baseClaims()
	expiredClaims["exp"] = time.Now().Unix() - 3600
	expiredToken := signToken(t, rsaHeader("rsa-1"), expiredClaims, rsaSigner(f.rsaKey))

	cases := []struct {
		name   string
		header *string // nil means: do not send the header at all
	}{
		{name: "missing Authorization header"},
		{name: "empty Authorization header", header: strPtr("")},
		{name: "Basic scheme", header: strPtr("Basic " + validToken)},
		{name: "non-Bearer scheme", header: strPtr("Token " + validToken)},
		{name: "Bearer without token", header: strPtr("Bearer")},
		{name: "Bearer with trailing space only", header: strPtr("Bearer ")},
		{name: "Bearer with extra field", header: strPtr("Bearer " + validToken + " extra")},
		{name: "malformed token", header: strPtr("Bearer abc.def")},
		{name: "invalid signature", header: strPtr("Bearer " + badSigToken)},
		{name: "expired token", header: strPtr("Bearer " + expiredToken)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			next := &captureHandler{}
			handler := auth.Middleware(v)(next)
			var configure func(*http.Request)
			if tc.header != nil {
				configure = setAuth(*tc.header)
			}
			rec := runMiddlewareRequest(handler, configure)
			assertGeneric401(t, rec)
			if next.called {
				t.Fatal("downstream handler was called after authentication failure")
			}
		})
	}
}

func TestMiddlewareDuplicateAuthorizationHeaders(t *testing.T) {
	f := newFixture(t)
	v := newVerifier(t, f)

	validToken := signToken(t, rsaHeader("rsa-1"), baseClaims(), rsaSigner(f.rsaKey))
	otherRSA, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate other RSA key: %v", err)
	}
	invalidToken := signToken(t, rsaHeader("rsa-1"), baseClaims(), rsaSigner(otherRSA))

	cases := []struct {
		name    string
		headers []string
	}{
		{name: "valid then invalid", headers: []string{"Bearer " + validToken, "Bearer " + invalidToken}},
		{name: "invalid then valid", headers: []string{"Bearer " + invalidToken, "Bearer " + validToken}},
		{name: "identical valid twice", headers: []string{"Bearer " + validToken, "Bearer " + validToken}},
		{name: "identical invalid twice", headers: []string{"Bearer " + invalidToken, "Bearer " + invalidToken}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			next := &captureHandler{}
			handler := auth.Middleware(v)(next)
			rec := runMiddlewareRequest(handler, func(r *http.Request) {
				for _, h := range tc.headers {
					r.Header.Add("Authorization", h)
				}
			})
			assertGeneric401(t, rec)
			if next.called {
				t.Fatal("downstream handler was called with duplicate Authorization headers")
			}
		})
	}
}

func TestMiddlewareJWKSFailure(t *testing.T) {
	f := newFixture(t)
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer broken.Close()

	v, err := auth.NewVerifier(auth.Config{
		Issuer:   testIssuer,
		Audience: testAudience,
		JWKSURL:  broken.URL,
	}, nil)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	next := &captureHandler{}
	handler := auth.Middleware(v)(next)

	token := signToken(t, rsaHeader("rsa-1"), baseClaims(), rsaSigner(f.rsaKey))
	rec := runMiddlewareRequest(handler, setAuth("Bearer "+token))
	assertGeneric401(t, rec)
	if next.called {
		t.Fatal("downstream handler was called despite JWKS failure")
	}
}

func TestMiddlewareNilVerifierFailsClosed(t *testing.T) {
	f := newFixture(t)
	next := &captureHandler{}
	handler := auth.Middleware(nil)(next)

	// Even an otherwise-valid token must be rejected: without a
	// verifier nothing can be trusted (fail closed on misconfig).
	token := signToken(t, rsaHeader("rsa-1"), baseClaims(), rsaSigner(f.rsaKey))
	rec := runMiddlewareRequest(handler, setAuth("Bearer "+token))
	assertGeneric401(t, rec)
	if next.called {
		t.Fatal("downstream handler was called with nil verifier")
	}
}

func TestClaimsFromContextMissing(t *testing.T) {
	claims, ok := auth.ClaimsFromContext(context.Background())
	if ok || claims != nil {
		t.Fatalf("empty context: got (%+v, %v), want (nil, false)", claims, ok)
	}
}

func TestClaimsFromContextReturnsCopy(t *testing.T) {
	f := newFixture(t)
	v := newVerifier(t, f)

	var second *auth.Claims
	var secondOK bool
	handler := auth.Middleware(v)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		first, ok := auth.ClaimsFromContext(r.Context())
		if !ok {
			t.Error("no claims in context inside protected handler")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		first.Subject = "mutated"
		if len(first.Audience) > 0 {
			first.Audience[0] = "mutated"
		}
		second, secondOK = auth.ClaimsFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	token := signToken(t, rsaHeader("rsa-1"), baseClaims(), rsaSigner(f.rsaKey))
	rec := runMiddlewareRequest(handler, setAuth("Bearer "+token))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if !secondOK {
		t.Fatal("second ClaimsFromContext lookup failed")
	}
	if second.Subject != "user-123" {
		t.Fatalf("stored Subject mutated through returned copy: %q", second.Subject)
	}
	if len(second.Audience) > 0 && second.Audience[0] == "mutated" {
		t.Fatal("stored Audience mutated through returned copy")
	}
}

func TestMiddlewareConcurrentRequests(t *testing.T) {
	f := newFixture(t)
	v := newVerifier(t, f)

	echo := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := auth.ClaimsFromContext(r.Context())
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(claims.Subject))
	})
	handler := auth.Middleware(v)(echo)
	valid := signToken(t, rsaHeader("rsa-1"), baseClaims(), rsaSigner(f.rsaKey))

	const workers = 32
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			rec := runMiddlewareRequest(handler, setAuth("Bearer "+valid))
			if rec.Code != http.StatusOK || rec.Body.String() != "user-123" {
				t.Errorf("valid concurrent request: status=%d body=%q, want 200 user-123", rec.Code, rec.Body.String())
			}
		}()
		go func() {
			defer wg.Done()
			rec := runMiddlewareRequest(handler, setAuth("Bearer invalid.token.here"))
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("invalid concurrent request: status = %d, want 401", rec.Code)
			}
		}()
	}
	wg.Wait()
}
