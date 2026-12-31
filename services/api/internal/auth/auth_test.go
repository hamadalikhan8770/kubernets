package auth_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hamadalikhan8770/kubernets/services/api/internal/auth"
)

const (
	testIssuer   = "https://idp.example.com/"
	testAudience = "kubeservice-api"
)

// fixture serves a JWKS document built from in-test keys. The
// document can be swapped mid-test (key-rotation test).
type fixture struct {
	rsaKey *rsa.PrivateKey
	ecKey  *ecdsa.PrivateKey
	server *httptest.Server

	mu   sync.RWMutex
	jwks []byte
}

func (f *fixture) setJWKS(b []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.jwks = b
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate EC key: %v", err)
	}
	f := &fixture{rsaKey: rsaKey, ecKey: ecKey}
	f.jwks = buildJWKS(rsaKey, ecKey)
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.RLock()
		body := f.jwks
		f.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(f.server.Close)
	return f
}

func b64(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func pad32(b []byte) []byte {
	if len(b) >= 32 {
		return b
	}
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

func rsaJWK(key *rsa.PrivateKey, kid string) map[string]any {
	eBytes := big.NewInt(int64(key.PublicKey.E)).Bytes()
	return map[string]any{
		"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
		"n": b64(key.PublicKey.N.Bytes()), "e": b64(eBytes),
	}
}

func ecJWK(key *ecdsa.PrivateKey, kid string) map[string]any {
	return map[string]any{
		"kty": "EC", "kid": kid, "use": "sig", "alg": "ES256", "crv": "P-256",
		"x": b64(pad32(key.PublicKey.X.Bytes())),
		"y": b64(pad32(key.PublicKey.Y.Bytes())),
	}
}

func buildJWKS(rsaKey *rsa.PrivateKey, ecKey *ecdsa.PrivateKey) []byte {
	doc := map[string]any{
		"keys": []map[string]any{rsaJWK(rsaKey, "rsa-1"), ecJWK(ecKey, "ec-1")},
	}
	body, _ := json.Marshal(doc)
	return body
}

func buildJWKSForRSA(key *rsa.PrivateKey, kid string) []byte {
	doc := map[string]any{"keys": []map[string]any{rsaJWK(key, kid)}}
	body, _ := json.Marshal(doc)
	return body
}

type signerFunc func(signingInput string) []byte

func rsaSigner(key *rsa.PrivateKey) signerFunc {
	return func(input string) []byte {
		sum := sha256.Sum256([]byte(input))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		if err != nil {
			panic(err)
		}
		return sig
	}
}

func ecSigner(key *ecdsa.PrivateKey) signerFunc {
	return func(input string) []byte {
		sum := sha256.Sum256([]byte(input))
		r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
		if err != nil {
			panic(err)
		}
		out := make([]byte, 64)
		copy(out[:32], pad32(r.Bytes()))
		copy(out[32:], pad32(s.Bytes()))
		return out
	}
}

func hmacSigner(secret []byte) signerFunc {
	return func(input string) []byte {
		mac := hmac.New(sha256.New, secret)
		mac.Write([]byte(input))
		return mac.Sum(nil)
	}
}

func signToken(t *testing.T, header, claims map[string]any, signer signerFunc) string {
	t.Helper()
	hb, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	pb, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	input := b64(hb) + "." + b64(pb)
	return input + "." + b64(signer(input))
}

func baseClaims() map[string]any {
	now := time.Now().Unix()
	return map[string]any{
		"iss":         testIssuer,
		"aud":         testAudience,
		"sub":         "user-123",
		"exp":         now + 3600,
		"iat":         now,
		"nbf":         now - 60,
		"provider_id": "provider-uuid-1",
		"customer_id": "customer-uuid-1",
		"role":        "customer_viewer",
	}
}

func rsaHeader(kid string) map[string]any {
	return map[string]any{"alg": "RS256", "kid": kid, "typ": "JWT"}
}

func newVerifier(t *testing.T, f *fixture) *auth.Verifier {
	t.Helper()
	v, err := auth.NewVerifier(auth.Config{
		Issuer:   testIssuer,
		Audience: testAudience,
		JWKSURL:  f.server.URL,
	}, nil)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return v
}

func TestVerifyValidRS256(t *testing.T) {
	f := newFixture(t)
	v := newVerifier(t, f)
	token := signToken(t, rsaHeader("rsa-1"), baseClaims(), rsaSigner(f.rsaKey))

	claims, err := v.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("Verify(valid RS256) error: %v", err)
	}
	if claims.Subject != "user-123" {
		t.Errorf("Subject = %q, want user-123", claims.Subject)
	}
	if claims.ProviderID != "provider-uuid-1" {
		t.Errorf("ProviderID = %q, want provider-uuid-1", claims.ProviderID)
	}
	if claims.CustomerID != "customer-uuid-1" {
		t.Errorf("CustomerID = %q, want customer-uuid-1", claims.CustomerID)
	}
	if claims.Role != "customer_viewer" {
		t.Errorf("Role = %q, want customer_viewer", claims.Role)
	}
	if len(claims.Audience) != 1 || claims.Audience[0] != testAudience {
		t.Errorf("Audience = %v, want [%s]", claims.Audience, testAudience)
	}
}

func TestVerifyValidES256(t *testing.T) {
	f := newFixture(t)
	v := newVerifier(t, f)
	header := map[string]any{"alg": "ES256", "kid": "ec-1", "typ": "JWT"}
	token := signToken(t, header, baseClaims(), ecSigner(f.ecKey))

	claims, err := v.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("Verify(valid ES256) error: %v", err)
	}
	if claims.Subject != "user-123" || claims.Role != "customer_viewer" {
		t.Errorf("unexpected claims: %+v", claims)
	}
}

func TestVerifyAudienceArray(t *testing.T) {
	f := newFixture(t)
	v := newVerifier(t, f)
	claims := baseClaims()
	claims["aud"] = []string{"some-other-service", testAudience}
	token := signToken(t, rsaHeader("rsa-1"), claims, rsaSigner(f.rsaKey))

	if _, err := v.Verify(context.Background(), token); err != nil {
		t.Fatalf("Verify(array aud containing expected) error: %v", err)
	}
}

func TestVerifyRejections(t *testing.T) {
	f := newFixture(t)
	otherRSA, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate other RSA key: %v", err)
	}
	now := time.Now().Unix()

	cases := []struct {
		name  string
		token func(t *testing.T) string
		want  error
	}{
		{
			name: "expired token",
			token: func(t *testing.T) string {
				c := baseClaims()
				c["exp"] = now - 3600
				return signToken(t, rsaHeader("rsa-1"), c, rsaSigner(f.rsaKey))
			},
			want: auth.ErrExpired,
		},
		{
			name: "wrong issuer",
			token: func(t *testing.T) string {
				c := baseClaims()
				c["iss"] = "https://evil.example.com/"
				return signToken(t, rsaHeader("rsa-1"), c, rsaSigner(f.rsaKey))
			},
			want: auth.ErrWrongIssuer,
		},
		{
			name: "wrong audience",
			token: func(t *testing.T) string {
				c := baseClaims()
				c["aud"] = "some-other-api"
				return signToken(t, rsaHeader("rsa-1"), c, rsaSigner(f.rsaKey))
			},
			want: auth.ErrWrongAudience,
		},
		{
			name: "alg none",
			token: func(t *testing.T) string {
				h := map[string]any{"alg": "none", "kid": "rsa-1", "typ": "JWT"}
				return signToken(t, h, baseClaims(), func(string) []byte { return []byte{} })
			},
			want: auth.ErrUnsupportedAlgorithm,
		},
		{
			name: "HS256 confusion with RSA public key bytes",
			token: func(t *testing.T) string {
				h := map[string]any{"alg": "HS256", "kid": "rsa-1", "typ": "JWT"}
				return signToken(t, h, baseClaims(), hmacSigner(f.rsaKey.PublicKey.N.Bytes()))
			},
			want: auth.ErrUnsupportedAlgorithm,
		},
		{
			name: "signature from a different RSA key",
			token: func(t *testing.T) string {
				return signToken(t, rsaHeader("rsa-1"), baseClaims(), rsaSigner(otherRSA))
			},
			want: auth.ErrBadSignature,
		},
		{
			name: "tampered payload (role escalation)",
			token: func(t *testing.T) string {
				valid := signToken(t, rsaHeader("rsa-1"), baseClaims(), rsaSigner(f.rsaKey))
				parts := strings.Split(valid, ".")
				c := baseClaims()
				c["role"] = "provider_admin"
				pb, _ := json.Marshal(c)
				return parts[0] + "." + b64(pb) + "." + parts[2]
			},
			want: auth.ErrBadSignature,
		},
		{
			name: "ES256 header with RSA kid",
			token: func(t *testing.T) string {
				h := map[string]any{"alg": "ES256", "kid": "rsa-1", "typ": "JWT"}
				return signToken(t, h, baseClaims(), ecSigner(f.ecKey))
			},
			want: auth.ErrBadSignature,
		},
		{
			name: "unknown kid",
			token: func(t *testing.T) string {
				return signToken(t, rsaHeader("no-such-key"), baseClaims(), rsaSigner(f.rsaKey))
			},
			want: auth.ErrUnknownKeyID,
		},
		{
			name: "missing kid",
			token: func(t *testing.T) string {
				h := map[string]any{"alg": "RS256", "typ": "JWT"}
				return signToken(t, h, baseClaims(), rsaSigner(f.rsaKey))
			},
			want: auth.ErrMalformedToken,
		},
		{
			name: "nbf in the future",
			token: func(t *testing.T) string {
				c := baseClaims()
				c["nbf"] = now + 3600
				return signToken(t, rsaHeader("rsa-1"), c, rsaSigner(f.rsaKey))
			},
			want: auth.ErrNotYetValid,
		},
		{
			name: "iat in the future",
			token: func(t *testing.T) string {
				c := baseClaims()
				c["iat"] = now + 3600
				return signToken(t, rsaHeader("rsa-1"), c, rsaSigner(f.rsaKey))
			},
			want: auth.ErrNotYetValid,
		},
		{
			name: "missing exp",
			token: func(t *testing.T) string {
				c := baseClaims()
				delete(c, "exp")
				return signToken(t, rsaHeader("rsa-1"), c, rsaSigner(f.rsaKey))
			},
			want: auth.ErrMissingClaim,
		},
		{
			name: "missing sub",
			token: func(t *testing.T) string {
				c := baseClaims()
				delete(c, "sub")
				return signToken(t, rsaHeader("rsa-1"), c, rsaSigner(f.rsaKey))
			},
			want: auth.ErrMissingClaim,
		},
		{
			name:  "two segments",
			token: func(t *testing.T) string { return "abc.def" },
			want:  auth.ErrMalformedToken,
		},
		{
			name:  "one segment",
			token: func(t *testing.T) string { return "not-a-jwt" },
			want:  auth.ErrMalformedToken,
		},
		{
			name:  "bad base64 header",
			token: func(t *testing.T) string { return "!!!.e30.c2ln" },
			want:  auth.ErrMalformedToken,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := newVerifier(t, f) // fresh verifier: cold cache per case
			claims, err := v.Verify(context.Background(), tc.token(t))
			if err == nil {
				t.Fatalf("Verify succeeded with claims %+v, want error %v", claims, tc.want)
			}
			if claims != nil {
				t.Fatalf("Verify returned non-nil claims on failure: %+v", claims)
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestAllowedAlgsRestriction(t *testing.T) {
	f := newFixture(t)
	v, err := auth.NewVerifier(auth.Config{
		Issuer:      testIssuer,
		Audience:    testAudience,
		JWKSURL:     f.server.URL,
		AllowedAlgs: []string{auth.AlgRS256},
	}, nil)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	header := map[string]any{"alg": "ES256", "kid": "ec-1", "typ": "JWT"}
	token := signToken(t, header, baseClaims(), ecSigner(f.ecKey))

	if _, err := v.Verify(context.Background(), token); !errors.Is(err, auth.ErrUnsupportedAlgorithm) {
		t.Fatalf("ES256 under RS256-only config: error = %v, want ErrUnsupportedAlgorithm", err)
	}
}

func TestKeyRotationRefetch(t *testing.T) {
	f := newFixture(t)
	v, err := auth.NewVerifier(auth.Config{
		Issuer:              testIssuer,
		Audience:            testAudience,
		JWKSURL:             f.server.URL,
		KeysRefreshCooldown: 0, // explicit: refetch on unknown kid
	}, nil)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	ctx := context.Background()

	oldToken := signToken(t, rsaHeader("rsa-1"), baseClaims(), rsaSigner(f.rsaKey))
	if _, err := v.Verify(ctx, oldToken); err != nil {
		t.Fatalf("Verify(old key) before rotation: %v", err)
	}

	rotatedKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rotated RSA key: %v", err)
	}
	f.setJWKS(buildJWKSForRSA(rotatedKey, "rsa-2"))

	newToken := signToken(t, rsaHeader("rsa-2"), baseClaims(), rsaSigner(rotatedKey))
	if _, err := v.Verify(ctx, newToken); err != nil {
		t.Fatalf("Verify(rotated key) after JWKS rotation: %v", err)
	}
}

func TestJWKSFetchFailure(t *testing.T) {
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
	token := signToken(t, rsaHeader("rsa-1"), baseClaims(), rsaSigner(f.rsaKey))

	claims, err := v.Verify(context.Background(), token)
	if claims != nil {
		t.Fatalf("claims = %+v, want nil on JWKS failure", claims)
	}
	if !errors.Is(err, auth.ErrJWKSFetch) {
		t.Fatalf("error = %v, want ErrJWKSFetch", err)
	}
}

func TestNewVerifierValidation(t *testing.T) {
	cases := []struct {
		name string
		cfg  auth.Config
	}{
		{"missing issuer", auth.Config{Audience: testAudience}},
		{"missing audience", auth.Config{Issuer: testIssuer}},
		{"HS256 configured", auth.Config{Issuer: testIssuer, Audience: testAudience, AllowedAlgs: []string{"HS256"}}},
		{"none configured", auth.Config{Issuer: testIssuer, Audience: testAudience, AllowedAlgs: []string{"none"}}},
		{"negative skew", auth.Config{Issuer: testIssuer, Audience: testAudience, ClockSkew: -time.Second}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := auth.NewVerifier(tc.cfg, nil); err == nil {
				t.Fatalf("NewVerifier(%+v) succeeded, want error", tc.cfg)
			}
		})
	}
}

func TestClockSkewTolerance(t *testing.T) {
	f := newFixture(t)
	v := newVerifier(t, f) // NewVerifier applies the default 1m skew

	// Expired 30s ago: within the default skew tolerance.
	c := baseClaims()
	c["exp"] = time.Now().Unix() - 30
	token := signToken(t, rsaHeader("rsa-1"), c, rsaSigner(f.rsaKey))
	if _, err := v.Verify(context.Background(), token); err != nil {
		t.Fatalf("Verify(expired 30s ago, within skew) error: %v", err)
	}

	// nbf 30s in the future: within the default skew tolerance.
	c = baseClaims()
	c["nbf"] = time.Now().Unix() + 30
	token = signToken(t, rsaHeader("rsa-1"), c, rsaSigner(f.rsaKey))
	if _, err := v.Verify(context.Background(), token); err != nil {
		t.Fatalf("Verify(nbf 30s ahead, within skew) error: %v", err)
	}
}

func TestOversizedTokenRejected(t *testing.T) {
	f := newFixture(t)
	v := newVerifier(t, f)
	token := signToken(t, rsaHeader("rsa-1"), baseClaims(), rsaSigner(f.rsaKey))
	parts := strings.Split(token, ".")
	oversized := parts[0] + "." + strings.Repeat("a", 20000) + "." + parts[2]
	if _, err := v.Verify(context.Background(), oversized); !errors.Is(err, auth.ErrMalformedToken) {
		t.Fatalf("oversized token: error = %v, want ErrMalformedToken", err)
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("OIDC_ISSUER", testIssuer)
	t.Setenv("OIDC_AUDIENCE", testAudience)
	t.Setenv("OIDC_JWKS_URL", "")
	t.Setenv("OIDC_ALLOWED_ALGS", "")
	t.Setenv("OIDC_CLOCK_SKEW", "")

	cfg, err := auth.ConfigFromEnv()
	if err != nil {
		t.Fatalf("ConfigFromEnv() error: %v", err)
	}
	if cfg.Issuer != testIssuer || cfg.Audience != testAudience {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}
	if cfg.KeysRefreshCooldown != auth.DefaultKeysRefreshCooldown {
		t.Fatalf("KeysRefreshCooldown = %v, want default %v", cfg.KeysRefreshCooldown, auth.DefaultKeysRefreshCooldown)
	}
}

func TestConfigFromEnvErrors(t *testing.T) {
	base := func() {
		t.Setenv("OIDC_ISSUER", testIssuer)
		t.Setenv("OIDC_AUDIENCE", testAudience)
		t.Setenv("OIDC_JWKS_URL", "")
		t.Setenv("OIDC_ALLOWED_ALGS", "")
		t.Setenv("OIDC_CLOCK_SKEW", "")
	}

	t.Run("missing issuer", func(t *testing.T) {
		base()
		t.Setenv("OIDC_ISSUER", "")
		if _, err := auth.ConfigFromEnv(); err == nil {
			t.Fatal("ConfigFromEnv() succeeded without OIDC_ISSUER")
		}
	})
	t.Run("missing audience", func(t *testing.T) {
		base()
		t.Setenv("OIDC_AUDIENCE", "")
		if _, err := auth.ConfigFromEnv(); err == nil {
			t.Fatal("ConfigFromEnv() succeeded without OIDC_AUDIENCE")
		}
	})
	t.Run("HS256 in allowed algs", func(t *testing.T) {
		base()
		t.Setenv("OIDC_ALLOWED_ALGS", "RS256,HS256")
		if _, err := auth.ConfigFromEnv(); err == nil {
			t.Fatal("ConfigFromEnv() succeeded with HS256 configured")
		}
	})
	t.Run("bad clock skew", func(t *testing.T) {
		base()
		t.Setenv("OIDC_CLOCK_SKEW", "bogus")
		if _, err := auth.ConfigFromEnv(); err == nil {
			t.Fatal("ConfigFromEnv() succeeded with bogus OIDC_CLOCK_SKEW")
		}
	})
	t.Run("explicit values", func(t *testing.T) {
		base()
		t.Setenv("OIDC_ALLOWED_ALGS", "RS256")
		t.Setenv("OIDC_CLOCK_SKEW", "5s")
		cfg, err := auth.ConfigFromEnv()
		if err != nil {
			t.Fatalf("ConfigFromEnv() error: %v", err)
		}
		if len(cfg.AllowedAlgs) != 1 || cfg.AllowedAlgs[0] != auth.AlgRS256 {
			t.Fatalf("AllowedAlgs = %v, want [RS256]", cfg.AllowedAlgs)
		}
		if cfg.ClockSkew != 5*time.Second {
			t.Fatalf("ClockSkew = %v, want 5s", cfg.ClockSkew)
		}
	})
}
