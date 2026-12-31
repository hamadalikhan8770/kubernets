package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Verification failure reasons. Callers (the KUB-40 middleware)
// must map every one of these to a generic 401 and never expose to
// the client which specific check failed.
var (
	ErrMalformedToken       = errors.New("auth: malformed token")
	ErrUnsupportedAlgorithm = errors.New("auth: unsupported algorithm")
	ErrUnknownKeyID         = errors.New("auth: unknown key id")
	ErrBadSignature         = errors.New("auth: bad signature")
	ErrWrongIssuer          = errors.New("auth: wrong issuer")
	ErrWrongAudience        = errors.New("auth: wrong audience")
	ErrExpired              = errors.New("auth: token expired")
	ErrNotYetValid          = errors.New("auth: token not yet valid")
	ErrMissingClaim         = errors.New("auth: missing required claim")
	ErrJWKSFetch            = errors.New("auth: failed to fetch JWKS")
)

// Claims is the verified identity extracted from a valid token.
// Instances are produced only by Verifier.Verify after all checks
// pass, so ProviderID/CustomerID/Role come from the identity
// provider — never from unverified client input.
type Claims struct {
	Subject    string
	Issuer     string
	Audience   []string
	ExpiresAt  time.Time
	IssuedAt   time.Time
	NotBefore  time.Time
	ProviderID string
	CustomerID string
	Role       string
}

type header struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

type claimsWire struct {
	Subject    string   `json:"sub"`
	Issuer     string   `json:"iss"`
	Audience   audience `json:"aud"`
	ExpiresAt  int64    `json:"exp"`
	IssuedAt   int64    `json:"iat"`
	NotBefore  int64    `json:"nbf"`
	ProviderID string   `json:"provider_id"`
	CustomerID string   `json:"customer_id"`
	Role       string   `json:"role"`
}

// audience accepts both the JWT string and array forms of "aud".
type audience []string

func (a *audience) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*a = []string{single}
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

// Verifier verifies OIDC bearer tokens against a JWKS endpoint.
// It is safe for concurrent use.
type Verifier struct {
	cfg     Config
	allowed map[string]bool
	client  *http.Client

	mu        sync.Mutex
	keys      map[string]crypto.PublicKey
	fetchedAt time.Time // last successful JWKS fetch; zero = cold cache
}

// NewVerifier validates cfg and returns a Verifier. A nil
// httpClient selects a client with a 10s timeout (JWKS fetches
// additionally respect the caller's context deadline).
func NewVerifier(cfg Config, httpClient *http.Client) (*Verifier, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if cfg.ClockSkew == 0 {
		cfg.ClockSkew = DefaultClockSkew
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &Verifier{
		cfg:     cfg,
		allowed: cfg.allowedAlgs(),
		client:  httpClient,
		keys:    map[string]crypto.PublicKey{},
	}, nil
}

// maxTokenSize bounds token length. Real access tokens are far
// smaller; rejecting oversized input before any decoding keeps
// malformed or hostile tokens cheap to drop.
const maxTokenSize = 16 << 10

// Verify fully verifies token and returns its claims. On any
// failure it returns nil claims and an error wrapping one of the
// Err* values above. Claims are checked only after the signature
// has passed, so nothing in an unverified payload is ever trusted.
func (v *Verifier) Verify(ctx context.Context, token string) (*Claims, error) {
	if len(token) > maxTokenSize {
		return nil, fmt.Errorf("%w: token exceeds %d bytes", ErrMalformedToken, maxTokenSize)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: want 3 segments, got %d", ErrMalformedToken, len(parts))
	}
	enc := base64.RawURLEncoding
	headerBytes, err := enc.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: header encoding: %v", ErrMalformedToken, err)
	}
	var h header
	if err := json.Unmarshal(headerBytes, &h); err != nil {
		return nil, fmt.Errorf("%w: header json: %v", ErrMalformedToken, err)
	}
	// The algorithm allowlist is enforced BEFORE any key lookup so
	// "none" and HMAC-confusion tokens never reach key handling.
	if !v.allowed[h.Alg] {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, h.Alg)
	}
	if h.Kid == "" {
		return nil, fmt.Errorf("%w: missing kid header", ErrMalformedToken)
	}
	key, err := v.keyFor(ctx, h.Kid)
	if err != nil {
		return nil, err
	}
	sig, err := enc.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: signature encoding: %v", ErrMalformedToken, err)
	}
	if err := verifySignature(h.Alg, key, parts[0]+"."+parts[1], sig); err != nil {
		return nil, err
	}
	payloadBytes, err := enc.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: payload encoding: %v", ErrMalformedToken, err)
	}
	var wire claimsWire
	if err := json.Unmarshal(payloadBytes, &wire); err != nil {
		return nil, fmt.Errorf("%w: payload json: %v", ErrMalformedToken, err)
	}
	return v.checkClaims(wire)
}

// verifySignature checks sig over signingInput for RS256/ES256.
// The key type must match the algorithm family.
func verifySignature(alg string, key crypto.PublicKey, signingInput string, sig []byte) error {
	sum := sha256.Sum256([]byte(signingInput))
	switch alg {
	case AlgRS256:
		pub, ok := key.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("%w: key type %T does not match alg %s", ErrBadSignature, key, alg)
		}
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
			return fmt.Errorf("%w: %v", ErrBadSignature, err)
		}
		return nil
	case AlgES256:
		pub, ok := key.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("%w: key type %T does not match alg %s", ErrBadSignature, key, alg)
		}
		if len(sig) != 64 {
			return fmt.Errorf("%w: ES256 signature must be 64 bytes, got %d", ErrBadSignature, len(sig))
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(pub, sum[:], r, s) {
			return ErrBadSignature
		}
		return nil
	default:
		return fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, alg)
	}
}

// checkClaims validates issuer/audience/subject and the time
// window of an already signature-verified payload.
func (v *Verifier) checkClaims(wire claimsWire) (*Claims, error) {
	if wire.Issuer != v.cfg.Issuer {
		return nil, fmt.Errorf("%w: got %q", ErrWrongIssuer, wire.Issuer)
	}
	if wire.Subject == "" {
		return nil, fmt.Errorf("%w: sub", ErrMissingClaim)
	}
	if wire.ExpiresAt == 0 {
		return nil, fmt.Errorf("%w: exp", ErrMissingClaim)
	}
	audOK := false
	for _, a := range wire.Audience {
		if a == v.cfg.Audience {
			audOK = true
			break
		}
	}
	if !audOK {
		return nil, fmt.Errorf("%w: want %q in %v", ErrWrongAudience, v.cfg.Audience, []string(wire.Audience))
	}
	now := time.Now()
	skew := v.cfg.ClockSkew
	exp := time.Unix(wire.ExpiresAt, 0)
	if now.After(exp.Add(skew)) {
		return nil, fmt.Errorf("%w: exp %s", ErrExpired, exp.Format(time.RFC3339))
	}
	var nbf, iat time.Time
	if wire.NotBefore != 0 {
		nbf = time.Unix(wire.NotBefore, 0)
		if now.Add(skew).Before(nbf) {
			return nil, fmt.Errorf("%w: nbf %s", ErrNotYetValid, nbf.Format(time.RFC3339))
		}
	}
	if wire.IssuedAt != 0 {
		iat = time.Unix(wire.IssuedAt, 0)
		if iat.After(now.Add(skew)) {
			return nil, fmt.Errorf("%w: iat %s", ErrNotYetValid, iat.Format(time.RFC3339))
		}
	}
	return &Claims{
		Subject:    wire.Subject,
		Issuer:     wire.Issuer,
		Audience:   []string(wire.Audience),
		ExpiresAt:  exp,
		IssuedAt:   iat,
		NotBefore:  nbf,
		ProviderID: wire.ProviderID,
		CustomerID: wire.CustomerID,
		Role:       wire.Role,
	}, nil
}

// keyFor returns the cached key for kid, fetching the JWKS on a
// cache miss (cold cache or key rotation), subject to the
// configured refresh cooldown for warm caches.
func (v *Verifier) keyFor(ctx context.Context, kid string) (crypto.PublicKey, error) {
	v.mu.Lock()
	if key, ok := v.keys[kid]; ok {
		v.mu.Unlock()
		return key, nil
	}
	lastFetch := v.fetchedAt
	v.mu.Unlock()

	if !lastFetch.IsZero() && v.cfg.KeysRefreshCooldown > 0 && time.Since(lastFetch) < v.cfg.KeysRefreshCooldown {
		return nil, fmt.Errorf("%w: %q", ErrUnknownKeyID, kid)
	}
	if err := v.refresh(ctx); err != nil {
		return nil, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if key, ok := v.keys[kid]; ok {
		return key, nil
	}
	return nil, fmt.Errorf("%w: %q", ErrUnknownKeyID, kid)
}

// refresh fetches and replaces the cached JWKS key set.
func (v *Verifier) refresh(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.cfg.jwksURL(), nil)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrJWKSFetch, err)
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrJWKSFetch, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: status %s", ErrJWKSFetch, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("%w: read body: %v", ErrJWKSFetch, err)
	}
	keys, err := parseJWKS(body)
	if err != nil {
		return fmt.Errorf("%w: parse: %v", ErrJWKSFetch, err)
	}
	v.mu.Lock()
	v.keys = keys
	v.fetchedAt = time.Now()
	v.mu.Unlock()
	return nil
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
	Crv string `json:"crv"`
}

type jwksDoc struct {
	Keys []jwk `json:"keys"`
}

// parseJWKS builds a kid -> public key map from a JWKS document.
// Only RSA and EC P-256 signature keys (use=sig or unspecified)
// are usable; other keys are skipped.
func parseJWKS(body []byte) (map[string]crypto.PublicKey, error) {
	var doc jwksDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	keys := make(map[string]crypto.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Kid == "" {
			continue
		}
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		switch k.Kty {
		case "RSA":
			nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
			if err != nil {
				return nil, fmt.Errorf("kid %q: n: %v", k.Kid, err)
			}
			eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
			if err != nil {
				return nil, fmt.Errorf("kid %q: e: %v", k.Kid, err)
			}
			n := new(big.Int).SetBytes(nBytes)
			if n.Sign() <= 0 {
				return nil, fmt.Errorf("kid %q: modulus is not positive", k.Kid)
			}
			eBig := new(big.Int).SetBytes(eBytes)
			if !eBig.IsInt64() {
				return nil, fmt.Errorf("kid %q: exponent too large", k.Kid)
			}
			e := int(eBig.Int64())
			if e < 3 {
				return nil, fmt.Errorf("kid %q: exponent %d is too small", k.Kid, e)
			}
			keys[k.Kid] = &rsa.PublicKey{N: n, E: e}
		case "EC":
			if k.Crv != "P-256" {
				continue // only P-256 (ES256) is supported
			}
			xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
			if err != nil {
				return nil, fmt.Errorf("kid %q: x: %v", k.Kid, err)
			}
			yBytes, err := base64.RawURLEncoding.DecodeString(k.Y)
			if err != nil {
				return nil, fmt.Errorf("kid %q: y: %v", k.Kid, err)
			}
			keys[k.Kid] = &ecdsa.PublicKey{
				Curve: elliptic.P256(),
				X:     new(big.Int).SetBytes(xBytes),
				Y:     new(big.Int).SetBytes(yBytes),
			}
		default:
			continue
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("no usable keys")
	}
	return keys, nil
}
