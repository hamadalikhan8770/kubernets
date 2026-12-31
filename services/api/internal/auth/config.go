// Package auth provides OIDC bearer-token configuration and
// verification for the KubeService Report API (KUB-41, slice 1 of
// KUB-9).
//
// Security contract: Verify returns claims ONLY after every check
// has passed (segment structure, algorithm allowlist, JWKS
// signature, issuer, audience, exp/nbf/iat window). Callers must
// never read provider_id, customer_id, or role from unverified
// client input; the Claims returned here are the only trusted
// source, and PostgreSQL tenant context is derived from them only
// after verification (KUB-43).
package auth

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// Supported signature algorithms. Only asymmetric algorithms are
// supported, ever. "none" and all HMAC algorithms are always
// rejected — even if configured — to prevent algorithm-confusion
// attacks against the JWKS public keys.
const (
	AlgRS256 = "RS256"
	AlgES256 = "ES256"
)

// DefaultClockSkew tolerates small clock differences between the
// identity provider and this service when checking exp/nbf/iat.
const DefaultClockSkew = time.Minute

// DefaultKeysRefreshCooldown bounds how often an unknown kid may
// force a JWKS refetch (key-rotation handling without letting
// arbitrary tokens make us hammer the IdP's JWKS endpoint).
// ConfigFromEnv applies this default; a zero Config value means
// "no cooldown" for direct programmatic construction.
const DefaultKeysRefreshCooldown = 10 * time.Second

// Config holds OIDC verification settings. Issuer and Audience are
// required.
type Config struct {
	// Issuer is the expected "iss" claim, matched exactly.
	Issuer string
	// Audience is the expected audience; the token's "aud" claim
	// (string or array) must contain it.
	Audience string
	// JWKSURL is the JSON Web Key Set endpoint. If empty, it is
	// derived as Issuer + "/.well-known/jwks.json".
	JWKSURL string
	// AllowedAlgs lists accepted "alg" header values. Defaults to
	// RS256 and ES256. Only RS256 and ES256 may be configured.
	AllowedAlgs []string
	// ClockSkew is applied to exp/nbf/iat comparisons. Zero means
	// DefaultClockSkew (applied by NewVerifier).
	ClockSkew time.Duration
	// KeysRefreshCooldown bounds JWKS refetches triggered by an
	// unknown kid. Zero means no cooldown.
	KeysRefreshCooldown time.Duration
}

// ConfigFromEnv builds a Config from OIDC_* environment variables:
//
//	OIDC_ISSUER        required
//	OIDC_AUDIENCE      required
//	OIDC_JWKS_URL      optional (default derived from issuer)
//	OIDC_ALLOWED_ALGS  optional, comma-separated (default RS256,ES256)
//	OIDC_CLOCK_SKEW    optional duration, e.g. "30s" (default 1m)
func ConfigFromEnv() (Config, error) {
	cfg := Config{
		Issuer:              strings.TrimSpace(os.Getenv("OIDC_ISSUER")),
		Audience:            strings.TrimSpace(os.Getenv("OIDC_AUDIENCE")),
		JWKSURL:             strings.TrimSpace(os.Getenv("OIDC_JWKS_URL")),
		KeysRefreshCooldown: DefaultKeysRefreshCooldown,
	}
	if cfg.Issuer == "" {
		return Config{}, errors.New("OIDC_ISSUER is required")
	}
	if cfg.Audience == "" {
		return Config{}, errors.New("OIDC_AUDIENCE is required")
	}
	if v := strings.TrimSpace(os.Getenv("OIDC_ALLOWED_ALGS")); v != "" {
		for _, alg := range strings.Split(v, ",") {
			cfg.AllowedAlgs = append(cfg.AllowedAlgs, strings.TrimSpace(alg))
		}
	}
	if v := strings.TrimSpace(os.Getenv("OIDC_CLOCK_SKEW")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return Config{}, fmt.Errorf("OIDC_CLOCK_SKEW: %w", err)
		}
		cfg.ClockSkew = d
	}
	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c Config) validate() error {
	if c.Issuer == "" {
		return errors.New("auth: issuer is required")
	}
	if c.Audience == "" {
		return errors.New("auth: audience is required")
	}
	for _, alg := range c.AllowedAlgs {
		if alg != AlgRS256 && alg != AlgES256 {
			return fmt.Errorf("auth: unsupported alg %q (only RS256 and ES256 may be configured)", alg)
		}
	}
	if c.ClockSkew < 0 {
		return errors.New("auth: clock skew must not be negative")
	}
	if c.KeysRefreshCooldown < 0 {
		return errors.New("auth: keys refresh cooldown must not be negative")
	}
	return nil
}

// jwksURL returns the explicit JWKS URL or the conventional default.
func (c Config) jwksURL() string {
	if c.JWKSURL != "" {
		return c.JWKSURL
	}
	return strings.TrimSuffix(c.Issuer, "/") + "/.well-known/jwks.json"
}

// allowedAlgs returns the effective algorithm allowlist.
func (c Config) allowedAlgs() map[string]bool {
	algs := c.AllowedAlgs
	if len(algs) == 0 {
		algs = []string{AlgRS256, AlgES256}
	}
	out := make(map[string]bool, len(algs))
	for _, a := range algs {
		out[a] = true
	}
	return out
}
