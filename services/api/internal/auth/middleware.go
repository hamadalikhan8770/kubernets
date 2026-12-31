package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
)

// claimsContextKey is the context key under which Middleware
// stores verified claims. It is unexported so that only this
// package can set it — and only Middleware, after successful
// verification, ever does.
type claimsContextKey struct{}

// ClaimsFromContext returns the verified claims stored by
// Middleware for this request. ok is false when the request did
// not pass through Middleware successfully. Callers must fail
// closed on false and must never fall back to identity values
// from headers, query parameters, or request bodies: the claims
// returned here are the only trusted source of identity. The
// returned value is a copy; mutating it does not affect the
// stored claims.
func ClaimsFromContext(ctx context.Context) (*Claims, bool) {
	claims, ok := ctx.Value(claimsContextKey{}).(*Claims)
	if !ok || claims == nil {
		return nil, false
	}
	out := *claims
	out.Audience = append([]string(nil), claims.Audience...)
	return &out, true
}

// Middleware returns HTTP middleware that admits only requests
// carrying a valid OIDC bearer token. The token is read
// exclusively from the Authorization header ("Bearer <token>")
// and verified with v. On any failure — missing or malformed
// header, invalid/expired/unverifiable token, or a nil verifier
// (misconfiguration) — it responds with a generic 401 and does
// not call the next handler. Failure responses never reveal
// which check failed, and the raw token is never logged.
func Middleware(v *Verifier) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := authenticate(r, v)
			if !ok {
				writeUnauthorized(w)
				return
			}
			ctx := context.WithValue(r.Context(), claimsContextKey{}, claims)
			req := r.WithContext(ctx)
			// Downstream handlers work from verified claims only:
			// drop the credential (on a cloned header map) so it
			// cannot leak through handler logging or error paths.
			req.Header = r.Header.Clone()
			req.Header.Del("Authorization")
			next.ServeHTTP(w, req)
		})
	}
}

// authenticate extracts and verifies the bearer token. Every
// failure collapses to ok=false; verifier error details are
// deliberately neither surfaced to the client nor logged (the
// token itself must never reach logs either).
func authenticate(r *http.Request, v *Verifier) (*Claims, bool) {
	if v == nil {
		return nil, false // fail closed on misconfiguration
	}
	// Exactly one Authorization header value is required.
	// Header.Get would silently return the first value when a
	// client sends duplicates, so inspect Values explicitly and
	// reject zero or multiple values (fail closed) — never
	// authenticate on one of several values.
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return nil, false
	}
	token, ok := bearerToken(values[0])
	if !ok {
		return nil, false
	}
	claims, err := v.Verify(r.Context(), token)
	if err != nil || claims == nil {
		return nil, false
	}
	return claims, true
}

// bearerToken extracts the token from an Authorization header
// value of the form "Bearer <token>". The scheme is
// case-insensitive (RFC 7235) and the value must consist of
// exactly the scheme and one token field. Tokens are accepted
// from this header only — never from query parameters or bodies,
// where they would leak into logs, caches, and referrers.
func bearerToken(header string) (string, bool) {
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}
	return parts[1], true
}

// writeUnauthorized writes the single generic authentication
// failure response used for every rejection, so responses do
// not leak which verification check failed.
func writeUnauthorized(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("WWW-Authenticate", "Bearer")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
}
