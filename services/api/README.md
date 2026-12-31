# services/api/ — Go API

Go HTTP API for KubeService Report. Structure: `cmd/server/`
(entrypoint + routing), `internal/auth/` (OIDC token verification
and bearer authentication middleware).

## Endpoints

- `GET /healthz` — public infrastructure health (no auth; for
  probes). Returns `{"status":"ok","service":"kubeservice-api","stage":"groundwork"}`.
- `GET /api/v1/me` — protected. Requires a valid OIDC bearer token
  and echoes the verified caller's identity claims (`subject`,
  `provider_id`, `customer_id`, `role`). Minimal protected surface
  until real resources land.

## Authentication (KUB-41 verification + KUB-40 middleware)

- Tokens are read **only** from the `Authorization: Bearer <token>`
  header. Exactly **one** `Authorization` header value is required —
  zero or multiple values are rejected. Tokens are never accepted
  from query parameters or request bodies.
- Verification (JWKS signature, issuer, audience, expiry, algorithms
  RS256/ES256) completes before any claim is trusted;
  `provider_id` / `customer_id` / `role` come only from a fully
  verified token — never from unverified client input.
- Every authentication failure returns the same generic
  `401 {"error":"unauthorized"}` (plus `WWW-Authenticate: Bearer`):
  verifier details are never exposed, the raw token is never
  logged, and the `Authorization` header is stripped before
  downstream handlers run.
- Handlers retrieve identity via `auth.ClaimsFromContext`
  (defensive copy; `ok=false` when unauthenticated — fail closed,
  never fall back to client-supplied identity values).

Configuration via env: `OIDC_ISSUER` and `OIDC_AUDIENCE` are required
for auth to be enabled; optional `OIDC_JWKS_URL`,
`OIDC_ALLOWED_ALGS`, `OIDC_CLOCK_SKEW` — see `.env.example`. If OIDC
is not configured, the server still starts, `/healthz` works, and
protected routes fail closed with 401.

Not yet implemented: login/token issuance, PostgreSQL tenant
context from verified claims (KUB-43), RBAC route enforcement
(KUB-42), and the product modules. No database or cluster access
yet.

## Develop / test

Requires Go 1.26 (see `go.mod`). CI runs gofmt check, `go vet`,
`go test` (including `-race`), and govulncheck.

```bash
go test ./services/api/...
go run ./services/api/cmd/server   # set OIDC_* env for protected routes
```
