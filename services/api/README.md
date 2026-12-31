# services/api/ — Go API

Go HTTP API for KubeService Report. Structure: `cmd/server/`
(entrypoint + routing), `internal/auth/` (OIDC token verification
and bearer authentication middleware), `internal/tenanttx/`
(PostgreSQL tenant-context transactions from verified claims).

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

## PostgreSQL tenant context (KUB-43)

`internal/tenanttx.WithTx` runs database work inside a single
transaction scoped to the verified caller:

- Identity comes only from `auth.Claims` produced by verification
  (`tenanttx.WithTx(ctx, db, claims, fn)`); request parameters and
  headers are never consulted for tenant selection.
- Identity mapping (documented decision): the verified
  `provider_id` / `customer_id` / `role` claims are authoritative,
  and the helper also requires a provisioned `users` row for
  `(provider_id, oidc_subject = sub)` whose role (and, for
  viewers, customer) matches the claims — missing/mismatched rows
  fail closed. Provider roles are provider-wide; `customer_viewer`
  requires both UUIDs.
- Context is transaction-local only (`set_config('app.provider_id',
  ..., true)` / `app.customer_id`, plus `SET LOCAL ROLE
  kubeservice_viewer` for viewers) — never session-level — so
  pooled connections cannot leak one tenant's context into another
  tenant's transaction. Any failure (invalid claims, membership
  mismatch, setup/work error, cancellation) rolls back; nothing
  commits unscoped.
- `fn` must use only the provided `*sql.Tx`. Queries run without
  this helper see no rows (forced RLS is fail-closed).
- The pool must connect as the restricted `kubeservice_app` role.
  `WithTx` verifies `session_user`/`current_user` are exactly
  `kubeservice_app` and that the role is neither superuser nor
  BYPASSRLS before any tenant work, failing closed with
  `ErrUntrustedConnection` otherwise (KUB-44) — admin/migration
  credentials must never be used as the runtime pool. Both
  tenant GUCs are set transaction-locally on every transaction
  (provider sessions explicitly clear `app.customer_id`).

Configuration via env: `OIDC_ISSUER` and `OIDC_AUDIENCE` are required
for auth to be enabled; optional `OIDC_JWKS_URL`,
`OIDC_ALLOWED_ALGS`, `OIDC_CLOCK_SKEW` — see `.env.example`. If OIDC
is not configured, the server still starts, `/healthz` works, and
protected routes fail closed with 401.

Not yet implemented: login/token issuance, DB-backed HTTP routes
(the `internal/tenanttx` helper above is the entry point; the
server binary does not open a database yet), RBAC route
enforcement (KUB-42), and the product modules. No cluster access
yet.

## Develop / test

Requires Go 1.26 (see `go.mod`). CI runs gofmt check, `go vet`,
`go test` (including `-race`), and govulncheck.

```bash
go test ./services/api/...
go run ./services/api/cmd/server   # set OIDC_* env for protected routes
```

PostgreSQL integration tests for `internal/tenanttx` run against
a real PostgreSQL 16 with migrations 000001-000008 applied (see
`db/README.md`):

```bash
TENANTTX_TEST_DATABASE_URL=postgres://postgres:postgres@localhost:5432/kubeservice_test?sslmode=disable \
  go test -tags=integration ./services/api/internal/tenanttx/...
```

The superuser URL is used only for setup/seeding; the tests
connect as the genuine non-superuser `kubeservice_app` role and
prove tenant isolation, viewer read-only downgrade, fail-closed
identity handling, context clearing on pooled connections, audit
append-only behaviour, and concurrent isolation. The
`github.com/lib/pq` driver (v1.10.9) is **vendored** (pinned in
`go.mod`, packages under `vendor/`), so builds and tests are
hermetic — no network fetch is needed. To update it, run
`go get github.com/lib/pq@v<version> && go mod tidy &&
go mod vendor` with Go 1.26 and commit the result. Without the
`integration` tag and env var these tests do not run (they skip
explicitly when the env var is unset).
