# services/api/ — Go API

Go HTTP API for KubeService Report. Structure: `cmd/server/`
(entrypoint + routing), `internal/auth/` (OIDC token verification
and bearer authentication middleware), `internal/authz/`
(centralized role-based authorization), `internal/tenanttx/`
(PostgreSQL tenant-context transactions from verified claims),
`internal/clusters/` (first database-backed resource:
tenant-scoped read-only cluster listing).

## Endpoints

- `GET /healthz` — public infrastructure health (no auth; for
  probes). Returns `{"status":"ok","service":"kubeservice-api","stage":"groundwork"}`.
- `GET /api/v1/me` — protected. Requires a valid OIDC bearer token
  whose verified role is one of the three known roles
  (`provider_admin`, `provider_operator`, `customer_viewer`;
  guarded by `authz.Require(authz.PermissionMeRead)`) and echoes
  the verified caller's identity claims (`subject`, `provider_id`,
  `customer_id`, `role`). A valid token with an unknown role gets
  a generic 403. Minimal protected surface until real resources
  land.
- `GET /api/v1/clusters` — protected, read-only (KUB-49 Phase 1).
  Requires a valid OIDC bearer token guarded by
  `authz.Require(authz.PermissionReportsRead)` (all three known
  roles hold `reports.read`; tenant *scope* is enforced by
  `tenanttx.WithTxReadOnly` + forced RLS, not by the permission).
  Returns `{"clusters":[{id,provider_id,customer_id,name,kube_version,region,status}, ...]}`
  in deterministic order (name, then id); `kube_version`/`region`
  are `null` when unset, and an empty tenant yields
  `{"clusters":[]}`. Provider roles see their whole provider;
  `customer_viewer` sees only its own customer's clusters. The
  handler reads existing cluster records from PostgreSQL; it
  does not connect to Kubernetes itself. Go's `GET` route
  pattern also matches `HEAD`; all other unsupported methods
  answer 405. Unauthenticated → generic 401;
  unknown role → generic 403; valid token with no provisioned
  user row → generic 500 (fail-closed, no data leaked); no
  `DATABASE_URL` configured → generic 503 while `/healthz` and
  `/api/v1/me` keep working. The handler issues one fixed
  static `SELECT` — no bind parameters and no
  request-controlled SQL interpolation — inside a read-only
  tenant transaction; see the tenant-context limitation below
  before relying on it.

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

## Authorization (KUB-42)

`internal/authz` is the single authorization layer. Middleware
order is fixed: authentication first (KUB-40 `auth.Middleware`
verifies the bearer token and stores claims), then authorization
(`authz.Require(permission)` checks the verified claims). Routes
declare a permission; handlers never compare role strings.

- Identity is read only through `auth.ClaimsFromContext` —
  headers, query parameters and bodies are never consulted, so
  client-supplied role/identity values cannot escalate access.
- Missing/invalid authentication → generic `401` (auth layer;
  `Require` also fails closed with 401 if claims are absent).
  Authenticated but unauthorized (unknown role, or role lacking
  the permission) → generic `403` with body
  `{"error":"forbidden"}` — no role or permission names leak.
- Default deny: unknown roles have no permissions and unknown
  permissions are denied for every role. Role matching is exact.
- The check is method-agnostic and depends only on the verified
  claims, so it cannot be skipped by varying the request shape.

Permission matrix (least-privilege; grounded in the KUB-2
personas — see the `authz` package documentation for the basis
of each row):

| Permission | provider_admin | provider_operator | customer_viewer |
|---|---|---|---|
| `me.read` | ✓ | ✓ | ✓ |
| `reports.read` | ✓ | ✓ | ✓ (own tenant only) |
| `provider.administer` | ✓ | ✗ | ✗ |
| `data.write` | ✗ | ✓ | ✗ |

`data.write` is a recorded least-privilege **assumption** (not
an approved product requirement): future remediation-tracking
mutations are operator actions under separation of duties, and
viewers stay read-only. No routes use `provider.administer` or
`data.write` yet; `GET /api/v1/clusters` is guarded by
`reports.read` since KUB-49 (all known roles hold it, so it acts
as the authenticated-known-role gate there). Permissions control
*capability*; tenant *scope* (provider-wide vs own-customer)
remains enforced by `tenanttx.WithTx`/`WithTxReadOnly` + RLS
(KUB-43/44/47), and the database-level `kubeservice_viewer` role
remains the viewer's read-only backstop. Database-backed
handlers must use `tenanttx.WithTx` (writes) or
`tenanttx.WithTxReadOnly` (reads) with the verified claims —
never raw queries.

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
- Immediately before commit, `WithTx` re-reads both tenant GUCs
  and rolls back with `ErrContextTampered` if they differ from the
  claimed tenant (KUB-47). This catches tampering *left in place*
  at commit (including session-level changes). It cannot detect
  transient tampering restored before commit — proven on
  PostgreSQL 16 — and spoofed reads are never prevented; see
  `docs/security-tenant-context-evaluation.md` §3.5. Handler SQL
  must use bind parameters for any values (no string-built SQL,
  no multi-statement strings); the clusters handler's single
  SELECT needs no values, so it is a fixed static statement
  with no interpolation.
- Use `WithTxReadOnly` for read-only handlers: it begins a
  read-only transaction, so the database rejects writes even
  under a spoofed GUC.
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

Not yet implemented: login/token issuance (tokens are verified,
but there is no login flow), product routes using the
`provider.administer` / `data.write` permissions, cluster write
endpoints, and the remaining product modules.
`GET /api/v1/clusters` is the first database-backed route: the
server opens a PostgreSQL pool from `DATABASE_URL` and the
handler reads existing cluster records through
`internal/tenanttx`. No cluster access yet: nothing here
connects to Kubernetes itself (the collector-to-cluster
connection is not implemented).

## Develop / test

Requires Go 1.26 (see `go.mod`). CI runs gofmt check, `go vet`,
`go test` (including `-race`), and govulncheck.

```bash
go test ./services/api/...
go run ./services/api/cmd/server   # set OIDC_* env for protected routes
```

PostgreSQL integration tests for `internal/tenanttx` and
`internal/clusters` run against a real PostgreSQL 16 with
migrations 000001-000008 applied (see `db/README.md`). Both
suites reseed the same tables, so run the packages serially
(`-p 1`) when executing them together:

```bash
TENANTTX_TEST_DATABASE_URL=postgres://postgres:postgres@localhost:5432/kubeservice_test?sslmode=disable \
  go test -p 1 -tags=integration ./services/api/internal/tenanttx/... ./services/api/internal/clusters/...
```

The superuser URL is used only for setup/seeding; the tests
connect as the genuine non-superuser `kubeservice_app` role and
prove tenant isolation, viewer read-only downgrade, fail-closed
identity handling, context clearing on pooled connections, audit
append-only behaviour, and concurrent isolation. The clusters
suite additionally drives real signed tokens through the full
JWT + RBAC + handler chain to prove provider-wide visibility,
customer-viewer confinement, cross-tenant isolation, rejected
unsupported methods (405), and fail-closed identity mismatch.
The
`github.com/lib/pq` driver (v1.10.9) is **vendored** (pinned in
`go.mod`, packages under `vendor/`), so builds and tests are
hermetic — no network fetch is needed. To update it, run
`go get github.com/lib/pq@v<version> && go mod tidy &&
go mod vendor` with Go 1.26 and commit the result. Without the
`integration` tag and env var these tests do not run (they skip
explicitly when the env var is unset).
