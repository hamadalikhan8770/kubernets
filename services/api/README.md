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
- `POST /api/v1/clusters/{clusterID}/collector-credentials` —
  provider-admin only. Issues a random cluster-scoped machine credential
  for an active cluster and returns its raw value once. Default lifetime
  is 90 days; callers may request a shorter/longer expiry up to one year.
- `DELETE /api/v1/clusters/{clusterID}/collector-credentials/{credentialID}` —
  provider-admin only. Revokes the credential immediately; unknown and
  cross-provider resources are indistinguishable.
- `GET /api/v1/clusters/{id}/drift` — authenticated tenant-scoped drift
  findings, including status, evidence, and last-seen time.
- `GET /api/v1/clusters/{id}/drift-baselines` — authenticated tenant-scoped
  latest baseline revision, or `{"baseline":null}` when none exists.
- `POST /api/v1/clusters/{id}/drift-baselines` — provider-admin only.
  Appends an immutable baseline revision. The only supported configuration
  field is Deployment `spec.replicas`; the API rejects unknown fields,
  duplicate resources, invalid Kubernetes names, and unsupported severity.
  Tenant and owner identity come from verified claims and database membership.
- `POST /api/v1/collector/snapshots` — collector machine-auth route,
  separate from human OIDC. Accepts only a dedicated `ksc_...` bearer
  credential and a bounded schema-versioned JSON snapshot. All tenant and
  cluster scope comes from the credential's database record. Identical
  retries return 204 without a second row; reuse of a collection ID with
  different content returns 409. It derives health status server-side.

Machine credentials use `ksc_<credential UUID>.<base64url 256-bit secret>`.
Only the SHA-256 digest is stored; the API does not expose a credential
read/list endpoint. Credential authentication checks expiry, revocation,
and active cluster relationship inside the same transaction used for the
snapshot insert. The application connection remains the restricted
`kubeservice_app` role and snapshot persistence uses
`tenanttx.WithCollectorTx` plus forced RLS.

## Configuration drift (Phase 5 implementation)

The drift evaluator compares collector snapshot Deployments against
append-only, cluster-owned baseline revisions. It reports missing,
unexpected, and modified Deployments with expected/observed evidence. A
subsequent matching snapshot resolves open findings; a later regression
reopens the stable finding and increments its reopen count. Collection and
evaluation are committed in the same tenant-scoped transaction; repeated
snapshot deliveries do not evaluate or increment findings twice, and
out-of-order snapshots do not replace the latest evaluation. Equal
collection timestamps are ordered by a server-assigned ingestion sequence
rather than by random collection IDs.

**Supported surface (Phase 5).** Resource kind: `Deployment` only.
Compared fields, per baseline Deployment identified by namespace/name:

| Field | Source in snapshot | Compared when baseline contains |
|---|---|---|
| `replicas` | `spec.replicas` (desired) | always |
| `containers[].image` | `spec.template.spec.containers[].image` | `containers` |
| `containers[].env_names` | `spec.template.spec.containers[].env[].name` — **names only** | that container's `env_names` |
| `labels` | `metadata.labels` | `labels` |

A field absent from a baseline revision is unmanaged (no findings for it);
a field present but empty is managed and expects the empty value. This
keeps replica-only baselines stored before this surface existed valid:
they continue to compare replicas only. Modified fields produce separate
findings (`/<field>` finding keys: `replicas`, `images`, `labels`,
`environment`) sharing the Deployment's severity, so image, label, and
environment-name changes are individually actionable.

**Sensitive-field exclusions.** Environment variable *values* (inline
`value` or `valueFrom` Secret/ConfigMap references) are never collected,
accepted, stored, or compared: the collector does not decode them, the
snapshot contract has no value field, strict JSON decoding rejects them
at ingestion and at baseline creation (unknown fields are refused), and
tests pin this behaviour. Also deliberately excluded: volumes, init and
ephemeral containers, Secrets, ConfigMaps, all other resource kinds (the
collector's RBAC and endpoint allowlist are unchanged — it still cannot
read Secrets), and remediation linkage (Module 5). Container lists are
normalized deterministically (sorted by name; env names sorted and
deduplicated) before comparison and evidence generation.

Provider administrators can create a baseline with JSON shaped as:

```json
{
  "deployments": [
    {
      "namespace": "production", "name": "api", "replicas": 3,
      "severity": "critical",
      "containers": [
        {"name": "main", "image": "registry.example/api:v1.2.3",
         "env_names": ["LOG_LEVEL", "TZ"]}
      ],
      "labels": {"app": "api", "team/name": "payments"}
    }
  ]
}
```

Only the documented allowlisted fields are accepted. The dashboard can
append a new revision seeded from the latest collector snapshot
(replicas, containers, env names, and labels included when the snapshot
carries them).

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

Upgrade readiness (Phase 6, Module 3): collector snapshots that
report an API server version are assessed for the next minor
candidate in the ingestion transaction, against the embedded,
versioned Kubernetes lifecycle/skew catalog
(`internal/upgrade`; dataset `2026-12-31.1` from the official
Kubernetes releases, patch-releases, version-skew-policy, and
deprecation-guide pages, with a documented refresh procedure).
Results are `ready`/`warning`/`blocked` (or `unknown` without a
usable server version) with explainable findings, evidence,
dataset provenance, and a read-time stale flag:

```text
GET  /api/v1/clusters/{id}/upgrade                 (reports.read)
POST /api/v1/clusters/{id}/upgrade/evaluations     (provider.administer)
```

The POST body is optional (`{"target_version":"1.38"}` or
`{"target_version":"1.38.0"}`); targets must not skip a minor
version. Assessments cover version lifecycle and kubelet skew
only: workload API usage, kube-proxy/control-plane component
versions, admission webhooks, etcd, kubectl, and provider
constraints are not collected and are published as unverified
prerequisites on every result. See
`docs/roadmap/PHASE_6_UPGRADE_READINESS_EXECUTION.md`.

Security & reliability findings (Phase 7) are produced during
collector ingestion by the versioned catalogue `2027-01-02.1`
(`services/api/internal/security`): 11 deterministic pod-level
checks with evidence, explanations and guidance, persisted with a
drift-style lifecycle (migration 000013 — `finding_key` dedupe,
auto-resolution, reopen counting). Only snapshots whose collector
reported pod security metadata (`security_metadata`) are evaluated;
others are skipped without side effects. `GET /clusters/{id}/security`
returns the additive finding fields (`check_id`, resource identity,
`status`, `last_seen_at`, `reopen_count`; catalogue details in
`details`). RBAC-object and NetworkPolicy checks are deliberately
deferred pending reviewed collector-permission proposals. See
`docs/roadmap/PHASE_7_SECURITY_RELIABILITY_EXECUTION.md`.

Not yet implemented: login/token issuance (tokens are verified,
but there is no configured production login), product routes using
the `data.write` permission, cluster write endpoints, general
configuration drift beyond the Deployment replica baseline, and
reports/remediation workflows.
The collector pipeline is a separate machine-authenticated path; it does
not reuse OIDC user tokens. A real Kubernetes cluster and an approved
identity provider are still required for end-to-end operational
verification and provider-admin credential provisioning, respectively.

## Develop / test

Requires Go 1.26 (see `go.mod`). CI runs gofmt check, `go vet`,
`go test` (including `-race`), and govulncheck.

```bash
go test ./services/api/...
go run ./services/api/cmd/server   # set OIDC_* env for protected routes
```

PostgreSQL integration tests for `internal/tenanttx` and
`internal/clusters` run against a real PostgreSQL 16 with
migrations 000001-000012 applied (see `db/README.md`). Both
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
