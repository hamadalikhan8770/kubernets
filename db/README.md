# Database (KUB-8)

PostgreSQL schema for KubeService Report. Entities follow the Notion
"Database Architecture & Data Model" page; every tenant row carries
`provider_id` (and `customer_id` where applicable).

## Layout

- `migrations/000001_initial_schema.{up,down}.sql` — providers,
  customers, users, clusters, audit_log + indexes + RLS policies +
  app role. Rollback drops tables and helper functions; the
  `kubeservice_app` role is kept because roles are cluster-global.
- `migrations/000002_audit_actor_fk.{up,down}.sql` — audit actor FK
  deletion policy: `ON DELETE SET NULL (actor_user_id)` only
  (superseded by 000008 RESTRICT).
- `migrations/000003_customers_with_check.{up,down}.sql` — customers
  RLS `WITH CHECK` also enforces the customer scope.
- `migrations/000004_viewer_role.{up,down}.sql` — SELECT-only
  `kubeservice_viewer` role for `customer_viewer` sessions.
- `migrations/000005_viewer_membership.{up,down}.sql` — grants
  `kubeservice_viewer` TO `kubeservice_app` WITH SET TRUE,
  INHERIT FALSE so the backend can downgrade per request.
- `migrations/000006_audit_trigger_id.{up,down}.sql` — audit trigger
  compares every column including `id` before allowing the (then)
  actor-null carve-out; the carve-out itself was removed by 000008.
- `migrations/000007_audit_visibility.{up,down}.sql` — audit-log RLS:
  customer-scoped sessions see only their own customer's rows;
  provider-wide rows are provider-session only.
- `migrations/000008_audit_actor_restrict.{up,down}.sql` — actor FK
  `ON DELETE RESTRICT` + strict append-only trigger rejecting every
  audit UPDATE/DELETE (no carve-out).
- `tests/tenant_isolation.sql` — integration test proving provider
  isolation, customer scoping, blocked cross-tenant inserts, and
  append-only audit rows. Runs in one transaction, rolled back.

## Local usage

Start PostgreSQL from the repo root, then apply migrations as
the ADMIN/bootstrap user (the compose superuser `kubeservice`).
Admin credentials are for migrations/setup ONLY — never for the
API runtime pool (superusers bypass RLS). Passwords come from
your environment (see `.env.example`); compose also provisions
the restricted runtime `kubeservice_app` LOGIN role via
`deploy/docker/postgres-init-app-role.sh`:

```bash
docker compose up -d postgres
export DATABASE_URL_ADMIN="postgres://kubeservice:${POSTGRES_PASSWORD}@localhost:5432/kubeservice?sslmode=disable"
```

(The migration commands below use `$DATABASE_URL_ADMIN`.)
Runtime/test connections use a separate restricted DSN, e.g.
`postgres://kubeservice_app:${KUBESERVICE_APP_PASSWORD}@localhost:5432/kubeservice?sslmode=disable`
— `tenanttx.WithTx` rejects any pool that is not exactly that
restricted identity (KUB-44).
psql "$DATABASE_URL_ADMIN" -v ON_ERROR_STOP=1 -f db/migrations/000001_initial_schema.up.sql
psql "$DATABASE_URL_ADMIN" -v ON_ERROR_STOP=1 -f db/migrations/000002_audit_actor_fk.up.sql
psql "$DATABASE_URL_ADMIN" -v ON_ERROR_STOP=1 -f db/migrations/000003_customers_with_check.up.sql
psql "$DATABASE_URL_ADMIN" -v ON_ERROR_STOP=1 -f db/migrations/000004_viewer_role.up.sql
psql "$DATABASE_URL_ADMIN" -v ON_ERROR_STOP=1 -f db/migrations/000005_viewer_membership.up.sql
psql "$DATABASE_URL_ADMIN" -v ON_ERROR_STOP=1 -f db/migrations/000006_audit_trigger_id.up.sql
psql "$DATABASE_URL_ADMIN" -v ON_ERROR_STOP=1 -f db/migrations/000007_audit_visibility.up.sql
psql "$DATABASE_URL_ADMIN" -v ON_ERROR_STOP=1 -f db/migrations/000008_audit_actor_restrict.up.sql
psql "$DATABASE_URL_ADMIN" -v ON_ERROR_STOP=1 -f db/tests/tenant_isolation.sql
# rollback: apply the .down.sql files in reverse order (000008 -> 000001)
```

CI runs the same migration + test against a PostgreSQL 16 service
container (job `DB migrations + tenant isolation`), including a
rollback-and-reapply pass.

## Tenant isolation model

- RLS is enabled and forced on all tenant tables; policies are
  **fail-closed** — with no tenant context, queries return 0 rows.
- The backend sets tenant context per transaction (KUB-43/44,
  `tenanttx.WithTx`): `set_config('app.provider_id', '<uuid>', true)`
  and always `set_config('app.customer_id', '<uuid or empty>', true)`
  — provider-wide sessions store `''`, which policies NULLIF to
  NULL. Settings are transaction-local only, never session-level.
- Runtime DB access uses the restricted `kubeservice_app` role
  (created NOLOGIN by migration 000001; LOGIN is provisioned by
  deployment/compose with an environment-supplied password —
  never committed). `WithTx` enforces this fail-closed: it
  verifies `session_user`/`current_user` are exactly
  `kubeservice_app` and the role is neither superuser nor
  BYPASSRLS before any work (`ErrUntrustedConnection` otherwise),
  so admin/migration credentials can never be used as the
  application pool. `customer_viewer` sessions then run as
  `kubeservice_viewer` (SELECT-only grants, migration 000004)
  via per-transaction `SET LOCAL ROLE`, so read-only is enforced
  by database privileges, not only frontend/API checks. Role
  switching is enabled by membership
  `GRANT ... WITH SET TRUE, INHERIT FALSE` (migration 000005)
  and proven by non-superuser session tests.
- **Security boundary (KUB-45 evaluation):** transaction-local
  GUCs stop leakage *between* transactions and make trusted code
  fail closed without tenant context, but any SQL running inside
  the transaction can itself call `set_config` and redirect RLS
  scope to another tenant (reproduced on PostgreSQL 16; see
  `docs/security-tenant-context-evaluation.md` and the
  `TestIntegrationGUC*Spoof*` tests). Treat arbitrary-SQL /
  SQL-injection resistance as out of scope for this mechanism:
  parameterized queries only, never string-built SQL. Hardening
  (KUB-47): the commit-time GUC tripwire detects — and rolls
  back — tampering *left in place at commit* (transient
  spoof-and-restore evades it; proven on PostgreSQL 16), and
  `WithTxReadOnly` makes the database reject writes even under
  a spoofed GUC. See
  `docs/security-tenant-context-evaluation.md` §3.5/§10.
- Composite foreign keys `(customer_id, provider_id)` make
  cross-provider linkage impossible even for privileged writers.
- `audit_log` is append-only: the app role has no UPDATE/DELETE
  grant and a trigger rejects mutations for everyone else.
- Users with audit history cannot be hard-deleted (`ON DELETE RESTRICT`,
  migration 000008); their lifecycle is disable/anonymize, never DELETE.
  The append-only trigger rejects every audit UPDATE/DELETE — there is
  no actor-nulling carve-out. (Superuser/owner DDL remains trusted;
  the guarantee is DML-level for app/operator roles.)
- Audit visibility: customer-scoped sessions see only their own
  customer's rows; provider-wide (`customer_id IS NULL`) audit rows
  are provider-session only (migration 000007).

## Not in this slice

OIDC login + token claims (KUB-9), audit-writing middleware (KUB-10),
snapshot/finding/report tables (collector + module issues).
