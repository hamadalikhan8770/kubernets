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

Start PostgreSQL from the repo root, then apply as the DB owner
(the compose user `kubeservice`):

```bash
docker compose up -d postgres
export DATABASE_URL='postgres://kubeservice:change-me-local-only@localhost:5432/kubeservice?sslmode=disable'
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/migrations/000001_initial_schema.up.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/migrations/000002_audit_actor_fk.up.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/migrations/000003_customers_with_check.up.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/migrations/000004_viewer_role.up.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/migrations/000005_viewer_membership.up.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/migrations/000006_audit_trigger_id.up.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/migrations/000007_audit_visibility.up.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/migrations/000008_audit_actor_restrict.up.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/tests/tenant_isolation.sql
# rollback: apply the .down.sql files in reverse order (000008 -> 000001)
```

CI runs the same migration + test against a PostgreSQL 16 service
container (job `DB migrations + tenant isolation`), including a
rollback-and-reapply pass.

## Tenant isolation model

- RLS is enabled and forced on all tenant tables; policies are
  **fail-closed** — with no tenant context, queries return 0 rows.
- The backend must set, per request/transaction:
  `SET LOCAL app.provider_id = '<uuid>'` and, for customer-scoped
  sessions, `SET LOCAL app.customer_id = '<uuid>'`.
- Runtime DB access uses the `kubeservice_app` role (created by the
  migration, NOLOGIN in local dev; deployment provisions LOGIN).
  `customer_viewer` sessions instead run as `kubeservice_viewer`
  (SELECT-only grants, migration 000004) — KUB-9 middleware will
  `SET LOCAL ROLE` by token role claim, so read-only is enforced by
  database privileges, not only frontend/API checks. Role switching
  is enabled by membership `GRANT ... WITH SET TRUE, INHERIT FALSE`
  (migration 000005) and proven by a non-superuser session test.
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
