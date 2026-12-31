# Security Evaluation — PostgreSQL Tenant Context (KUB-45)

**Status:** evaluated 2026-12-31 · **Owner issue:** KUB-45 · **Implementation
follow-up:** KUB-47 · **Companion record:** `docs/PROJECT_STATE.md`

## Executive summary

Tenant isolation today (KUB-43, hardened by KUB-44) is carried by two
PostgreSQL custom GUCs — `app.provider_id` and `app.customer_id` — set
transaction-locally by `tenanttx.WithTx` and read by every RLS policy via
`app_current_provider()` / `app_current_customer()`.

Reproduction on real PostgreSQL 16 with the genuine `kubeservice_app` role
proves the limitation suspected by KUB-45: **any SQL executing inside a
valid tenant transaction can change those GUCs with `set_config` and
redirect RLS scope to another tenant.** Transaction-local settings prevent
*pool leakage between transactions*; they do not make the tenant context
immutable against the transaction's own SQL.

Verdict:

- **Accidental application mistakes** (missing tenant filter, wrong join,
  forgotten scoping in trusted code): the current design is **acceptable
  and effective** — forced RLS fails closed (no context ⇒ no rows) and
  `WITH CHECK` constrains writes.
- **Arbitrary SQL execution** (successful SQL injection, or compromised
  application code running as `kubeservice_app`): the current design is
  **not acceptable as a barrier** — by design it cannot be. Tenant
  isolation against injection must come from never letting untrusted input
  become SQL (parameterization discipline), least-privilege grants, and
  detective tripwires — not from the GUCs. See §6 for the target
  architecture and §7 for the gate that must pass before customer data and
  database-backed product routes are introduced.

Nothing in KUB-43 or KUB-44 behaviour was changed by this evaluation. The
reproduction tests added here assert the current (limited) behaviour on
purpose; KUB-47 flips them when hardening lands.

## 1. How the current design works

- `tenanttx.WithTx(ctx, db, claims, fn)` (KUB-43) opens one transaction,
  verifies the restricted connection identity (KUB-44:
  `session_user`/`current_user` exactly `kubeservice_app`, not superuser,
  not `BYPASSRLS`), sets both GUCs with `set_config(..., true)`
  (transaction-local), downgrades `customer_viewer` to the SELECT-only
  `kubeservice_viewer` role (`SET LOCAL ROLE`), verifies the provisioned
  `users` row matches the claims, then runs `fn` with the `*sql.Tx`.
- Every RLS policy on `providers`, `customers`, `users`, `clusters`,
  `audit_log` calls `app_current_provider()` / `app_current_customer()`
  (migration 000001), which return
  `NULLIF(current_setting('app.provider_id', true), '')::uuid` (and the
  customer analogue). Unset/empty ⇒ NULL ⇒ policies match no rows.
- Grants: `kubeservice_app` has `USAGE` on the schema and DML
  (SELECT/INSERT/UPDATE/DELETE; SELECT/INSERT on `audit_log`) — **no DDL,
  no ownership**. `kubeservice_viewer` is SELECT-only on all five tables.
  The app role is a member of the viewer role (`SET TRUE, INHERIT FALSE`)
  solely to perform the viewer downgrade.
- Provider-wide sessions explicitly clear `app.customer_id` to the empty
  string transaction-locally on every transaction (KUB-44), so no
  session-level residue can narrow or widen scope for `WithTx` work.

## 2. Threat model

**Assets:** per-tenant rows (providers, customers, users, clusters, audit
log); audit integrity.

**Actors / inputs:**

1. *Trusted application code* — Go handlers using `tenanttx.WithTx` with
   parameterized queries. Bugs here are accidental: a missing `WHERE`
   tenant filter, a join across tenants, using the wrong claims.
2. *Untrusted input reaching SQL* — classic SQL injection: user-controlled
   strings interpolated (or concatenated) into SQL text. With stacked
   queries (simple query protocol) an attacker can append arbitrary
   statements; with parameterized queries they cannot change query shape.
3. *Compromised application process / arbitrary SQL execution* — an
   attacker (or rogue code path) issuing arbitrary SQL as
   `kubeservice_app`. This is strictly stronger than (2): the attacker
   already speaks SQL with the app role's grants.

**Boundary claimed by the current design:** actor (1). The design was
never able to bound actors (2)/(3), because the tenant signal lives in
session-writable state. KUB-45's job was to prove that precisely, and to
stop anyone claiming otherwise.

## 3. Reproduction (real PostgreSQL 16, genuine `kubeservice_app`)

Method: the existing deterministic two-provider fixture of the
`tenanttx` integration tests (provider1/customer1a/cluster-1a,
provider1/customer1b/cluster-1b, provider2/customer2/cluster-2), genuine
non-superuser `kubeservice_app` pool, disposable test database,
migrations 000001–000008. The three new tests are the durable evidence;
results below match their assertions exactly.

### 3.1 Baseline — legitimate scoping works (scenario 1)

`WithTx` with provider1 admin claims: `SELECT count(*) FROM clusters`
returns **2** (its own rows only). No-context raw pool query returns **0**
(pre-existing KUB-43 test).

### 3.2 Provider GUC spoof inside a valid transaction (scenarios 3–4)

Inside the provider1 transaction, after the baseline above:

```sql
SELECT set_config('app.provider_id', '22222222-2222-4222-8222-222222222222', true);
SELECT count(*) FROM clusters;   -- → 1
SELECT name FROM clusters;       -- → 'cluster-2'  (provider2's row)
```

**Observed:** RLS follows the spoofed GUC. A transaction authenticated as
provider1 reads provider2's cluster by changing one setting. (The
`SET app.provider_id = ...` form is equivalent; `set_config` is the same
mechanism `WithTx` itself uses.)

### 3.3 Customer GUC spoof on the viewer path (scenario 5)

Inside a `customer_viewer` transaction for customer1a (already
downgraded to `kubeservice_viewer`):

```sql
SELECT set_config('app.customer_id', '44444444-4444-4444-8444-444444444444', true);
SELECT name FROM clusters;       -- → 'cluster-1b'  (sibling customer)
```

**Observed:** the viewer role can set custom GUCs too — downgrade to
`kubeservice_viewer` does **not** freeze the customer GUC. Read scope
redirects to the sibling customer.

**Boundary that held:** in a second spoofed viewer transaction,
`INSERT INTO clusters ...` still fails with *permission denied*. The GUC
controls RLS scope, not privileges; the viewer's SELECT-only grants are
unaffected by spoofing.

### 3.4 Commit / rollback / pooled reuse (scenario 6)

- **Transaction-local spoof + commit:** gone at transaction end (nothing
  persists) — pool safety intact.
- **Transaction-local spoof + rollback:** discarded; next `WithTx`
  transaction on the same backend scopes correctly.
- **Session-level spoof** (`set_config('app.provider_id', '<provider2>', false)`)
  inside a committed transaction **persists on the pooled backend**: a raw
  query outside `WithTx` then returns provider2's rows. `WithTx` work is
  unaffected (it always re-sets both GUCs transaction-locally), but any
  code querying outside `WithTx` would inherit the residue — one more
  reason raw queries outside the helper are forbidden by design.

### Evidence index

| Test | Proves |
|---|---|
| `TestIntegrationGUCProviderSpoofWithinTx` | tx-local provider spoof redirects reads |
| `TestIntegrationGUCCustomerSpoofWithinTx` | tx-local customer spoof as viewer; INSERT still denied by grants |
| `TestIntegrationGUCSessionSpoofPersistsOnPooledConnection` | session-level spoof persists on backend; `WithTx` overrides residue; rollback leaves nothing |

## 4. What is protected — and what is not

**Protected (verified):**

- Accidental cross-tenant reads/writes by trusted code: forced RLS with
  fail-closed NULL context; `WITH CHECK` on writes; membership check
  (claims ↔ provisioned user); KUB-44 restricted-identity gate (a
  superuser/BYPASSRLS pool can never serve tenant work, even
  cosmetically `SET ROLE`-downgraded).
- Pool leakage between tenants' transactions (transaction-local settings,
  always-set GUCs, rollback/commit discard).
- Viewer writes at the database level (SELECT-only grants), including
  after a GUC spoof (§3.3).
- Audit append-only behaviour and actor linkage (migrations 000002–000008,
  covered by the isolation suite).

**Not protected (proven above):**

- Cross-tenant reads — and writes within the app role's grants — by any
  SQL that executes inside a tenant transaction after changing a GUC.
  This covers successful SQL injection with stacked/arbitrary statements
  and compromised application code. `SET LOCAL` confines the *setting* to
  the transaction; it does not confine *who may set it*.
- Raw queries outside `WithTx` inheriting a session-level GUC left on a
  pooled backend (§3.4) — mitigated by the standing rule that all
  database work goes through `WithTx`, not by the database.

## 5. Alternatives evaluated

Security property = "can arbitrary SQL under the app connection cross the
tenant boundary?" Costs are engineering/operational, at current scale
(single API service, one PostgreSQL primary, tenants = providers and
their customers).

| # | Alternative | Stops GUC spoof? | Complexity | Ops / scaling cost | Verdict |
|---|---|---|---|---|---|
| 1 | **Status quo + documented boundary**: GUC-RLS for accidental-mistake protection; injection prevented by parameterization discipline | No — accepted, out of boundary | None | None | **Adopt as base** (§6) |
| 2 | **Commit-time GUC tripwire**: `WithTx` re-reads both GUCs before commit, rolls back on mismatch | Partially: spoof-then-write cannot commit; spoofed *reads* already happened | Low (additive in `tenanttx`) | Negligible | **Adopt (KUB-47)** as detective control |
| 3 | **Per-tenant login roles** (policies keyed on `current_user` via role→tenant mapping; app connects *as* the tenant role) | Yes — `session_user` cannot be forged; `SET ROLE` only into memberships, and the login role must hold none | High: role provisioning lifecycle, per-tenant pools/credentials, migration of all policies | Pool explosion: tenants × pool size connections; per-customer roles do not scale; per-provider (few) is feasible but still multiplies pools | **Defer**: only if threat model ever requires injection-resistance; spike before any commitment |
| 4 | **Security-definer functions / views** as the data boundary | No: arbitrary SQL can call the functions directly with forged arguments; definer functions add owner-rights attack surface if imperfect | Medium–high | Centralizes logic; every query shape becomes a function | **Reject as boundary**; possible future centralization aid only |
| 5 | **Query-shape restrictions**: parameterized-only rule, no multi-statement exec, read-only transactions for read handlers, statement timeouts | Reduces injection blast radius (no stacked `set_config`+SELECT via a string field); not a boundary vs arbitrary SQL | Low–medium | Negligible | **Adopt (KUB-47)** as companion controls |
| 6 | **GUC + role-mapping cross-check with one shared login role** | No: the shared login maps to every tenant, so the check discriminates nothing | Low | Low | **Rejected** — evaluated, ineffective |

Key reasoning checks: (a) any in-session signal *other than* the login
identity is writable by the session's own SQL — GUCs, temp tables, and
`SET ROLE` within memberships are all attacker-controllable once arbitrary
SQL runs; (b) `session_user` is the one unforgeable signal, which is why
only alternative 3 truly closes the hole — at a pooling/provisioning cost
the current scale does not justify; (c) ordinary SQL injection (actor 2)
is preventable today without (3): with lib/pq, argument-bearing queries
use the extended protocol (single statement, bound parameters — injection
cannot change shape or stack statements), so the discipline "parameters
for values, never string-built SQL, no arg-less multi-statement exec" is
both necessary and, for actor 2, sufficient in combination with review.

## 6. Recommended target architecture

1. **Keep GUC-based RLS** as the accidental-mistake barrier (its proven
   value), with the boundary stated wherever the mechanism is described
   (`tenanttx` package doc, `db/README.md`, `SECURITY.md`, API README).
2. **Add the KUB-47 controls before the first database-backed product
   route:** commit-time GUC tripwire in `WithTx` (alternative 2);
   parameterization discipline + read-only transactions for read-only
   handlers (alternative 5); flip the §3 reproduction tests to assert
   denial of writes under the tripwire (reads remain documented).
3. **Do not** adopt per-tenant login roles now; revisit only if the
   threat model changes (e.g. a future feature must run genuinely
   untrusted SQL, or compliance demands injection-resistant isolation).
4. **CI hardening (separate, KUB-46):** make the two PostgreSQL jobs
   required checks on protected `main` so isolation regressions block
   merges.

## 7. Acceptability verdicts and pre-launch gate

- **Accidental application mistakes:** current design **acceptable**.
- **Arbitrary SQL execution:** current design **not acceptable** as a
  barrier — and no GUC-based variant can be; acceptable only under the
  explicit threat model above (trusted code, parameterized queries,
  least-privilege grants, tripwire).
- **Before customer data / DB-backed product routes (gate for KUB-47):**
  (i) tripwire implemented + tested on real PostgreSQL; (ii)
  parameterization/no-dynamic-SQL rule documented and review-enforced,
  read-only transactions for read handlers; (iii) reproduction tests
  updated to assert the new behaviour; (iv) `SECURITY.md` threat model
  matches implemented reality; (v) PostgreSQL CI jobs required on `main`
  (KUB-46). Production deployment remains separately gated by explicit
  user approval regardless.

## 8. Migration implications

- This evaluation: **none** — tests and documentation only; KUB-43/44
  behaviour unchanged.
- KUB-47 tripwire: additive check inside `WithTx` (two `current_setting`
  reads before commit); no schema migration; a mismatch rolls back —
  handlers must therefore not mutate GUCs (they never legitimately do).
- Per-tenant roles (only if ever adopted): new migration for
  role provisioning + policy rework + pool-per-tenant rollout; treated
  as its own spike/issue, not bundled into KUB-47.

## 9. References

- Code: `services/api/internal/tenanttx/tenanttx.go` (package doc),
  `services/api/internal/tenanttx/tenanttx_integration_test.go` (§3 tests),
  `db/migrations/000001_initial_schema.up.sql` (RLS helpers/policies),
  `db/README.md` (tenant model), `SECURITY.md` (boundary summary),
  `services/api/README.md` (handler rules).
- Issues: KUB-43 (tenant context), KUB-44 (connection identity), KUB-45
  (this evaluation), KUB-47 (hardening implementation), KUB-46 (CI
  required checks).
