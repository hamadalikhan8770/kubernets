# PROJECT_STATE.md — session recovery / live status

Last updated: 2026-12-31

## Product decision (2026-12-31)
User approved **START DEVELOPMENT**. Desk research (Notion Market Validation
page + `docs/market-validation-kub-2.md`) is sufficient to begin. Customer
interviews are **waived by the user** — this is NOT completed customer
validation. Pricing is **provisional** and must not block development
(KUB-3 owns final pricing). Production deployment + paid purchases still
require explicit user approval.

## Current milestone
**Repository and engineering foundation: COMPLETE** (KUB-5 scaffold → KUB-6 CI/protection → KUB-7 Docker/Helm → KUB-8 tenant schema → KUB-37/KUB-38/KUB-39 security corrections).
**Authentication and multi-tenancy foundations: COMPLETE** (KUB-41 JWT/JWKS → KUB-40 middleware → KUB-43 tenant context → KUB-44 connection identity → KUB-42 RBAC → KUB-45 evaluation → KUB-47 hardening; branch protection completed under KUB-46). **KUB-9 (parent epic) is PARKED** in Linear (Todo, unstarted, unassigned; sub-issues proceed as separately approved phases). **Phase 1 (KUB-49): COMPLETE** — server PostgreSQL pool from `DATABASE_URL` (fail-closed 503 degradation, no privileged fallback) + first tenant-scoped read-only route `GET /api/v1/clusters` (`reports.read` + `tenanttx.WithTxReadOnly`, one fixed static SELECT with no bind parameters or request-controlled interpolation, real PostgreSQL 16 integration tests in the required CI job).
**Phase 2 readiness (authentication foundation): ADR-0001 proposed and documentation-reviewed 2027-01-01, Linear KUB-50 (Backlog, unassigned, parent KUB-9)** — recommends Clerk (managed IdP; JWT-template custom claims `provider_id`/`role`/`customer_id` from backend-writable `public_metadata`) so a real user can log in and access `GET /api/v1/clusters` with the existing verifier unchanged. Review corrections: Clerk Hobby excludes production MFA (Pro $20/mo billed annually is the production floor once MFA is mandatory for `provider_admin`/`provider_operator`); JWT-template tokens are not session-bound (logout/revocation does not invalidate already-issued tokens before `exp`; ≤60s freshness is a conditional bound at the 60s default lifetime, not a guarantee); Cognito Essentials ($0 ≤10,000 direct/social MAU incl. TOTP MFA, Lambda runtime claims) documented as fallback — recommendation retained for Clerk Pro on security/complexity, pending owner decision; **awaiting owner approval — no implementation started, no code changed**. See `docs/adr/0001-oidc-identity-provider.md` §5A.
**Local development setup: COMPLETE (zero-cost, Windows 11)** — one-command `scripts/dev.ps1` brings up PostgreSQL 16 + Go API (Docker, fail-closed) + collector groundwork + AWS Emulator (localhost-only, seeded Cognito pool) + minimal Next.js shell; full guide in `docs/local-development.md`. Recorded emulator limitation: Cognito PreTokenGeneration V2_0 custom claims are dropped upstream (aws/aws-emulator#324), so emulator tokens lack `provider_id`/`role`/`customer_id` and fail closed — local auth proof uses signed-fixture Go tests + real-PG16 integration tests; no verification bypass added, no application code changed.

## Issue status
| Issue | Title | Status |
|---|---|---|
| KUB-2 | Validate target customer segment and personas | Done (decision recorded; interviews waived) |
| KUB-5 | Scaffold public repo structure (feature branch + PR) | Done — PR #1 squash-merged, merge commit 7a1e666 |
| KUB-6 | CI/CD: lint, test, build, scan + branch protection | Done — PR #2 merged (da40d16, run 53012968061); branch protection verified 2026-12-31 (main protected=true; six required checks registered by owner; required count later raised to eight under KUB-46 — see KUB-46 row) |
| KUB-7 | Docker + Helm groundwork | Done — PR #3; CI run 53014194255 all 6 jobs pass (docker build api+collector, helm lint/template, govulncheck on Go 1.26, structure, gitleaks, npm-audit self-skip); live kind install not performed (no cluster env in sandbox) |
| KUB-8 | Provider/customer/user model + tenant-scoped schema | Done — PR #4 merged (ae56e15); CI run 53021202605 all jobs pass incl. DB migrations + tenant isolation (apply on empty PG16, RLS assertions, rollback+reapply). Post-merge review fixes tracked in KUB-37 |
| KUB-37 | KUB-8 follow-up: audit test correctness, audit FK, customer RLS writes | Done — PR #6 merged (6e6a166); run 53022861536 all 7 jobs pass (migrations 000001-000004 on empty PG16, isolation tests, rollback/reapply). Follow-ups: KUB-38, KUB-39 |
| KUB-38 | KUB-37 follow-up: viewer SET ROLE, audit trigger id, audit visibility | Done — PR #8 merged (see wrap-up); run 53024455905 all 7 jobs pass (migrations 000001-000007 on empty PG16, isolation + non-superuser session tests, rollback/reapply). Next: KUB-9 OIDC + RBAC using verified DB roles. Follow-up: KUB-39 |
| KUB-39 | KUB-38 follow-up: audit actor-null loophole (RESTRICT + strict trigger), PROJECT_STATE consistency | Done — PR #10 merged (see wrap-up); run 53025392194 all 7 jobs pass (migrations 000001-000008 on empty PG16, isolation suite, rollback/reapply); independent review pass completed pre-merge with no blocking defects. Next: KUB-9 OIDC + RBAC as small separately-tested tasks |
| KUB-44 | Enforce restricted PostgreSQL connection identity in tenanttx | Done — PR #20 merged (8e42b25); run 53034753569 all 8 jobs pass (vet/test/-race/gofmt/govulncheck, real-PG16 integration incl. restricted/superuser/BYPASSRLS/other-role connection tests, migrations+isolation, docker build, helm, npm audit, gitleaks, structure). `WithTx` fails closed unless session_user/current_user are exactly `kubeservice_app` (non-superuser, non-BYPASSRLS); both tenant GUCs always set transaction-locally (provider sessions clear customer to ''); lib/pq v1.10.9 vendored (no CI `go get`); compose now requires env-supplied admin + app-role passwords, no committed defaults |
| KUB-9 | OIDC auth + RBAC enforcement | Parked (parent epic; all foundation sub-issues done, no active implementation) — sub-issues: KUB-41 verification (done), KUB-40 middleware (done incl. duplicate-header follow-up, PR #16), KUB-43 tenant context (done, PR #18), KUB-44 connection identity (done, PR #20), KUB-42 RBAC enforcement (done, PR #22), KUB-45 GUC-spoofability evaluation (done, PR #24), KUB-47 hardening implementation (done, PR #26), KUB-46 CI branch-protection follow-up (done — owner action + independent GitHub verification 2026-12-31), KUB-49 Phase 1 DB integration + read-only clusters route (done, PR #31) |
| KUB-42 | RBAC route enforcement | Done — PR #22 merged (710e1df); run 53036504512 all 8 jobs pass (vet/test/-race/gofmt/govulncheck incl. full role×permission matrix tests, real-PG16 integration, migrations+isolation, docker, helm, npm audit, gitleaks, structure). Centralized `internal/authz.Require(permission)` middleware over verified claims only; default-deny unknown roles/permissions; generic 401/403. `/api/v1/me` guarded (`me.read`); `/healthz` public; no placeholder routes (`reports.read`/`provider.administer`/`data.write` defined for future handlers — `data.write` is a recorded least-privilege assumption) |
| KUB-45 | Evaluate PostgreSQL custom-GUC tenant-context spoofability | Done (evaluation) — PR #24 merged (5fee261); run 53038706556 all 8 jobs pass incl. real-PG16 `TestIntegrationGUC*Spoof*` reproductions proving in-tx `set_config` redirects RLS scope (provider + customer/viewer paths; viewer writes still denied by grants; session-level spoof persists on pooled backend). Full evaluation in `docs/security-tenant-context-evaluation.md`; boundary stated in SECURITY.md/db/README/tenanttx doc. Verdict: acceptable for accidental mistakes, NOT a barrier to arbitrary SQL. KUB-43/44 behaviour unchanged |
| KUB-47 | Implement agreed tenant-context hardening from KUB-45 evaluation | Done — PR #26 merged (1212ad4); run 53039720149 all 8 jobs pass incl. real-PG16 integration proofs. Final-value GUC tripwire (`ErrContextTampered`) rejects tampering left in place at commit (incl. session-level; rollback undoes spoofed writes); `WithTxReadOnly` makes the DB reject writes even under a spoofed GUC; parameterization discipline documented. Independent-review correction proven by `TestIntegrationGUCTransientSpoofWritePersists`: transient spoof-and-restore evades the final-value check (cross-tenant UPDATE persists) — tripwire is detective only, never a barrier claim. Arbitrary SQL under shared `kubeservice_app` stays outside the boundary (per-tenant login identities = separate architecture decision). Evaluation addendum §3.5/§10; SECURITY.md/db/README/services/api README/package doc aligned. KUB-43/44 behaviour otherwise unchanged |
| KUB-46 | Add PostgreSQL CI jobs to main branch protection required checks | Done — PR #28 merged (26e9401) recording the audit and the then-blocked state (agent token 403 on protection APIs; no blind write attempted). The repo owner then added both PostgreSQL contexts in the GitHub UI; independently re-verified 2026-12-31 via the GitHub branch API: `main` protected=true, protection.enabled=true, eight required contexts present (`Structure check`, `Secret scan (gitleaks)`, `Go vulnerability scan (govulncheck)`, `Node dependency audit (npm audit)`, `Docker build (api + collector)`, `Helm lint + template (collector chart)`, `DB migrations + tenant isolation`, `Go integration tests (PostgreSQL tenant context)`), both PG check-runs associated with the GitHub Actions app (15368) and green on main@26e9401678b775001e19827c5206d52c0fb539fa (run 53041184513). Linear KUB-46 closed Done with this evidence. All eight contexts must remain required — do not remove, rename, or weaken. Note: `Node dependency audit` conditionally skips when no `package.json` exists; a green skipped job is not an executed npm audit. Bypass posture: at the 2026-12-31 audit the branch API summary reported `enforcement_level: non_admins`; the latest snapshot (re-checked 2026-12-31 via `GET /branches/main`) reports `enforcement_level: everyone` — required checks now bind everyone per the summary field, with the same eight contexts and GitHub Actions app association intact. The dedicated protection subresource (`GET /branches/main/protection/enforce_admins`) still returns 403 to the agent token, so the full administrator-enforcement setting was NOT independently inspected via that endpoint; the summary field and per-check app IDs are the evidence. Controlling UI setting: Settings → Branches → `main` rule → 'Do not allow bypassing the above settings' (left unchanged) |
| KUB-49 | Phase 1: database integration + authenticated read-only GET /api/v1/clusters | Done — PR #31 merged (02cb713); run 53044917542 all 8 jobs pass incl. real-PG16 clusters integration tests through the full JWT+RBAC chain (provider-wide visibility, customer-viewer confinement, cross-tenant isolation, rejected unsupported methods (405; HEAD matches the GET pattern), fail-closed identity mismatch). Server pool wired from `DATABASE_URL` (`kubeservice_app` DSN) with fail-closed 503 degradation and no privileged fallback; `GET /api/v1/clusters` behind `reports.read` via `tenanttx.WithTxReadOnly` with one fixed static SELECT (no bind parameters, no request-controlled interpolation), deterministic order, empty tenant → `[]`, nullable fields as null. Documented PG GUC limitation preserved verbatim — no arbitrary-SQL/SQL-injection-resistance claims. Parent KUB-9 remains parked; frontend/collector/write endpoints/deployment out of scope and not started |
| KUB-50 | Phase 2: OIDC identity provider + real login for GET /api/v1/clusters (ADR-0001) | Backlog (created 2027-01-01; readiness/decision only — ADR-0001 recommends Clerk via JWT-template custom claims, implementation awaiting owner approval; no code started. Documentation review 2027-01-01: Clerk Hobby has no production MFA (Pro $20/mo billed annually required before production `provider_admin`/`provider_operator` accounts; MFA mandatory for those roles — passkey/TOTP preferred, SMS not sole factor); JWT-template tokens are not session-bound (already-issued tokens valid until `exp` despite logout/session revocation; ≤60s staleness only a conditional bound at the 60s default lifetime, not a Clerk guarantee); `public_metadata` is frontend-readable/backend-writable only (identifiers only, no secrets); Cognito Essentials compared as zero-budget fallback ($0 ≤10,000 direct/social MAU incl. TOTP MFA, V2_0 Lambda runtime claims + AWS complexity) — Clerk Pro recommendation retained pending owner answers to ADR §9) |

## What exists now
- Monorepo scaffold: `app/`, `services/api/`, `services/collector/`,
  `deploy/{helm,docker}/`, `.github/workflows/`, `docs/`, `scripts/`
  (per-area README; minimal Go entrypoints exist from KUB-7).
- Database: `db/migrations/` (000001–000008) + `db/tests/tenant_isolation.sql`
  (KUB-8, hardened by KUB-37/38/39) — tenant schema with forced RLS,
  append-only audit, DB-level viewer role; see `db/README.md`.
- Auth: OIDC token verification (KUB-41) + bearer middleware
  (KUB-40, incl. duplicate-Authorization rejection) + PostgreSQL
  tenant context from verified claims (KUB-43, PR #18:
  `internal/tenanttx` transaction-local GUCs + viewer-role
  downgrade + membership check; real-PostgreSQL integration
  tests) done; connection identity enforced fail-closed in
  `tenanttx.WithTx` (KUB-44, PR #20: restricted `kubeservice_app`
  session required, superuser/BYPASSRLS pools rejected before any
  tenant work; lib/pq vendored); RBAC route enforcement done
  (KUB-42, PR #22: `internal/authz.Require(permission)` over
  verified claims, default-deny; `/api/v1/me` guarded,
  `/healthz` public); API server pool wired from `DATABASE_URL`
  with fail-closed 503 degradation and first DB-backed route
  `GET /api/v1/clusters` (KUB-49, PR #31: `reports.read` +
  `tenanttx.WithTxReadOnly`); login not implemented.
  `/healthz` is unauthenticated groundwork only.
- Root docs: `AGENTS.md`, `MASTER_AGENT_PROMPT.md`, `SECURITY.md`,
  `README.md`, `.gitignore`, `.env.example`.
- Test: `./scripts/check-structure.sh` (structure + required docs + ignore rules).

## Completed vs not yet built

Completed:
- Repository foundation (KUB-5), CI + branch protection (KUB-6),
  Docker + Helm groundwork (KUB-7), PostgreSQL tenant schema (KUB-8),
  KUB-37/KUB-38/KUB-39 security corrections (audit tests/FK/RLS writes,
  viewer role, SET ROLE membership, audit visibility, audit actor
  RESTRICT + strict append-only trigger), KUB-41 token
  verification, KUB-40 bearer middleware, KUB-43 PostgreSQL
  tenant context from verified claims (PR #18), KUB-44 restricted
  PostgreSQL connection identity enforcement in `tenanttx`
  (PR #20; vendored lib/pq v1.10.9; env-only DB credentials
  in compose), KUB-42 centralized RBAC (`authz.Require`
  permission middleware; PR #22), KUB-45 GUC-spoofability
  evaluation (PR #24), KUB-47 tenant-context hardening — final-value
  GUC tripwire + read-only transactions (PR #26), KUB-46 both
  PostgreSQL CI jobs as required checks on protected `main`
  (PR #28 audit + owner action, independently GitHub-verified
  2026-12-31). Docker Compose configuration is CI-validated with
  dummy-only env (`docker compose config` + restricted
  `kubeservice_app` DSN assertions, no services started; PR #36).
  Zero-cost local development setup: one-command Windows startup
  (`scripts/dev.ps1`) bringing up PostgreSQL + API + collector +
  AWS Emulator (seeded) + minimal Next.js shell, with tracked
  migrations and health verification; emulator custom-claims
  limitation documented (see `docs/local-development.md`).

Not built yet:
- Frontend application (Next.js/TS dashboard) — `app/` is scaffold only.
- OIDC login flow (none implemented), audit wiring (KUB-10).
  (Token verification, bearer middleware, tenant context,
  connection identity, and RBAC enforcement are done.)
- Real Kubernetes collector (read-only, KUB-11) — the collector binary
  is groundwork only and performs no cluster access.
- The five functional product modules (multi-cluster health, drift
  detection, upgrade readiness, security/reliability checks, customer
  reports & remediation) — none implemented yet.
- Production deployment — not started; requires explicit approval.

## Commands
```bash
./scripts/check-structure.sh        # run after any structure change
# DB (needs local Postgres; see db/README.md):
for f in db/migrations/*.up.sql; do psql "$DATABASE_URL_ADMIN" -v ON_ERROR_STOP=1 -f "$f"; done
psql "$DATABASE_URL_ADMIN" -v ON_ERROR_STOP=1 -f db/tests/tenant_isolation.sql
cp .env.example .env                # local dev only, never commit .env
git status                          # check before committing
```
(Frontend/backend/compose commands will be added here as those issues land.)

## Rules reminder
One Linear issue at a time; feature branch + PR; never push unfinished work to
main; tests must actually pass; read-only collector; never collect Secret
contents by default; never commit secrets/kubeconfigs/customer data.
