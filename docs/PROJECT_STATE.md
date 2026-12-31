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
**Repository and engineering foundation** — KUB-5 → KUB-6 → KUB-7 → KUB-8 (tenant schema).

## Issue status
| Issue | Title | Status |
|---|---|---|
| KUB-2 | Validate target customer segment and personas | Done (decision recorded; interviews waived) |
| KUB-5 | Scaffold public repo structure (feature branch + PR) | Done — PR #1 squash-merged, merge commit 7a1e666 |
| KUB-6 | CI/CD: lint, test, build, scan + branch protection | Done — PR #2 merged (da40d16, run 53012968061); branch protection verified 2026-12-31 (main protected=true; six required checks registered by owner) |
| KUB-7 | Docker + Helm groundwork | Done — PR #3; CI run 53014194255 all 6 jobs pass (docker build api+collector, helm lint/template, govulncheck on Go 1.26, structure, gitleaks, npm-audit self-skip); live kind install not performed (no cluster env in sandbox) |
| KUB-8 | Provider/customer/user model + tenant-scoped schema | Done — PR #4 merged (ae56e15); CI run 53021202605 all jobs pass incl. DB migrations + tenant isolation (apply on empty PG16, RLS assertions, rollback+reapply). Post-merge review fixes tracked in KUB-37 |
| KUB-37 | KUB-8 follow-up: audit test correctness, audit FK, customer RLS writes | Done — PR #6 merged (6e6a166); run 53022861536 all 7 jobs pass (migrations 000001-000004 on empty PG16, isolation tests, rollback/reapply). Next: KUB-9 OIDC + RBAC | Post-merge review follow-ups in KUB-38 |
| KUB-38 | KUB-37 follow-up: viewer SET ROLE, audit trigger id, audit visibility | Done — PR #8 merged (see wrap-up); run 53024455905 all 7 jobs pass (migrations 000001-000007 on empty PG16, isolation + non-superuser session tests, rollback/reapply). Next: KUB-9 OIDC + RBAC using verified DB roles |

## What exists now
- Monorepo scaffold: `app/`, `services/api/`, `services/collector/`,
  `deploy/{helm,docker}/`, `.github/workflows/`, `docs/`, `scripts/`
  (per-area README; minimal Go entrypoints exist from KUB-7).
- Database: `db/migrations/` + `db/tests/tenant_isolation.sql` (KUB-8)
  — initial tenant schema with forced RLS; see `db/README.md`.
- Root docs: `AGENTS.md`, `MASTER_AGENT_PROMPT.md`, `SECURITY.md`,
  `README.md`, `.gitignore`, `.env.example`.
- Test: `./scripts/check-structure.sh` (structure + required docs + ignore rules).

## Not yet built (next small tasks, in order)
Frontend foundation (Next.js/TS) → Go API foundation → PostgreSQL schema →
Docker Compose → CI (KUB-6) → Docker/Helm (KUB-7) → collector + Module 1 →
Modules 2–5 → integration → authZ → hardening/production.

## Commands
```bash
./scripts/check-structure.sh        # run after any structure change
# DB (needs local Postgres; see db/README.md):
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/migrations/000001_initial_schema.up.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/tests/tenant_isolation.sql
cp .env.example .env                # local dev only, never commit .env
git status                          # check before committing
```
(Frontend/backend/compose commands will be added here as those issues land.)

## Rules reminder
One Linear issue at a time; feature branch + PR; never push unfinished work to
main; tests must actually pass; read-only collector; never collect Secret
contents by default; never commit secrets/kubeconfigs/customer data.
