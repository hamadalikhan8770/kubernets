# PROJECT_STATE.md — session recovery / live status

Last updated: 2027-01-02

## Product decision (2026-12-31)
User approved **START DEVELOPMENT**. Desk research (Notion Market Validation
page + `docs/market-validation-kub-2.md`) is sufficient to begin. Customer
interviews are **waived by the user** — this is NOT completed customer
validation. Pricing is **provisional** and must not block development
(KUB-3 owns final pricing). Production deployment + paid purchases still
require explicit user approval.

## Current milestone
**Current milestone (2027-01-02): Phase 6 (Module 3, Kubernetes upgrade
readiness) is COMPLETE; Phase 7 (Module 4, security and reliability checks)
is COMPLETE — merged through PR #59 as `fd9a625e359c4ed0086e96462709ae7057a2d784`
(tested PR head `e3bd8a4fb616d42c52adf0ed0917ea2f9f743709`; CI run
`53353794375` passed 12/12 jobs; catalogue `2027-01-02.1`, zero new
collector RBAC permissions). Phase 8 (Module 5, customer reports &
remediation tracking) is the active implementation milestone.**
See `docs/roadmap/PHASE_7_SECURITY_RELIABILITY_EXECUTION.md` and
`docs/roadmap/PHASE_8_REPORTS_REMEDIATION_EXECUTION.md`. PR #52 implemented the documented upgrade-readiness
surface and merged as
`1addd21707fd7f35bdb4ca77f15ccd7a409c2b3f`; its final tested head
`1da5bd16447a26223c2bd8b04677a47e3ba6780f` passed all nine CI jobs in run
`53179216804`. Post-merge `main` CI run `53179427973` also passed all
nine jobs on the merge commit.

Phase 5 (Module 2, configuration drift) remains COMPLETE via PR #49
(merge commit `086eb8fdae6f17246fd19d883baaee58f1c499d5`, CI run
`53172730865`, nine jobs successful). PR #50 and PR #51 corrected and
synchronized the earlier project records. PR #48 remains closed as the
superseded draft implementation; its commits are preserved in PR #49's
history.

Phase 4's read-only collector implementation and token-rotation fix are
merged in PRs #43–#44, and live disposable-cluster verification is **COMPLETE**
via PR #56 (CI job `Phase 4 live Kind e2e`, run 53216623152 — ephemeral CI
runner evidence; no Windows Docker Desktop run yet). Phase 4 is not
production-complete or production-deployed. ADR-0001 remains
Proposed: the production identity-provider choice, account provisioning, and
real-provider login are still awaiting owner approval. (A loopback-only
local Keycloak now provides development-machine sign-in against a
synthetic demo tenant; it is not the production provider decision.)

**Phase 3 (professional dashboard): FRONTEND COMPLETE (PR-based, this
milestone).** The minimal dashboard was transformed into a production-quality
authenticated UI: dark-navy app shell with collapsible/mobile navigation and
account menu, an overview deriving every metric from real tenant-scoped API
responses (no invented counts, scores, or history), a searchable/filterable
cluster inventory, a tabbed cluster workspace (overview/health, nodes, pods,
deployments, events, drift with field-level expected-vs-observed evidence,
upgrade readiness with kubelet skew/unverified-prerequisite honesty and
manual evaluation, collector status), and module index pages for drift and
upgrade readiness. Security (Phase 7) is implemented: findings are produced by the
versioned catalogue engine from collector-reported pod metadata, and the
UI distinguishes "no findings in the latest evaluation" from "collector
does not report security metadata" — empty lists are never shown as a
security pass. Reports/remediation (Phase 8) are in active implementation
on the Phase 8 feature branch (see the Phase 8 execution specification). Cluster self-registration remains **deferred**: there is no
registration API, and the UI shows an honest planned notice rather than a
fake save; the backend design is recorded in
`docs/roadmap/PHASE_3_DASHBOARD_COMPLETION_EXECUTION.md`. OIDC PKCE,
state/nonce validation, the HttpOnly cookie/BFF path, tenant isolation, and
RBAC are unchanged. Frontend-only milestone: no backend, auth, RLS, or
collector changes. Remaining Phase 3 acceptance gaps (owner-side): selected
production IdP (ADR-0001 still pending), provisioned real test account,
real-browser sign-in pass on the owner machine, and session
refresh/revocation policy.

Do not treat completed
Phase 5 or Phase 6 modules as proof that the overall product is production
ready. See `docs/roadmap/MASTER_IMPLEMENTATION_PLAN.md` for phase evidence
and acceptance criteria.

**GitHub state after PR #52:** upstream `main` is
`1addd21707fd7f35bdb4ca77f15ccd7a409c2b3f` (PR #52 merge commit). PR #52's
final head is `1da5bd16447a26223c2bd8b04677a47e3ba6780f`; PR CI run
`53179216804` and post-merge `main` run `53179427973` both completed
with all nine jobs successful. PR #51 is merged at
`6a4e2e6bf1c8f7a18c2b75dd7da7e2f06e3948b1`; PR #50 is merged at
`9f296652f05bb03170614de86a5fac2cdd04445c`; PR #49 is merged at
`086eb8fdae6f17246fd19d883baaee58f1c499d5`. PR #48 is closed, unmerged,
and superseded by PR #49. The upstream branch listing reports `main` as
protected. This audit could not retrieve the live required-check list (REST
returned 404; GraphQL exposed no branch-protection rule nodes); the eight
required-check names remain documented from the owner-verified KUB-46
record. No branch-protection settings were changed.

**Phase 5: COMPLETE.** Configuration drift for its documented Deployment
surface merged in PR #49 (merge commit
`086eb8fdae6f17246fd19d883baaee58f1c499d5`; final PR head
`dae5c3e7bbda9ed644e404ef8cf80e3082f7f0c2`; CI run `53172730865` passed all
nine jobs on that exact commit). PR #49 succeeded draft PR #48 (from
`AbasinKhan32:phase-5/configuration-drift`, commits `c166b670`…`e28b649`
preserved in its history; PR #48's run 53165788427 covered only
`Deployment.spec.replicas` and PR #48 is now closed as superseded). The
surface covers replicas, container images, metadata labels, and
per-container environment variable **names** (values are never collected,
accepted, or stored — strict decoding rejects them; volumes, other kinds,
and remediation linkage are documented exclusions). Versioned
tenant-scoped baselines, snapshot comparison with
missing/unexpected/per-field findings and evidence, deterministic
resolve/reopen lifecycle, and dashboard visibility are covered by
deterministic Go unit tests, fake-API collector tests, and PostgreSQL 16
integration tests; no Kubernetes cluster was used for those phases. Phase 4
live-cluster verification is COMPLETE via PR #56 (CI run 53216623152), and the
production identity-provider decision remains pending; Phase 6 upgrade
readiness is COMPLETE via PR #52;
Phase 7 security and reliability checks are COMPLETE (merged via PR #59,
`fd9a625e359c4ed0086e96462709ae7057a2d784`; see the Phase 7 execution
specification). Phase 8 reports & remediation is in progress.

**Repository and engineering foundation: COMPLETE** (KUB-5 scaffold → KUB-6 CI/protection → KUB-7 Docker/Helm → KUB-8 tenant schema → KUB-37/KUB-38/KUB-39 security corrections).
**Authentication and multi-tenancy foundations: COMPLETE** (KUB-41 JWT/JWKS → KUB-40 middleware → KUB-43 tenant context → KUB-44 connection identity → KUB-42 RBAC → KUB-45 evaluation → KUB-47 hardening; branch protection completed under KUB-46). **KUB-9 (parent epic) is PARKED** in Linear (Todo, unstarted, unassigned; sub-issues proceed as separately approved phases). **Phase 1 (KUB-49): COMPLETE** — server PostgreSQL pool from `DATABASE_URL` (fail-closed 503 degradation, no privileged fallback) + first tenant-scoped read-only route `GET /api/v1/clusters` (`reports.read` + `tenanttx.WithTxReadOnly`, one fixed static SELECT with no bind parameters or request-controlled interpolation, real PostgreSQL 16 integration tests in the required CI job).
**Phase 2 readiness (identity provider): ADR-0001 proposed and documentation-reviewed 2027-01-01, KUB-50 (Backlog, unassigned, parent KUB-9)** — recommends Clerk Pro subject to owner approval; Cognito Essentials is documented as a zero-invoice-cost alternative. MFA requirements, custom-claim lifecycle, and already-issued-token revocation limits are recorded in ADR-0001 §5A. Provider selection and production setup remain unapproved. Main includes
the generic OIDC PKCE/BFF scaffolding merged in PR #42; it is not evidence of
an approved or working production login.
**Local development setup:** the documented one-command Windows stack is
available in `scripts/dev.ps1`; no claim is made here that those containers
are currently running. PostgreSQL host port defaults to 55000 to avoid the
observed 5432 conflict and is configurable. Earlier local startup did not
seed Cognito because AWS CLI was unavailable. The emulator's documented
custom-claims limitation remains; no token-validation bypass was added.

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
| Local dev setup | Zero-cost Windows 11 one-command local stack (no Linear issue named) | Done — `scripts/dev.ps1`/`stop.ps1` (+ `dev.sh`/`stop.sh`): PostgreSQL 16 + Go API (Docker, fail-closed; `-HostApi` optional) + collector groundwork + AWS Emulator (localhost-only profile, self-built image; Cognito seeding requires AWS CLI) + Next.js dashboard and generic OIDC PKCE/BFF scaffolding. Provider is not selected/configured, so sign-in is not a working product flow. Migrations auto-applied with local tracking; passwords generated into gitignored `.env`. **Recorded limitation:** emulator drops Cognito PreTokenGeneration V2_0 custom claims (aws/aws-emulator#324) → emulator tokens lack `provider_id`/`role`/`customer_id` and the API correctly fails closed; local auth proof = signed-fixture Go unit tests + real-PG16 integration tests, never a bypass. Full guide: `docs/local-development.md`. **Hardening follow-up:** explicit-index `New-LocalPassword` fix + CI PowerShell parse/password tests, localhost-only published ports for PostgreSQL/API, CI validation of both Compose configurations (dummy env), `dev.sh` Cognito pool-ID fallback corrected with parsing tests |

## What exists now
- Monorepo scaffold: `app/`, `services/api/`, `services/collector/`,
  `deploy/{helm,docker}/`, `.github/workflows/`, `docs/`, `scripts/`
  (per-area README; minimal Go entrypoints exist from KUB-7).
- Database on upstream main: migrations 000001–000012. Phase 5 (PR #49)
  added migration 000011 for immutable baselines and drift lifecycle
  metadata; Phase 6 (PR #52) added migration 000012 for
  upgrade-readiness assessments; all remain subject to tenant RLS.
  See `db/README.md`.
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
  `tenanttx.WithTxReadOnly`); production IdP login is not configured.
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
  AWS Emulator + Next.js app, with tracked migrations and health
  verification; Cognito seeding requires AWS CLI and can be skipped.
  The emulator custom-claims
  limitation documented (see `docs/local-development.md`).

Current upstream capabilities (PRs #42–#52 merged):
- Frontend has cluster list/detail UI and server-side PKCE callback/session
  scaffolding. It requires selected-provider environment configuration and
  lacks real-provider E2E validation.
- `000009_module_data` adds tenant RLS storage for health, drift, upgrade,
  security, and remediation. Authenticated read endpoints exist; the viewer
  role has read-only table grants. These are storage/API foundations only.
- Phase 4 includes read-only TLS collection, a dedicated cluster-scoped
  credential lifecycle, authenticated tenant-derived ingestion, idempotent
  PostgreSQL persistence, periodic scheduling/retries, least-privilege
  collector RBAC, and health freshness in the dashboard. PR #44 also ensures
  projected service-account token rotation is handled without restarting the
  collector. Local and GitHub CI validation passed. Live disposable-cluster
  verification completed in PR #56 (CI run 53216623152): disposable Kind
  cluster → Helm RBAC can-i matrix → in-cluster pod + host collector →
  ingestion API → PostgreSQL/RLS → provider_admin dashboard → revocation and
  cleanup. Scope: CI-runner evidence only (no Windows Docker Desktop run
  yet); Phase 4 is complete within that documented scope and is not
  production-deployed.

Current Phase 5 implementation (merged in PR #49, successor to draft PR #48):
- Baseline revisions are append-only and scoped to provider/customer/cluster;
  provider-admin authorization and creator identity are enforced through
  verified claims, membership checks, and RLS. Compared Deployment fields:
  replicas, container images, environment variable names, and labels;
  fields absent from a revision are unmanaged (replica-only legacy
  baselines remain valid).
- The ingestion transaction evaluates only the newest non-stale snapshot.
  Findings cover missing, untracked, and per-field mismatched Deployments
  (replicas/images/labels/environment), with expected/observed evidence and
  deterministic resolve/reopen behavior. Env values, volumes, init
  containers, Secrets/ConfigMaps, other kinds, and remediation linkage are
  documented exclusions; the collector still cannot read Secrets.
- The frontend can seed a baseline from the latest actual collector snapshot
  including containers, env names, and labels. Phase 5 is COMPLETE: PR #49
  merged as `086eb8f…` with CI run `53172730865` passing all nine jobs on
  final head `dae5c3e…`.

Phase 6 implementation (COMPLETE; merged in PR #52; see
`docs/roadmap/PHASE_6_UPGRADE_READINESS_EXECUTION.md`):
- Collector snapshots now carry the API server version (`/version`
  gitVersion, best-effort) and per-node kubelet versions — additive,
  optional fields; the Helm ClusterRole gains only `get` on the
  `/version` non-resource URL. No Secret/ConfigMap access.
- Every ingested latest snapshot with a server version is assessed
  for the next-minor candidate in the same transaction; provider
  admins can also evaluate the latest snapshot for a requested
  target via `POST /upgrade/evaluations`. Results are
  ready/warning/blocked (unknown without a server version) with
  findings, structured evidence, dataset provenance (embedded
  catalog `2026-12-31.1` from official Kubernetes sources,
  review-by 2027-03-31), and a read-time stale flag. Migration
  `000012` extends `upgrade_readiness` under the existing forced RLS.
- Scope is version lifecycle and kubelet skew only. Workload API
  compatibility, kube-proxy/control-plane component versions,
  admission webhooks, etcd, kubectl, and provider constraints are
  not collected and are published as unverified prerequisites on
  every assessment. (Phase 4 live-cluster verification was completed later
  in PR #56, CI run 53216623152; no cluster was used for PR #52 itself.)
  Phase 6 acceptance is COMPLETE:
  PR #52 merged as `1addd21707fd7f35bdb4ca77f15ccd7a409c2b3f`; final PR head
  `1da5bd16447a26223c2bd8b04677a47e3ba6780f` passed nine jobs in run
  `53179216804`, and post-merge `main` run `53179427973` passed nine jobs.
  Phase 7 is COMPLETE (PR #59 merged as
  `fd9a625e359c4ed0086e96462709ae7057a2d784`; tested head
  `e3bd8a4fb616d42c52adf0ed0917ea2f9f743709`, CI run `53353794375` 12/12).

Not built / still blocked:
- Production identity provider configuration, user/role provisioning,
  account lifecycle, and end-to-end sign-in (ADR-0001 decision pending).
- Local Windows Docker Desktop reproduction of the Phase 4 live harness
  (`node scripts/tests/phase4-kind-e2e.mjs`); CI-runner verification is
  complete (PR #56), the owner-machine run is still outstanding.
- Configuration drift beyond the documented Deployment surface (other
  resource kinds, volumes, env values, remediation linkage);
  security/reliability detection; Module 5 report generation
  and remediation.
- KUB-10 audit wiring, production observability/backup/restore, and deployment.
- Production deployment remains unstarted and requires explicit approval.

## Commands
```bash
./scripts/check-structure.sh        # run after any structure change
# DB (needs local Postgres; see db/README.md):
for f in db/migrations/*.up.sql; do psql "$DATABASE_URL_ADMIN" -v ON_ERROR_STOP=1 -f "$f"; done
psql "$DATABASE_URL_ADMIN" -v ON_ERROR_STOP=1 -f db/tests/tenant_isolation.sql
cp .env.example .env                # local dev only, never commit .env
git status                          # check before committing
```
# Local stack (Windows 11 — full guide: docs/local-development.md):
#   .\scripts\dev.ps1            # postgres + api + collector + emulator + frontend :3000
#   .\scripts\stop.ps1           # stop (add -Volumes to wipe local DB data)
#   .\scripts\dev.ps1 -HostApi   # optional: Go API on host vs emulator OIDC (fail-closed expected)

## Rules reminder
One Linear issue at a time; feature branch + PR; never push unfinished work to
main; tests must actually pass; read-only collector; never collect Secret
contents by default; never commit secrets/kubeconfigs/customer data.
