# KubeService Report — Master Implementation Plan

Audit snapshot: 2027-01-01 (after PR #49). Upstream `main` is at
`086eb8fdae6f17246fd19d883baaee58f1c499d5`; PRs #42–#49 are merged (draft
PR #48 was superseded by PR #49 and closed). PR #44 adds per-request
projected service-account token reload; PR #45 synchronizes this roadmap,
PR #46 refreshes project status, PR #47 corrects collector verification
documentation, and PR #49 completes Phase 5 configuration drift. Phase 4
is not production-deployed; live disposable-cluster verification remains
NOT VERIFIED.

## Status summary

The repository contains completed engineering, database, token verification,
authorization, tenant transaction, CI, and local-development foundations.
Merged PR #43 implements the collector-to-database health pipeline; PR #44
fixes projected service-account token rotation by rereading the token file for
each Kubernetes API request. The PR #44 workflow and post-merge main workflow
both passed all nine jobs. The product has not been verified against a live
Kubernetes cluster and does **not** contain a production user login or complete
product modules, with the exception of Module 2 (Phase 5 configuration
drift), which is complete for its documented surface. Phase 5's documented
Deployment surface (replicas, container images, labels, env names) merged
in PR #49 — successor to draft PR #48's bounded replica slice, whose
commits are preserved — and its acceptance criteria are satisfied.
Production readiness is **BLOCKED** by the unselected identity-provider
decision, pending live-cluster verification, unfinished later-module behavior,
and unconfigured production infrastructure.

Evidence checked: upstream `main` at
`086eb8fdae6f17246fd19d883baaee58f1c499d5`; PRs #42–#49 are merged.
PR #43 Actions run 53149639286, PR #44 Actions run 53151818533, PR #45
Actions run 53157025833, PR #46 Actions run 53158450450, PR #47's nine
required CI jobs passed, and PR #49 passed all nine jobs in run
53172730865 on final head `dae5c3e7bbda9ed644e404ef8cf80e3082f7f0c2`
before merging as `086eb8f…` (draft PR #48 superseded and closed).
Fork `main`
(`798c9bca52afdfc10fdacfdbcbc28b3fc5818309`) is an ancestor and behind
upstream. The upstream main branch listing reports `protected=true`.
This audit could not retrieve the live required-check list (REST returned
404; GraphQL exposed no branch-protection rule nodes); the owner-verified
eight contexts recorded under KUB-46 remain the available evidence. No
branch-protection settings were changed.

## Phase inventory

### Phase 0 — Product validation and scope

- **Status:** COMPLETE (decision), customer validation remains incomplete.
- **Objective:** validate target provider segment and authorize development.
- **Completed evidence:** KUB-2 records desk research and user approval to
  start; interviews were explicitly waived, not completed.
- **Source:** `docs/market-validation-kub-2.md`, `docs/PROJECT_STATE.md`,
  PR history through #41.
- **Missing:** customer interviews and final pricing validation.
- **Required tests:** evidence/documentation review.
- **Dependencies:** none.
- **Acceptance:** distinguish desk research from user interviews and preserve
  provisional pricing; satisfied for the recorded start decision only.

### Phase 1 — Repository, CI, Docker/Helm, and local development

- **Status:** COMPLETE for foundation; local startup works with environmental
  caveats.
- **Objective:** create repeatable code, build, and local-development
  foundations.
- **Completed evidence:** KUB-5–7, PRs #1–3; local setup PRs #40–41; latest
  Actions run for main succeeded. Windows local stack was started during this
  session; API health returned `ok`, frontend returned HTTP 200, PostgreSQL
  reported healthy. AWS CLI was absent, so emulator Cognito seeding did not
  run.
- **Files:** `.github/workflows/ci.yml`, Dockerfiles, Helm chart,
  `scripts/dev.ps1`, `scripts/dev.sh`, Compose files and local-development
  docs.
- **Current workspace delta:** host PostgreSQL mapping is configurable via
  `POSTGRES_HOST_PORT` (default 55000) to avoid the observed 5432 conflict.
- **Missing:** live kind installation, robust verification on other Windows
  configurations, and AWS-emulator Cognito seeding on this machine.
- **Required tests:** structure, both Compose configs, shell/PowerShell tests,
  Docker builds, Helm lint/template, local startup/stop.
- **Dependencies:** none.
- **Acceptance:** startup and health checks pass on a supported local machine;
  broader Windows/cluster validation remains NEEDS VERIFICATION.

### Phase 2 — Backend, PostgreSQL tenant schema, authentication foundations

- **Status:** PARTIALLY COMPLETE.
- **Objective:** provide verified identities, authorization, tenant-scoped
  database access, and a first read API.
- **Completed evidence:** KUB-8 and follow-ups KUB-37–39; KUB-40–47; KUB-49
  (PR #31). Existing Go and PostgreSQL integration tests exercise JWT
  verification, RBAC, tenant scoping, role boundaries, and clusters listing.
- **Files:** `services/api/internal/{auth,authz,tenanttx,clusters}`,
  `db/migrations/000001`–`000008`, existing PostgreSQL integration suites.
- **Current main state:** migration `000009` adds RLS-protected module
  storage; module API routes and PKCE/BFF UI scaffolding were merged in PR #42. The
  BFF verifies the ID-token signature, issuer, client audience, age, and nonce
  using the configured issuer JWKS, and sends only the JWT access token to the
  API, whose configured issuer/audience and DB claim mapping remain the
  authority. Route-level tests cover invalid signatures/claims, state/nonce
  failures, token type confusion, PKCE verifier exchange, logout cookie scope,
  HTTPS-only production endpoints, and allowlisted proxy behavior.
  Real-PostgreSQL integration tests exercise health/module routes through
  JWT/RBAC and tenant RLS.
- **Missing:** owner selection/configuration of the IdP, account and role
  provisioning, an end-to-end login against the selected provider, audit
  event wiring (KUB-10), production session/revocation policy, and real
  provider verification.
- **Required tests:** Go unit/integration, PostgreSQL migrations/isolation,
  PKCE/state/nonce callback tests, expired/invalid token cases and session
  handling tests.
- **Dependencies:** owner approval of ADR-0001 identity-provider choice and
  claim issuance/provisioning design.
- **Acceptance:** real test user signs in; signed claims match provisioned DB
  identity; every API enforces auth, role, and tenant boundaries; logout and
  expiration behavior are documented and tested. Not yet met.

### Phase 3 — Frontend foundation and cluster overview

- **Status:** PARTIALLY COMPLETE on main (PR #42 merged).
- **Objective:** provide the first real user journey for login and
  tenant-scoped cluster viewing.
- **Completed evidence:** dashboard scaffold existed on main; merged PR #42
  added the cluster list/detail UI and server-side PKCE callback/proxy routes
  with an access-token-only backend session and an automated local-provider
  route integration test.
- **Files:** `app/app/page.tsx`, `app/app/login/`, `app/app/clusters/`,
  `app/app/api/`, `app/lib/oidc-server.ts`.
- **Missing:** selected IdP config, usable provisioned test account, browser
  end-to-end test, robust session refresh/revocation, responsive/accessibility
  review, and full loading/error/empty-state validation.
- **Required tests:** typecheck, production build, frontend unit/e2e tests,
  real-provider sign-in when approved.
- **Dependencies:** Phase 2 acceptance and IdP decision.
- **Acceptance:** user can sign in and only see authorized tenant clusters;
  unauthenticated/expired sessions fail closed. Not yet met.

### Phase 4 — Read-only collector and Module 1: cluster health

- **Status:** IMPLEMENTED AND MERGED (PR #43); CI and local validation passed;
  NOT COMPLETE pending live disposable-cluster verification.
- **Objective:** collect operational health safely and render current,
  tenant-scoped cluster health.
- **Completed evidence:** merged code provides a read-only Kubernetes client
  for nodes, namespaces, pods, deployments, and events; credential issuance
  and revocation; digest-only machine credentials; authenticated,
  tenant-derived snapshot ingestion; idempotent PostgreSQL persistence under
  forced RLS; scheduled collection with bounded retries and graceful
  shutdown; and snapshot freshness in the health API/dashboard. PR #44
  rereads the projected service-account token file for every Kubernetes API
  request, handling token rotation without a pod restart. PR #43 CI run
  53149639286, PR #44 CI run 53151818533, and post-merge main run 53156465597
  passed all nine jobs, including Go race/vulnerability checks and real
  PostgreSQL 16 integration tests. Helm RBAC is limited to `get`/`list` on
  the collected resource types and uses externally created Secrets. Local
  Go unit/race/integration, PostgreSQL, frontend, Docker, Helm, Compose,
  structure, and vulnerability checks passed.
- **Files:** migration `000010`, `services/api/internal/collector/`,
  collector contract/delivery/runner packages, health API/UI, collector Helm
  chart, Compose configuration, CI, and associated documentation/tests.
- **Missing:** an authorized live disposable-cluster run from collection
  through the dashboard. No live deployment was authorized or made.
- **Required tests:** completed locally and in PR #43 CI: PostgreSQL 16
  apply/rollback/reapply and tenant isolation; Go vet, unit, race, and
  PostgreSQL integration suites;
  govulncheck; frontend typecheck/build/auth flow; Docker builds; Helm
  lint/render; Compose validation; PowerShell and structure checks. Still
  required: authorized live-cluster verification.
- **Dependencies:** authorization to use the current kind test context (or a
  separately approved disposable cluster). The human OIDC provider decision
  remains pending and is not made by this phase.
- **Acceptance:** local collector/API/PostgreSQL/dashboard integration is
  verified; the real-cluster criterion is NOT VERIFIED. Do not mark Phase 4
  complete. Per the updated execution rules, deterministic automated snapshots
  may be used for independent Phase 5–8 development while live-cluster
  verification remains pending; this does not constitute Phase 4 acceptance.

### Phase 5 — Module 2: configuration drift

- **Status:** COMPLETE. Merged in PR #49 as
  `086eb8fdae6f17246fd19d883baaee58f1c499d5` (final head
  `dae5c3e7bbda9ed644e404ef8cf80e3082f7f0c2`; successor to draft PR #48,
  whose commits are preserved in its history; PR #48 closed as
  superseded). Phase 4 live-cluster verification remains NOT VERIFIED
  (separate blocker).
- **Objective:** compare a defined desired baseline to live supported
  resources and track actionable drift.
- **Implemented:** immutable tenant-owned baseline revisions for
  Deployments covering `spec.replicas`, container images, metadata
  labels, and per-container environment variable names; provider-admin
  create/read API; deterministic normalization (sorted containers/env
  names, validated labels/images); missing, unexpected, and per-field
  mismatch findings with severity and expected/observed evidence;
  resolution and reopening; collection-transaction integration; tenant
  RLS; database enforcement that a baseline's cluster and customer belong
  together; dashboard baseline seeding (including containers/labels) and
  evidence display. Fields absent from a revision are unmanaged, so
  replica-only baselines stored before this surface remain valid.
- **Documented surface and exclusions:** resource kind Deployment only.
  Environment **values** (inline or via Secret/ConfigMap `valueFrom`)
  are never collected, accepted, stored, or compared — the collector
  does not decode them, the contract has no value field, and strict
  decoding rejects them at ingestion and baseline creation (tested).
  Volumes, init/ephemeral containers, Secrets, ConfigMaps, and other
  resource kinds are explicit exclusions (collector RBAC/allowlist
  unchanged: it still cannot read Secrets), as is remediation linkage
  (Module 5). This is the complete documented Phase 5 surface, not a
  general Kubernetes configuration-drift engine.
- **Files:** migration `000011`, `services/api/internal/drift/`, collector
  ingestion integration, provider-admin API routing, dashboard/BFF, tests,
  local migration tracking, CI migration sequence, and documentation.
- **Local evidence:** deterministic Go unit tests, Go race suite, Go vet,
  Go vulnerability scan, PostgreSQL 16 migrations 000001–000011 applied,
  migration 000011 rollback/reapply and tenant-isolation tests,
  PostgreSQL integration tests for baseline authorization/versioning,
  ingestion comparison, evidence, tenant isolation, resolution/reopening and
  stale-snapshot and equal-timestamp ordering, plus frontend typecheck/build/
  OIDC-BFF tests, npm audit, structure check, and API/collector Docker builds
  passed. Independent diff review found two correctness issues; both are
  fixed and the reviewer confirmed no remaining concrete concerns. The full
  migration-chain rollback passed in CI. Draft PR #48 (bounded replica
  slice) passed all nine CI jobs (run 53165788427) but was superseded by
  PR #49, which preserves its commits, expands the surface above, and
  passed all nine CI jobs in run 53172730865 on exact head
  `dae5c3e7bbda9ed644e404ef8cf80e3082f7f0c2` before merging. No
  Kubernetes cluster was used at any point; deterministic fixtures and
  fake API servers only.
- **Missing for full acceptance:** nothing. Independent review is clean,
  CI passed on the exact merged head (run 53172730865), and PR #49 is
  merged. The separate Phase 4 live-cluster verification blocker is
  preserved unchanged (NOT VERIFIED).
- **Required tests:** deterministic fixtures, drift lifecycle, tenant
  isolation, supported-kind and sensitive-field exclusions — all present
  (engine unit tests per field, collector capture/exclusion tests,
  PostgreSQL integration lifecycle/tenant tests, strict-decode env-value
  rejection at ingestion and baseline creation).
- **Dependencies:** collector persistence and Module 1 resource inventory (met).
- **Acceptance:** a complete documented supported surface with reproducible
  findings, evidence and tenant-safe lifecycle — **satisfied** (merged in
  PR #49 as `086eb8f…`).

### Phase 6 — Module 3: upgrade readiness

- **Status:** NOT STARTED (schema and read endpoint only in current branch).
- **Objective:** assess candidate Kubernetes upgrades against supported
  versions, deprecations, prerequisites, and provider constraints.
- **Files:** `upgrade_readiness` table and `upgrade` list endpoint in current
  branch.
- **Missing:** supported-version source, compatibility rules, target selection,
  blocker analysis, freshness, scheduled evaluation and report display.
- **Required tests:** version matrix, blocker/ready cases, stale data and
  tenant isolation.
- **Dependencies:** cluster/version collection and maintained compatibility
  source.
- **Acceptance:** explainable readiness result backed by current evidence.
  Not met.

### Phase 7 — Module 4: security and reliability checks

- **Status:** NOT STARTED (schema and read endpoint only in current branch).
- **Objective:** evaluate approved Kubernetes security/reliability controls
  without reading Secret contents.
- **Files:** `security_findings` table and `security` list endpoint in current
  branch.
- **Missing:** reviewed check catalogue, concrete checks, severity/rationale,
  false-positive handling, safe configuration extraction and lifecycle.
- **Required tests:** positive/negative rule fixtures, Secret exclusion,
  tenant isolation, supported Kubernetes versions.
- **Dependencies:** collector data contract and reviewed check catalogue.
- **Acceptance:** findings are explainable, reproducible, read-only and
  tenant-scoped. Not met.

### Phase 8 — Module 5: reports and remediation

- **Status:** NOT STARTED (remediation schema/list endpoint only in current
  branch).
- **Objective:** produce customer health reports and manage remediation work.
- **Files:** `remediation_items` table and `remediation` list endpoint in
  current branch.
- **Missing:** report generation/export/scheduling, create/update workflow,
  status/audit transitions, ownership/assignment, notifications, customer
  access model and cross-module aggregation.
- **Required tests:** lifecycle, authorization, audit, exports and tenant
  boundaries.
- **Dependencies:** stable Modules 1–4 results and audit wiring.
- **Acceptance:** authorized provider/customer can view reports and track
  remediation transitions with an auditable history. Not met.

### Phase 9 — Cross-module security hardening and production delivery

- **Status:** BLOCKED / NOT STARTED.
- **Objective:** production-ready identity, hardened infrastructure,
  observability, backup/recovery, deployment and operational runbooks.
- **Completed evidence:** existing tenant hardening, forced RLS, non-privileged
  DB role, gitleaks, govulncheck and branch-protection history.
- **Missing:** production IdP choice, production MFA setup, deployment target,
  production secrets management, telemetry/alerting, backup/restore drills,
  complete feature acceptance, external security review and production
  approval.
- **Required tests:** all unit/integration/security/build checks, deployment
  dry-run, restore and operational checks.
- **Dependencies:** all preceding phases and explicit production approval.
- **Acceptance:** verified release candidate, every required check green,
  operational recovery evidence, and owner-approved deployment. Not met.

## Prior workspace validation record (pre-Phase 4)

The pre-Phase 4 workspace (historical record, before PR #43 was published) passed:

- `bash ./scripts/check-structure.sh`
- `bash ./scripts/tests/test-cognito-parsing.sh` (13 passed)
- `go test ./...` using the Go 1.26 container
- `npm run typecheck` and `npm run build`
- `npm audit --audit-level=high` (0 vulnerabilities)
- `npm run test:auth` (production-mode route integration: signed ID-token
  verification, PKCE/state/nonce, BFF bearer forwarding, HTTPS guards, logout)
- Local PostgreSQL 16 `db/tests/tenant_isolation.sql` including new module
  record scoping/viewer permission assertions (`tenant_isolation: PASS`)
- PostgreSQL 16 apply/rollback/re-apply of migrations 000001–000009, followed
  by tenant isolation and race-enabled Go tenanttx/clusters integration tests
  (including health/module route authorization and RLS).
- Compose config resolution, API/frontend live health checks, and Docker API
  image build.

Not verified during that earlier audit: `govulncheck`, Helm, live Kubernetes
collection, browser sign-in with a real IdP, end-to-end frontend tests,
production deployment, or current GitHub branch-protection API state.

## Phase 4 execution validation (2027-01-01)

The Phase 4 implementation published in PR #43 passed:

- `go vet ./...`, `go test ./...`, `go test -race ./...`, and
  `go test -p 1 -tags=integration ./services/api/internal/tenanttx
  ./services/api/internal/clusters` against PostgreSQL 16.
- PostgreSQL 16 application of migrations `000001`–`000010`, full rollback,
  re-application, and `db/tests/tenant_isolation.sql` on a fresh isolated
  database.
- `govulncheck ./...` (no vulnerabilities found).
- `npm run typecheck` and `npm run test:auth` (includes production build).
- API and collector Docker builds; Helm lint and disabled/enabled renders;
  Compose base and collector-profile configuration; repository structure and
  Windows PowerShell validation; `git diff --check`.

Not verified: a live collector run against Kubernetes. At that audit, the
active context was `kind-aegis-test`, but a deployment was not authorized;
this remains a Phase 4 acceptance blocker. GitHub Actions have since
completed successfully for PRs #43–#46; see the evidence above.

## Execution order and work not to skip

Complete and publish a phase only after its acceptance tests pass. Do not mark
the current database/API/UI/collector surfaces as complete product modules.
Phase 4's local acceptance checks pass, but its live-cluster criterion remains
NOT VERIFIED. Do not mark Phase 4 complete. Continue independent Phase 6–8
work using deterministic snapshots as authorized by the updated execution
rules; do not claim live-cluster verification. Keep `main` protected and use
independent PRs where a phase is independently verifiable.
