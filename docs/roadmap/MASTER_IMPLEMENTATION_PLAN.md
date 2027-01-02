# KubeService Report — Master Implementation Plan

Audit snapshot: 2027-01-01 (after PR #52). Upstream `main` is at
`1addd21707fd7f35bdb4ca77f15ccd7a409c2b3f`; PRs #42–#52 are merged (draft
PR #48 was superseded by PR #49 and closed). PR #44 adds per-request
projected service-account token reload; PRs #45–#47 synchronize and correct
project records; PR #49 completes Phase 5 configuration drift; PRs #50–#51
synchronize the Phase 5 records; PR #52 completes Phase 6 upgrade readiness.
Phase 4 is not production-deployed; live disposable-cluster verification is
COMPLETE via PR #56 (`Phase 4 live Kind e2e` CI job, run 53216623152; CI
runner evidence only — see the Phase 4 section below).

## Status summary

The repository contains completed engineering, database, token verification,
authorization, tenant transaction, CI, and local-development foundations.
Merged PR #43 implements the collector-to-database health pipeline; PR #44
fixes projected service-account token rotation by rereading the token file for
each Kubernetes API request. The PR #44 workflow and post-merge main workflow
both passed all nine jobs. The product has not been verified against a live
Kubernetes cluster and does **not** contain a production user login or complete
product modules, with the exception of Module 2 (Phase 5 configuration
drift) and Module 3 (Phase 6 upgrade readiness), both complete for their
documented surfaces. Phase 5's documented
Deployment surface (replicas, container images, labels, env names) merged
in PR #49 — successor to draft PR #48's bounded replica slice, whose
commits are preserved — and its acceptance criteria are satisfied.
Production readiness is **BLOCKED** by the unselected identity-provider
decision, pending live-cluster verification, unfinished later-module behavior,
and unconfigured production infrastructure.

Evidence checked: upstream `main` at
`1addd21707fd7f35bdb4ca77f15ccd7a409c2b3f`; PRs #42–#52 are merged.
PR #43 Actions run 53149639286, PR #44 Actions run 53151818533, PR #45
Actions run 53157025833, PR #46 Actions run 53158450450, PR #47's nine
required CI jobs passed, PR #49 passed all nine jobs in run
53172730865 on final head `dae5c3e7bbda9ed644e404ef8cf80e3082f7f0c2`
before merging as `086eb8f…` (draft PR #48 superseded and closed),
PR #50 passed all nine jobs in run 53173478671, PR #51's nine jobs
passed (post-merge main run 53177260745), and PR #52 passed all nine jobs
on final head `1da5bd16447a26223c2bd8b04677a47e3ba6780f` in run
53179216804; post-merge `main` run 53179427973 also passed all nine jobs.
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

- **Status:** FRONTEND COMPLETE (professional dashboard milestone, PR-based);
  production-IdP acceptance items still pending owner decisions.
- **Objective:** provide the first real user journey for login and
  tenant-scoped cluster viewing.
- **Completed evidence:** dashboard scaffold existed on main; merged PR #42
  added the cluster list/detail UI and server-side PKCE callback/proxy routes
  with an access-token-only backend session and an automated local-provider
  route integration test. The Phase 3 completion milestone (frontend-only;
  see `docs/roadmap/PHASE_3_DASHBOARD_COMPLETION_EXECUTION.md`) adds: an
  authenticated app shell (dark navy collapsible sidebar, mobile drawer,
  topbar, account menu with role/provider/customer and sign-out); an overview
  whose every metric derives from real tenant-scoped API responses
  (`app/lib/dashboard-metrics.ts`, unit-tested incl. the empty tenant);
  searchable/filterable cluster inventory with honest planned-registration
  notice (no registration API exists — backend design recorded in the
  execution doc); a tabbed cluster workspace (structured nodes/pods/
  deployments/events, collector status, drift baseline + field-level
  expected-vs-observed evidence, upgrade readiness with kubelet skew,
  unverified-prerequisite honesty, stale marking, history, and manual
  provider-admin evaluation); module index pages for drift and upgrade
  readiness; and security/remediation screens explicitly marked as planned
  Phase 7/8 engines over real stored rows. OIDC PKCE/state/nonce, HttpOnly
  cookie BFF, tenant isolation, RBAC/RLS, and the read-only collector are
  unchanged.
- **Files:** `app/app/page.tsx`, `app/app/login/`, `app/app/clusters/`,
  `app/app/drift/`, `app/app/upgrade/`, `app/app/security/`,
  `app/app/remediation/`, `app/app/api/`, `app/lib/oidc-server.ts`,
  `app/lib/dashboard-metrics.ts`, `app/components/`.
- **Missing:** selected IdP config (ADR-0001 pending owner approval), usable
  provisioned test account, real-browser end-to-end sign-in pass on the owner
  machine, robust session refresh/revocation policy, and a cluster
  registration API (designed, not implemented — see execution doc).
- **Required tests:** typecheck, production build, frontend unit/e2e tests,
  real-provider sign-in when approved. Frontend checks pass for this
  milestone (`typecheck`, `next build`, `test:auth`, `test:dashboard` incl.
  metrics derivations; rendered-route smoke checks). No real-browser
  automation exists in the sandbox; signed-in rendering is evidenced by the
  mock-IdP flow test plus HTTP-level checks, not a manual browser pass.
- **Dependencies:** Phase 2 acceptance and IdP decision.
- **Acceptance:** user can sign in and only see authorized tenant clusters;
  unauthenticated/expired sessions fail closed. UI portion met; real-IdP
  portion not yet met (owner decision pending).

### Phase 4 — Read-only collector and Module 1: cluster health

- **Status:** IMPLEMENTED AND MERGED (PR #43); CI and local validation passed;
  live disposable-cluster verification COMPLETE via PR #56 (CI job
  `Phase 4 live Kind e2e`, run 53216623152). Not production-deployed.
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
- **Missing:** nothing for the documented local/CI scope. The live
  disposable-cluster run from collection through the dashboard completed in
  PR #56 on an ephemeral CI runner (fresh Kind cluster, dedicated kubeconfig,
  Helm RBAC `can-i` matrix, in-cluster pod + host collector deliveries,
  PostgreSQL/RLS/idempotency checks, real provider_admin dashboard sign-in,
  credential revocation and cleanup). It was never deployed to the historical
  `kind-aegis-test` context or any existing cluster. A Windows Docker Desktop
  run of the same harness remains owner-side local reproduction (see
  `docs/local-development.md` §12), not completed evidence.
- **Required tests:** completed locally and in PR #43 CI: PostgreSQL 16
  apply/rollback/reapply and tenant isolation; Go vet, unit, race, and
  PostgreSQL integration suites;
  govulncheck; frontend typecheck/build/auth flow; Docker builds; Helm
  lint/render; Compose validation; PowerShell and structure checks. The
  authorized live-cluster verification subsequently completed in PR #56 CI
  (run 53216623152): real Kind cluster, real collector (in-cluster pod and
  host binary), real Go API and PostgreSQL, real frontend sign-in.
- **Dependencies:** a safely isolated disposable cluster (satisfied in CI
  with a fresh Kind cluster and dedicated kubeconfig; the historical
  `kind-aegis-test` context was not used). The human OIDC provider decision
  remains pending and is not made by this phase.
- **Acceptance:** local collector/API/PostgreSQL/dashboard integration is
  verified and the real-cluster criterion is VERIFIED in CI (PR #56, run
  53216623152), subject to the recorded scope limits (CI-runner evidence; no
  Windows Docker Desktop run yet; not production-deployed). Phase 4 is
  complete within that documented scope.

### Phase 5 — Module 2: configuration drift

- **Status:** COMPLETE. Merged in PR #49 as
  `086eb8fdae6f17246fd19d883baaee58f1c499d5` (final head
  `dae5c3e7bbda9ed644e404ef8cf80e3082f7f0c2`; successor to draft PR #48,
  whose commits are preserved in its history; PR #48 closed as
  superseded). Phase 4 live-cluster verification was completed later in
  PR #56 (CI run 53216623152).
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
  merged. (The separate Phase 4 live-cluster verification blocker recorded
  at the time was cleared later in PR #56, CI run 53216623152.)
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

- **Status:** **COMPLETE.** PR #52 merged into `main` as
  `1addd21707fd7f35bdb4ca77f15ccd7a409c2b3f`. Final PR head
  `1da5bd16447a26223c2bd8b04677a47e3ba6780f` passed all nine jobs in
  run `53179216804`; post-merge `main` run `53179427973` also passed
  all nine. Execution specification:
  `docs/roadmap/PHASE_6_UPGRADE_READINESS_EXECUTION.md`. Phase 4
  live-cluster verification was completed later in PR #56 (CI run
  53216623152).
- **Objective:** assess candidate Kubernetes upgrades against supported
  versions, deprecations, prerequisites, and provider constraints.
- **Implemented:** collector snapshots carry the API server version
  (`/version` gitVersion, best-effort) and per-node kubelet versions;
  deterministic evaluation against the embedded, versioned catalog
  (`2026-12-31.1`, retrieved 2026-12-31 from the official Kubernetes
  releases/patch-releases/version-skew/deprecation-guide sources,
  review-by 2027-03-31) produces ready/warning/blocked (unknown
  without a server version) with explainable findings and evidence.
  Automatic evaluation on ingestion plus provider-admin manual
  evaluation for a requested target (no skipped minors); tenant RLS
  storage (migration `000012`), stale flagging, and dashboard
  presentation. The collector gains only `get` on `/version`
  (non-resource URL); no Secret/ConfigMap access.
- **Documented surface and exclusions:** Kubernetes version lifecycle
  and kubelet version skew only. Workload API compatibility, other
  control-plane component versions, admission webhooks, etcd,
  kubectl, node readiness as a gate, and provider constraints are
  not collected and are published as unverified prerequisites on
  every assessment — never claimed. This is the complete documented
  Phase 6 surface.
- **Files:** migration `000012`, `services/api/internal/upgrade/`
  (catalog/engine/evaluator/handlers), collector contract/client/RBAC,
  ingestion integration, dashboard/BFF, CI migration sequence, tests,
  and documentation.
- **Local evidence:** deterministic Go engine unit tests (supported,
  maintenance, end-of-life, future-than-catalog, ready/warning/
  blocked/unknown, stale-catalog, removed-API cases), fake-API
  collector tests (`/version` + kubeletVersion capture, path
  allowlist), PostgreSQL 16 integration tests (ingestion-time
  assessment, manual evaluation authorization/idempotency, tenant
  isolation), and frontend typecheck/build/OIDC-BFF tests pass
  locally; Go vet/test/race/gofmt/govulncheck and the full nine-job
  CI suite run on the exact PR head (recorded in the PR). No
  Kubernetes cluster was used at any point.
- **Missing for Phase 6 acceptance:** nothing within the documented
  surface. Independent review, exact-head CI, and merge are complete.
  (The separate Phase 4 live-cluster verification blocker recorded at the
  time was cleared later in PR #56, CI run 53216623152.)
- **Required tests:** version matrix, blocker/ready cases, stale
  data and tenant isolation — all present (engine matrix tests,
  stale-catalog/stale-flag handling, PostgreSQL tenant/RBAC tests).
- **Dependencies:** cluster/version collection and maintained
  compatibility source (met: `/version` + kubeletVersion collection;
  embedded catalog with sources, retrieval date, dataset version,
  and review-by refresh rule).
- **Acceptance:** explainable readiness result backed by current
  evidence; **SATISFIED** by PR #52, exact-head CI run `53179216804`
  and post-merge `main` run `53179427973`.

### Phase 7 — Module 4: security and reliability checks

- **Status:** COMPLETE. Merged through PR #59 as
  `fd9a625e359c4ed0086e96462709ae7057a2d784` (tested PR head
  `e3bd8a4fb616d42c52adf0ed0917ea2f9f743709`; CI run `53353794375`
  12/12 PASS). Execution specification:
  `docs/roadmap/PHASE_7_SECURITY_RELIABILITY_EXECUTION.md`.
- **Objective:** evaluate approved Kubernetes security/reliability controls
  without reading Secret contents.
- **Delivered:** additive schema-v1 collector metadata (capability marker +
  per-pod securityContext/host-namespace/probe/resource-presence fields)
  decoded from the already-permitted pods list — zero new RBAC permissions;
  versioned catalogue `2027-01-02.1` with 11 deterministic checks
  (KSR-PRIV-001 … KSR-ROFS-001) incl. severity, evidence, false-positive
  limits and guidance; ingest-transaction engine with drift-style
  lifecycle (migration 000013: finding_key/status/last_seen_at/reopen_count,
  dedupe/auto-resolve/reopen); additive API fields; dashboard findings with
  honest incapable/stale/empty states.
- **Explicitly deferred:** RBAC-object checks and NetworkPolicy coverage
  (would require new collector permissions — pending reviewed proposals);
  init/ephemeral containers; seccomp/AppArmor.
- **Required tests:** per-check positive/negative engine fixtures and
  contract validation (Go unit), collector extraction incl. env-value
  exclusion proof, PostgreSQL integration lifecycle + tenant isolation,
  migration 000013 up/down/up in CI, dashboard guard suites.
- **Dependencies:** collector data contract (extended additively) and the
  reviewed check catalogue (execution specification §3).
- **Acceptance:** findings are explainable, reproducible, read-only and
  tenant-scoped. Met on the feature branch pending full CI + PR review.

### Phase 8 — Module 5: reports and remediation

- **Status:** IN PROGRESS on the Phase 8 feature branch (execution
  specification: `docs/roadmap/PHASE_8_REPORTS_REMEDIATION_EXECUTION.md`;
  Linear KUB-23/KUB-24/KUB-25).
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

Not verified at that audit: a live collector run against Kubernetes. At that
audit, the active context was `kind-aegis-test`, but a deployment was not
authorized; this remained a Phase 4 acceptance blocker until PR #56. GitHub
Actions have since completed successfully for PRs #43–#46; see the evidence
above.

### Live disposable-cluster verification (PR #56, CI run 53216623152)

The `Phase 4 live Kind e2e` CI job ran `scripts/tests/phase4-kind-e2e.mjs` on
an ephemeral GitHub Ubuntu runner and passed end-to-end in under three
minutes: fresh disposable Kind cluster (dedicated kubeconfig, global context
untouched, `kind-aegis-test` never used); existing Helm RBAC verified by
`kubectl auth can-i` (allowed get/list nodes/namespaces/pods/events/
deployments + `GET /version`; denied Secrets/ConfigMaps/writes/exec/delete;
no wildcards) and live HTTP checks with the ServiceAccount token; real
collector deliveries from an in-cluster Helm pod (HTTPS via throwaway local
CA and TLS proxy container) and a host binary (immediate + scheduled);
PostgreSQL snapshot identity/status/idempotency (duplicate 204, conflicting
reuse 409), bogus/malformed/revoked credential rejection (401), and forced
RLS as restricted `kubeservice_app`; real `provider_admin` frontend sign-in
with dashboard/BFF data from the live snapshots; credential created via the
BFF (provider_operator rejected 403), revoked afterwards, and only
run-created resources removed. Scope limits: CI-runner evidence only; no
Windows Docker Desktop run of the harness yet (owner reproduction path in
`docs/local-development.md` §12); Phase 4 is not production-deployed.

## Execution order and work not to skip

Complete and publish a phase only after its acceptance tests pass. Do not mark
the current database/API/UI/collector surfaces as complete product modules.
Phase 4's local acceptance checks pass and its live-cluster criterion is
verified in CI (PR #56, run 53216623152) within the scope limits above; do not
extend that claim to production deployment or to a local Windows run that has
not happened. Continue independent Phase 7–8 work as authorized. Keep `main`
protected and use independent PRs where a phase is independently verifiable.
