# Phase 3 — Professional Dashboard Completion: Execution Specification

Status: AUDIT COMPLETE; IMPLEMENTATION IN THIS PR (frontend only, plus tests/docs)
Baseline: `origin/main` at `88b243e` (includes PR #56 Phase 4 live verification
and PR #57 Windows live-verification fix)
Scope: transform the minimal login + cluster-list frontend into a professional
Kubernetes SaaS dashboard shell and screens backed exclusively by existing,
authenticated, tenant-scoped APIs. No backend behavior changes except where
this document says so explicitly (none planned).

## 1. Audit findings (implemented vs missing)

### Frontend today

- `app/app/page.tsx`: client home page — identity + cluster list only, no
  metrics, no search/filter, no shell/navigation beyond a topbar.
- `app/app/clusters/[id]/page.tsx`: functional but raw — health summary is a
  JSON `<pre>` dump; drift baselines, upgrade assessments, security and
  remediation render as undifferentiated lists. Baseline creation from the
  latest snapshot and manual upgrade evaluation already work and must be
  preserved.
- `app/app/layout.tsx` + `globals.css`: minimal styling (82 lines), no
  sidebar, no design tokens, no responsive navigation, no skeleton loaders.
- `app/lib/dashboard-api.ts`: independent identity/clusters error
  classification (PR #55) — preserved and reused.
- Auth/BFF: OIDC PKCE route handlers, HttpOnly access-token cookie, strict
  BFF allowlist (`app/app/api/backend/[...path]/route.ts`) — preserved
  unchanged. No fake login, no client-side privileged tokens.

### Backend endpoints actually available (all JWT + RBAC + tenanttx/RLS)

| Endpoint | Returns | Notes |
|---|---|---|
| `GET /api/v1/me` | subject, provider_id, customer_id, role | identity + role gating |
| `GET /api/v1/clusters` | id, provider_id, customer_id, name, kube_version, region, status | **no `updated_at`** — "last updated/collection" must come from per-cluster health |
| `GET /api/v1/clusters/{id}/health` | status, collected_at, has_snapshot, stale, schema_version, collector_version, summary (full snapshot) | summary: server_version, nodes, pods, deployments, events |
| `GET .../drift` | findings: kind/ns/name, severity, message, expected, observed, status, detected/last_seen, reopen_count, remediated_at | Phase 5 |
| `GET/POST .../drift-baselines` | current baseline / created revision | POST: provider_admin, from snapshot deployments |
| `GET .../upgrade` | assessments: current/target, status, findings, blockers, evidence (kubelet minors, unverified prerequisites, limitations), dataset_version, evaluated_at, snapshot times, stale | Phase 6 |
| `POST .../upgrade/evaluations` | created assessment (`{target_version}` optional) | provider_admin |
| `GET .../security` | stored findings rows | **No engine populates this table yet** (no `INSERT` exists in production code). Phase 7 planned. |
| `GET .../remediation` | stored remediation items | **No engine populates this table yet.** Phase 8 planned. |
| `POST/DELETE .../collector-credentials` | digest-only machine credentials | provider_admin; BFF forwarding exists |

### Missing backend functionality (documented, not faked)

- **Cluster registration:** there is no `POST /api/v1/clusters`, and no
  customers-list endpoint (a registration form for a provider-wide admin
  would need a customer picker). Registration design recorded for follow-up:
  `provider.administer` permission; body `{customer_id (UUID, must belong to
  caller's provider — FK + RLS enforce), name, kube_version?, region?}`;
  server-derived provider/customer scope; status forced to `enrolling`;
  strict JSON decoding + length validation; unique
  `(provider_id, customer_id, name)` → 409; audit event `cluster.created`;
  BFF allowlist addition; PostgreSQL integration tests (create/list
  visibility per role, cross-tenant rejection, duplicate 409, invalid body
  400). **Decision for this milestone:** do not implement it partially.
  The UI shows an honest "planned" registration notice instead of a fake
  button; clusters today arrive via provisioning + collector credential
  issuance (records inserted by operators/seed, then a collector credential).
- **Historical data:** only the latest snapshot per cluster is exposed; there
  is no time-series endpoint, so this milestone ships **no trend charts**.
  Version distribution is a current-state count derived from the cluster
  list, which is real data.
- **Tenant-wide module aggregates:** drift/upgrade/security/remediation are
  per-cluster endpoints. Index pages therefore fetch per-cluster data for
  the tenant's clusters (bounded by the tenant's own cluster count) and say
  so; they never invent cross-cluster totals beyond what those responses sum to.

## 2. Design and information architecture

- App shell (client component): dark navy sidebar (brand, nav, collapse to
  icon rail on desktop, off-canvas drawer + hamburger on mobile), sticky
  professional topbar (section title, account menu with subject/role and
  sign-out), light workspace, consistent cards/tables/badges/skeletons/
  empty and error states. System font stack; no new dependencies.
- Routes:
  - `/` Overview — metric cards derived from clusters + per-cluster health
    (total / healthy / degraded / unknown-unavailable), latest collection,
    Kubernetes versions present, cluster inventory, real Warning events from
    latest snapshots (only if present). Intentional empty state at zero
    clusters.
  - `/clusters` — search + status filter over real data; name, status,
    Kubernetes version, region, last collection (health `collected_at`);
    detail navigation; planned-registration notice (no fake success path).
  - `/clusters/[id]` — tabbed workspace: Overview (health/freshness,
    collector status, nodes/pods/deployments/events tables from the actual
    snapshot), Drift (baseline revision + creation from snapshot, field-level
    expected/observed comparison, severity + resolution status), Upgrade
    (current → candidate, ready/warning/blocked/unknown, findings, kubelet
    skew, unverified prerequisites, stale flag, history, manual evaluation
    for provider_admin), Security, Remediation (stored rows if any; planned
    engine clearly labelled).
  - `/drift`, `/upgrade`, `/security`, `/remediation` — sidebar destinations:
    cluster picker + that module's real per-cluster data with a link into the
    cluster workspace tab. Security/remediation carry visible "planned"
    badges and copy.
- Derivations live in `app/lib/dashboard-metrics.ts` (pure functions over API
  response shapes) with unit tests in `app/scripts/test-dashboard-api.mjs`.
  Nothing is displayed that cannot be derived from a response; unknown
  snapshot → "unknown", never healthy; stale data is labelled stale.
- Accessibility: semantic landmarks/nav, labelled controls, visible focus,
  skeleton text alternatives (`aria-busy`/status roles), sufficient contrast
  on the navy/light palette, no horizontal overflow (table wrappers scroll).

## 3. Security invariants (unchanged)

OIDC PKCE + state/nonce validation, HttpOnly cookie, server-side BFF with the
existing strict allowlist, tenant isolation, RBAC (`provider_admin` gates
baseline creation and manual evaluation exactly as the API enforces),
PostgreSQL RLS. ADR-0001 production IdP decision untouched. No new endpoints,
no auth changes, no dependency additions.

## 4. Testing plan

- `npm run typecheck`, production `next build`, `npm run test:auth`
  (mock-IdP OIDC/BFF flow incl. credential forwarding), extended
  `npm run test:dashboard` (metrics derivations: empty tenant, mixed
  statuses, warnings extraction, version counts, no-snapshot honesty).
- CI full suite on the PR (incl. Go/PostgreSQL/Keycloak/Phase 4 jobs — the
  Phase 4 harness also renders this dashboard's data path).
- Rendered-page smoke checks against the production build (login page,
  unauthenticated dashboard states); responsive breakpoints reviewed via CSS.
  Honest limit: no real-browser automation exists in this sandbox and no
  Docker/Keycloak/PostgreSQL is available here, so signed-in browser
  rendering is evidenced by the mock-IdP flow test + HTTP-level checks, not
  claimed as a manual browser pass. Owner-machine browser sign-in remains
  the final manual check (as with PR #55).
- Independent self-review of the final diff before opening the PR.

## 5. Acceptance checklist

- [x] Shell: sidebar (collapsible, mobile drawer), topbar, account menu,
      planned badges for security/remediation.
- [x] Overview metrics derive only from real responses; intentional empty state.
- [x] Clusters: search/filter/version/region/last-collection; honest
      registration notice (no fake create).
- [x] Cluster detail tabs with structured nodes/pods/deployments/events,
      drift comparison, upgrade evidence/history/evaluation, collector status.
- [x] Security/remediation presented as planned engines over real stored rows.
- [x] Loading/error/empty states everywhere; responsive; keyboard-focus visible.
- [x] Tests above pass; docs updated (`PROJECT_STATE`, master plan, this file).
- [x] No production deployment, no IdP decision, no Phase 7/8 engine work.

## 6. Completion record (2027-01-02)

Implementation landed frontend-only, exactly as audited above; no backend,
auth, RLS, BFF-allowlist, or collector changes were needed or made.

- **Shell** (`app/components/AppShell.tsx`, `app/app/globals.css`): dark navy
  sidebar with KubeService Report branding, Dashboard overview / Clusters /
  Configuration drift / Upgrade readiness / Security & reliability /
  Reports & remediation navigation ("Planned" badges on the last two),
  desktop collapse, mobile off-canvas drawer with scrim, sticky topbar, and
  an account menu (subject, role label + raw role, provider, customer,
  sign-out via the existing POST logout). Identity is verified through
  `GET /api/v1/me` via the BFF; children render only for a verified identity,
  with skeleton loading and a fail-closed sign-in prompt otherwise.
- **Overview** (`app/app/page.tsx` + `app/lib/dashboard-metrics.ts`): total /
  healthy / degraded / unknown+unreachable counts, latest collection time,
  Kubernetes version distribution, Warning events from real snapshots, and a
  sorted inventory — all derived from `GET /clusters` + per-cluster
  `GET /health`. A cluster with no snapshot is **unknown**, never healthy.
  The empty tenant renders an intentional professional empty state.
- **Clusters** (`app/app/clusters/page.tsx`): search (name/region/version),
  status filter, region, Kubernetes version, last-collected time, collector
  version, detail navigation, and an honest "registration planned" notice
  (no fake create — the deferred backend design in §2 stands).
- **Cluster workspace** (`app/app/clusters/[id]/page.tsx`): tabs for
  Overview (health/freshness/collector status + structured nodes, pods,
  deployments, events), Configuration drift (baseline revision/targets,
  field-level expected-vs-observed evidence, severity/status/reopen/
  remediation lifecycle, provider-admin baseline-from-snapshot), Upgrade
  readiness (current→target, ready/warning/blocked/unknown, findings,
  kubelet versions, unverified prerequisites, stale marking, history,
  manual provider-admin evaluation), and planned Security/Remediation tabs
  over stored rows. `?tab=` deep links from the module pages are honoured.
  The proven baseline-save and manual-evaluation logic from PR #55-era code
  is preserved verbatim in behaviour.
- **Module pages** (`/drift`, `/upgrade`, `/security`, `/remediation` via
  `app/components/ModuleIndexPage.tsx`): cluster picker + that cluster's real
  stored module data + deep link into the workspace tab. Security and
  remediation carry explicit planned-engine notices (Phase 7/8 not started).
- **Login** (`app/app/login/page.tsx`): professional card; the original
  server-component diagnostics are preserved exactly — the login route's
  `?error=not-configured&settings=…` redirect values are filtered through
  the same six-name allowlist before display, so caller-supplied values are
  never printed. (An early client-component draft that dropped the
  `settings` diagnostic was caught in self-review and reverted to the
  original behaviour before commit.)

Verified: `npm run typecheck`, `npm run test:dashboard` (incl. new metrics
derivation tests: empty tenant, mixed statuses, version counts, warning
extraction, malformed summary), `npm run test:auth`, production
`next build` (12 routes), and HTTP smoke checks of every route against the
running dev server (all 200; signed-out shells render with branding and the
fail-closed prompt). Independent diff self-review caught and fixed one
styling-class bug (`button` → `btn`) before commit. Still not claimed: a
real-browser signed-in pass (no Docker/Keycloak/PostgreSQL/browser in this
sandbox — owner machine remains the manual check, as with PR #55) and the
Phase 4 live harness re-run (unchanged code paths; CI covers it).

## 7. PR #58 review fixes (2027-01-02)

Independent review of PR #58 found two health-data accuracy issues,
fixed before merge:

1. **Health API errors were treated as missing snapshots.** Each
   list page had a local `fetchHealth()` returning `null` for every
   non-2xx/network outcome, and `summarizeOverview` counted
   `!health` as *awaiting first collection*. Fix: a discriminated
   `HealthResult` (`snapshot` / `no-snapshot` / `http-error` /
   `network-error`) produced by the shared `fetchClusterHealth()` in
   `app/lib/dashboard-api.ts` (built on the existing
   `loadDashboardJson` classifier, extended with `health` and
   `module` contexts; identity/cluster messages unchanged). Metrics
   map failures to a distinct `unavailable` effective status:
   `awaitingCollector` counts only successful no-snapshot responses,
   failures are counted separately (`unavailable`), never healthy,
   and a registered degraded record no longer leaks through a failed
   load. The overview shows a warning alert + per-row "Unable to
   load health" (with the classifier message as tooltip); the
   clusters page gains a "Health unavailable" status filter.
   Regression tests cover 401/403/500/503, network failure,
   unreadable bodies, successful no-snapshot, and the counting
   invariant (failures ≠ awaiting).
2. **Cluster-detail `Promise.all` hid sibling data.** The nested
   `Promise.all` + throw discarded every section when any one
   request failed, and all panels gated on the global health state.
   Fix: independent per-module loaders (health via
   `fetchClusterHealth`, drift/upgrade/security/remediation/
   baseline via `loadDashboardJson(..., "module")`, role via
   `.../me`) with per-module loading/error state; panels render
   their own skeleton/error without hiding other sections. Baseline
   seeding and manual evaluation stay disabled (with explanatory
   notes) when health data could not be loaded. Mutation logic is
   unchanged. Module-isolation tests assert one section's 503
   resolves as its own error result while a sibling succeeds.

Verified locally: `typecheck`, `test:dashboard` (incl. the new
classification/isolation/regression suites), `test:auth`, production
build (12 routes), HTTP smoke checks. Still not claimed: component
-level React tests (no such harness exists in this repo; the loaders'
classification is unit-tested and the wiring typechecked, built, and
covered by CI's full-stack OIDC + Phase 4 live e2e jobs).
Not merged until CI on the updated PR head is green.

## 8. Final review correction: runtime response validation (2027-01-02)

The last pre-merge weakness: API JSON was trusted after parsing.
`fetchClusterHealth` read `has_snapshot` by truthiness, so a 200
with `{}` (or `"false"`, or `1`) classified as a successful
no-snapshot; the cluster workspace turned missing/mistyped module
fields into empty lists. Fixed with runtime validators, all applied
before any field is trusted:

- **Health** (`app/lib/dashboard-api.ts`): `isHealthView()` requires
  every `HealthView` field present with the right type
  (`has_snapshot`/`stale` real booleans; nullable string/number
  fields nullable; `summary` a record; optional `updated_at` typed
  when present). A 200 failing validation yields the new distinct
  `invalid-response` `HealthResult` kind — never no-snapshot.
  Metrics map it to `unavailable` (Health unavailable in the UI,
  counted as unavailable, never awaiting, never healthy).
- **Modules** (cluster workspace): `moduleList()` requires the
  payload to be an object whose named field is an array of objects;
  `parseDriftBaseline()` requires `{baseline}` present and either
  `null` (valid "no baseline") or structurally sound
  (id/created_at strings, finite numeric revision, deployments with
  string namespace/name and numeric replicas). Violations mark only
  that section's error state — genuine empty arrays/`null` baselines
  still render as genuinely empty. Panel isolation from §7 is
  preserved; health load success is now the positive branch, so any
  future error kind also lands in the section error.
- **Tests**: HTTP 200 `{}`, missing `has_snapshot`, string/number
  `has_snapshot`, every required field mistyped, missing module
  arrays, wrong-typed arrays/elements, malformed baselines — plus
  valid-empty guards (valid no-snapshot body, empty arrays,
  `{baseline: null}`) and an `invalid-response` cluster in the
  counting regression (unavailable, not awaiting).

Verified: `typecheck`, `test:dashboard` (7 PASS lines),
`test:auth`, production build, route smoke checks, independent diff
inspection. No auth/RBAC/BFF/RLS changes. Not merged; CI on the new
head must be green first.

## 9. Deep validation against Go contracts (2027-01-02)

Final hardening: validators now mirror the actual Go response
contracts, inspected in source before coding
(`services/api/internal/health/health.go`,
`services/api/internal/modules/modules.go`,
`services/api/internal/drift/{handlers,engine}.go`,
`services/collector/contract/snapshot.go`).

- **Nested health inventory**: when `has_snapshot` is true the
  summary must carry `nodes`/`pods`/`deployments`/`events` arrays
  (the collector initializes them non-nil, so they serialize as
  arrays, never null) with per-entry field types (strings, booleans,
  finite counts; omitempty optionals — `server_version`,
  `kubelet_version`, `reason`, `labels`, `containers`, `env_names`
  — may be absent but never mistyped). `updated_at` is now required
  (the Go handler always serializes it). Violations →
  `invalid-response` → Health unavailable, never No snapshot yet.
- **Per-record module guards**: drift/upgrade/security/remediation
  items are validated field-by-field (`isDriftFinding`,
  `isUpgradeAssessment`, `isSecurityFinding`, `isRemediationItem`):
  non-pointer Go fields must be exactly that JSON type, pointer
  fields value-or-null, `json.RawMessage` fields (expected/
  observed, blockers/findings/evidence, details) key-present with
  arbitrary JSON — matching how the Go structs serialize. One
  malformed record invalidates the section's whole list (section
  error, never partial/empty rendering); genuine empty lists still
  pass. Baseline deployments additionally validate `severity`,
  `labels` (string record or null), and `containers`/`env_names`
  (null or typed arrays) per `DeploymentBaseline`.
- **Fixtures aligned**: frontend test fixtures were looser than the
  Go contracts (missing `updated_at`, partial snapshot summaries);
  updated to contract shapes, which the new tests assert both ways
  (malformed nested fields/missing fields/wrong types rejected;
  valid empty inventories/lists/baseline-null preserved).
- Verified: `typecheck`, `test:dashboard` (9 PASS lines incl.
  nested-inventory and per-record suites), `test:auth`, production
  build, smoke checks, independent diff review (3 code/test files;
  no backend/auth/RBAC/BFF/RLS changes). Still not merged; CI on
  the new head must be green (its live harnesses exercise these
  validators against real Go responses).
