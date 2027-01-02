# Phase 8 — Module 5: Customer Reports & Remediation Tracking — Execution Specification

Status: audit complete; implementation in progress on the Phase 8 feature
branch (based on `fd9a625`, the Phase 7 merge). Linear: KUB-23 (report
engine + export + scheduling), KUB-24 (task tracker), KUB-25 (viewer +
download API).

## 1. Audit findings (verified in source)

### Exists today
- `remediation_items` (migration 000009): id, tenant scope, created_at,
  title, description, priority (`low|medium|high|critical`), status
  (`open|in_progress|resolved|dismissed`), `source_type`/`source_id`,
  resolved_at. Forced RLS + tenant policy; grants app=full, viewer=SELECT.
  Read-only list endpoint `GET /clusters/{id}/remediation`
  (`modules.RemediationHandler`, `reports.read`). No write paths, no
  history, no assignee/due/creator columns.
- `audit_log`: append-only (trigger rejects UPDATE/DELETE), actor via
  `users(id, provider_id)` FK, action + metadata jsonb, forced RLS.
  Write precedent: `collector.writeAuditEvent` inside the business
  transaction; actor resolved by `oidc_subject` inside the same tx.
- Identity: roles are exactly `provider_admin` (me.read, reports.read,
  provider.administer), `provider_operator` (me.read, reports.read,
  data.write), `customer_viewer` (me.read, reports.read). Claims carry
  Subject/ProviderID/CustomerID/Role (no user id — resolve per tx).
  `customer_viewer` transactions run as DB role `kubeservice_viewer`
  (SELECT-only) via tenanttx — a database backstop behind API authz.
- BFF (`app/app/api/backend/[...path]/route.ts`): strict method+shape
  allowlist; **query strings are not forwarded** and only
  Content-Type/Cache-Control are forwarded back — both must be extended
  (bounded) for filters and export downloads.
- Modules 1–4 data for aggregation: latest snapshot by
  `(collected_at, ingest_sequence)` with 15-minute staleness (health);
  `configuration_drift` lifecycle rows; latest `upgrade_readiness`
  assessment; `security_findings` lifecycle rows (Phase 7).
- Frontend: `/remediation` is the shared `ModuleIndexPage` table;
  cluster workspace has a planned remediation tab; AppShell nav marks
  Security and Reports & remediation as "Planned" (Security flag is
  stale since Phase 7).

### Missing (this phase)
Report generation/storage/export/scheduling; remediation create,
transitions, comments, assignment, filters, due dates; outbox; BFF
support for any of it.

## 2. Report system design

**Immutable stored revisions.** A report is a point-in-time snapshot of
Module 1–4 stored data, serialized deterministically (`content_version`
stamped) and never updated after generation. Grants enforce this:
app role gets INSERT+SELECT only (same pattern as drift baselines).
Re-generation always creates a new revision; history is the audit trail.

`reports` (migration 000014): id, provider/customer/cluster scope,
`generated_at`, `generated_by_user_id` (FK users, nullable for system
schedules whose creator was deleted — actor resolution still recorded
in audit), `title`, `idempotency_key` (nullable; unique per cluster
when present), `content_version`, `content` jsonb, plus denormalized
`source_collected_at`/`source_stale` for list display.

**Deterministic builder** (`services/api/internal/reports`): pure
function over rows fetched in the generation transaction:
1. *Health* — latest snapshot: status, collected_at, collector_version,
   schema_version, stale (>15m), counts (nodes/pods/deployments/events),
   `security_metadata` capability noted. No snapshot → `unavailable`.
2. *Drift* — all findings for the cluster (open first per API order),
   expected/observed evidence included; none → `no_data` (distinct from
   unavailable: engine ran without baseline means no rows — stated).
3. *Upgrade* — latest assessment (status, versions, blockers, findings,
   dataset_version, evaluated_at, snapshot refs). None → `unavailable`.
4. *Security* — findings with check_id/severity/status/evidence;
   capability absence in latest snapshot is stated explicitly; findings
   present but snapshot stale → both facts recorded.

No scores, no trends fabricated from point-in-time data, no pass claims.
Every section carries `availability` and `as_of` timestamps.

**Endpoints** (all tenanttx + forced RLS; cluster resolved in-tx,
404 when outside scope):
- `POST /clusters/{id}/reports` — write-any (below). Body
  `{title?, idempotency_key?}` strict-decoded. Replay with same key →
  200 + existing report; new → 201. Audit `report.generated` +
  outbox `report.generated` in the same tx.
- `GET /clusters/{id}/reports` — reports.read; metadata list
  (id/title/generated_at/counts/staleness), `?limit=` bounded ≤100.
- `GET /clusters/{id}/reports/{reportId}` — reports.read; full content.
- `GET /clusters/{id}/reports/{reportId}/export?format=html|csv` —
  reports.read; attachment download rendered from stored content.
  HTML is standalone with print stylesheet (browser "Save as PDF" is
  the PDF path — no server PDF dependency added; documented).
  CSV flattens all finding sections. Audit `report.exported`.
- `POST /clusters/{id}/report-schedules`, `GET .../report-schedules`,
  `POST .../report-schedules/{scheduleId}/disable` — see §4.

## 3. Remediation lifecycle design

Migration 000014 extends `remediation_items`: `created_by_user_id`
(FK users SET NULL), `assignee_user_id` (FK users SET NULL), `due_at`
(nullable). Status CHECK widened to
`open|acknowledged|in_progress|blocked|resolved|dismissed`
(existing rows are a subset; down-migration restores the old CHECK
only after verifying no rows use the new states — down fails loudly
otherwise, documented).

**Transition map** (server-enforced, single source in Go):
`open → acknowledged|in_progress|dismissed`;
`acknowledged → in_progress|blocked|dismissed`;
`in_progress → blocked|resolved`;
`blocked → in_progress|dismissed`;
`resolved → open` (reopen; clears resolved_at, history retained);
`dismissed` terminal. Same-status requests are idempotent no-ops when
an `idempotency_key` matches the last recorded transition; other
illegal moves → 409 `invalid_transition`. `resolved_at` set exactly
when entering resolved, cleared on reopen.

**History** — new `remediation_events` (tenant-denormalized scope cols
for RLS, FK to item): `created`, `status_changed` (from/to),
`assigned` (from/to user), `comment`, `due_changed`. INSERT+SELECT
grants only (append-only like audit_log; no update/delete path).
Comments are events with `note`; body ≤ 4000 chars, trimmed non-empty.
Every mutation also writes `audit_log` in the same tx
(`remediation.created|status_changed|assigned|commented`), so resolved
items never lose attribution.

**Creation** — `POST /clusters/{id}/remediation` (write-any):
`{title, description, priority, due_at?, assignee_user_id?,
source_type?, source_id?}`. `source_type` ∈
`manual|security_finding|drift_finding|upgrade_assessment`; non-manual
requires `source_id` exist **in the same cluster+tenant** in the
respective table (checked in-tx; else 400 `invalid_source`); manual
requires both absent. Assignee must be a user in the same provider
(FK + in-tx existence check; customer-scoped callers cannot assign
outside their scope because RLS-scoped users query only sees their
tenant slice — provider-level callers see provider users).

**List filters** — existing GET gains strict query validation:
`status` (enum), `priority` (enum), `assignee_user_id` (uuid;
`unassigned` literal), `overdue=true`, `due_before=<timestamp>`,
`limit` ≤100 (default 100). Unknown params rejected 400.

**Assignees endpoint** — `GET /clusters/{id}/remediation/assignees`
(write-any): provider users (id, email, display_name, role) — only
write-capable roles can enumerate; rendered only for them in UI.

## 4. Scheduling & outbox

**Schedules** — `report_schedules`: scope, cluster, `interval_hours`
(1–8760), `enabled`, `next_run_at`, `created_by_user_id`,
`last_report_id`. A SECURITY DEFINER function `due_report_schedules()`
(collector-auth precedent, migration 000010) returns due rows across
tenants — the only cross-tenant read, callable by the app role,
returning no content. The API poller (main.go, env
`REPORT_SCHEDULER_ENABLED=true`, default **off**) runs every minute:
for each due schedule it builds server-side claims from the stored
creator (provider/customer/role/subject) and generates inside
`tenanttx.WithTx` with idempotency key
`schedule:<id>:<scheduled_for RFC3339>`; on success (or replay) it
advances `next_run_at += interval` from the scheduled instant (no
drift, catch-up bounded to one period per poll) in the same tx. On
failure it logs and leaves the schedule due for the next poll
(recoverable; idempotency prevents duplicates). Generation function is
shared with the on-demand endpoint; integration tests drive it
directly (the loop itself is a thin ticker).

**Outbox** — `notification_outbox`: scope, `event_type`
(`report.generated`, `remediation.status_changed`), `subject_type/id`,
payload jsonb (references only — no content copies), unique
`idempotency_key`, `status='pending'`, `attempts`, timestamps.
Enqueued in the business tx. **No delivery provider is approved or
configured in this repo**: v1 never marks rows delivered and never
claims notification was sent; a future worker consumes the outbox.
This is the documented blocker, not a silent gap.

## 5. Authorization matrix

Reads (list/detail/export/history/events/assignees-list excepted):
`reports.read` — all roles, tenant-scoped by RLS (customer_viewer sees
own customer only). Domain writes are blocked for viewers at two
layers (RequireAny + no writer grants); audit appends from viewer
transactions (report exports) go through the GUC-validating
`append_audit_event` SECURITY DEFINER function, since the viewer
role deliberately holds no direct audit_log INSERT privilege. Writes (generate report,
create schedule/disable, remediation create/transition/comment/assign,
assignees list): **write-any** = `data.write` OR `provider.administer`
(operator + admin) via new `authz.RequireAny`. Customer roles have
neither → 403 at the API, and SELECT-only DB role behind it. No
endpoint trusts browser-supplied tenant IDs: scope always from
verified claims via tenanttx.

## 6. API/BFF summary

New routes use `{id}` cluster pattern consistently. BFF: add `reports`
to module names; allow POST creates (reports, report-schedules, disable,
remediation, transitions/comments/assign — UUID-shaped subpaths);
forward an explicit query allowlist (status, priority,
assignee_user_id, overdue, due_before, limit, format); forward
Content-Disposition on responses. Strict decoding everywhere
(DisallowUnknownFields), bounded bodies, consistent error envelope.

## 7. Dashboard plan

- AppShell nav: Security planned flag removed (stale); "Reports &
  remediation" split into **Reports** (`/reports`) and **Remediation**
  (`/remediation`), both live.
- `/reports`: cluster picker, Generate (title + optional idempotency
  key shown honestly), history table, detail panel rendering the four
  sections with stale/unavailable notices, HTML/CSV export actions,
  schedules section (create/disable/list) gated to write-capable users.
- `/remediation`: dedicated page (supersedes the generic table):
  filters (status/severity/assignee/overdue), create form
  (manual or from a chosen finding), detail panel with transition
  buttons (only legal next states), assign control (write roles),
  comments, due date, full event history.
- Cluster workspace: Reports tab (list + generate + export links) and
  real remediation tab content replacing the planned notice.
- Honest states everywhere: loading skeletons, per-section errors,
  permission-denied notice for write controls, stale badges.

## 8. Testing plan

- Go unit: report builder per-module aggregation (available/no_data/
  unavailable/stale), export renderers (HTML escaping, CSV shape),
  transition map (every legal/illegal move), filter parsing,
  `hasCPUOrMemory`-style pure helpers, schedule due math.
- Go integration (PostgreSQL, CI job): report create/list/detail/export
  with tenant isolation + replay idempotency; remediation full
  lifecycle incl. invalid transitions, duplicate-transition replay,
  reopen, comments, assignment permission boundaries, source-reference
  validation, audit attribution + append-only events; RLS cross-tenant
  attacks (sibling customer, cross-provider) on every new table;
  outbox enqueue idempotency; scheduler generation via due function.
- Migrations: 000014 up/down/up in CI db job + structure list + dev
  pre-detection.
- Frontend: guards for new payloads (report summary/content,
  remediation extended fields, schedules, assignees), malformed-record
  rejection, request-builder tests; typecheck/build; auth suite.
- Full CI (12 jobs) + independent diff review before PR.

## 9. Explicit non-goals / blockers

- Email/chat delivery: no approved provider — outbox only (§4).
- Server-side PDF: print-CSS HTML is the PDF path in v1.
- Trend analytics: reports are point-in-time snapshots (KUB-23
  "trend" deferred; no fabricated history).
- Auto-remediation/kubectl: never — tracking only.
- Phase 9 production deployment/IdP: untouched.

## 10. Acceptance checklist

- [ ] Documentation drift corrected (Phase 7 merged evidence recorded).
- [ ] Migration 000014 up/down/up in CI; RLS + grants on all new tables.
- [ ] Reports: deterministic immutable generation, idempotent replay,
      list/detail, HTML+CSV export (tenant-scoped, audited).
- [ ] Schedules persisted, due-function + gated poller, idempotent
      recoverable generation.
- [ ] Remediation: create (manual + from-finding), transitions with
      history, comments, assignment, filters, audit attribution.
- [ ] Outbox enqueued in-tx; no false delivery claims.
- [ ] Dashboard: reports + remediation pages, workspace tabs, nav,
      BFF allowlist incl. query/Content-Disposition forwarding.
- [ ] Tests: Go unit + PG integration, frontend suites, CI 12/12.
- [ ] Docs + Linear (KUB-23/24/25) updated with evidence.
- [ ] No Phase 9, no IdP change, no merge without authorization.
