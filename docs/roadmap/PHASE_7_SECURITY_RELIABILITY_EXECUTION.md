# Phase 7 — Module 4: Security and Reliability Checks — Execution Specification

Status: audit complete; implementation in progress on the Phase 7 feature
branch (session branch fast-forwarded to `36280ca`, the merged Phase 3
dashboard commit on `main`). No backend APIs change shape incompatibly;
authentication, tenant isolation, RLS, and collector restrictions are
preserved. No Phase 8/9 work. No production deployment or IdP decision.

## 1. Audit findings (verified in source)

### What the collector captures today
`services/collector/contract/snapshot.go` (shared by collector and API):
nodes (name, ready, kubelet version), pods (namespace, name, phase, ready,
reason), deployments (counts, labels, container name/image/env **names**),
events, API server version. **No pod security metadata exists**: no
securityContext, probes, resources, host namespaces, capabilities, images
for pods, or service-account data. The kube client decodes only selected
fields from the pods list response (anonymous structs), deliberately never
decoding env values.

### Permissions today (unchanged by this phase)
Helm ClusterRole (`deploy/helm/kubeservice-collector`): get `/version`;
get/list nodes, namespaces, pods, events, deployments. **Phase 7 adds zero
new Kubernetes permissions**: every v1 check below reads fields from the
already-permitted pods list response. Checks needing RBAC objects
(Roles/Bindings) or NetworkPolicies would require new permissions and are
explicitly deferred (§6) rather than smuggled in.

### Persistence today
`security_findings` (migration 000009): id, provider/customer/cluster,
detected_at, category, severity (info/low/medium/high/critical), title,
details jsonb, resolved_at. Forced RLS + tenant policy already in place;
no engine writes rows (verified: no INSERT in production code). The read
endpoint exists (`GET /api/v1/clusters/{id}/security`, `reports.read`,
`modules.SecurityHandler` returning `{security:[Finding]}`).

### Engine patterns to mirror
Drift (Phase 5) is the lifecycle precedent: migration 000011 added
`finding_key` (unique per cluster), `status`, `last_seen_at`,
`reopen_count` with backfill; `drift.EvaluateSnapshot` runs inside the
ingest transaction (after `drift.LockCluster`, only when the inserted
snapshot is latest), upserts with reopen counting, and resolves absent
keys. Upgrade (Phase 6) is the catalogue precedent: versioned embedded
catalogue (`2026-12-31.1`) whose version is stamped on results. Ingest
(`services/api/internal/collector/handler.go`) strict-decodes the shared
contract (unknown fields rejected), validates, re-marshals normalized,
and runs engines in the same transaction; duplicates are idempotent
no-ops, so engine work happens exactly once per new latest snapshot.

### Frontend today
`/security` module page and the cluster workspace Security tab render
stored findings (title/category/severity/detected/resolved) with honest
"planned engine" framing and deep runtime validation from PR #58
(`isSecurityFinding` guard). Phase 7 replaces the planned framing with
real findings (resource, explanation, evidence, status, freshness).

## 2. Collection extension (additive, schema v1)

Precedent: `server_version` was added additively within schema version 1.
Phase 7 follows the same pattern — old collectors keep working against the
new API (security fields absent), new collectors require the new API first
(unknown-field rejection), documented in the collector README.

Contract additions (`services/collector/contract/snapshot.go`):

- `Snapshot.SecurityMetadata bool` (`security_metadata,omitempty`):
  capability marker set by collectors that extract pod security metadata.
  The engine evaluates **only** snapshots carrying it; absence means
  "insufficient data", never "secure" and never churn (no create/resolve).
- `Pod.ServiceAccount string` (`service_account,omitempty`): pod spec
  serviceAccountName (metadata only).
- `Pod.Security *PodSecurity` (`security,omitempty`): nil for collectors
  without extraction (per-pod unevaluable); non-nil (possibly `{}`) when
  extracted. Capability marker true ⇒ every pod carries it (enforced by
  `Validate()`).
  - Pod level: `host_network`, `host_pid`, `host_ipc` (bools, always
    serialized when present), `automount_sa_token`, `run_as_user`,
    `run_as_group`, `run_as_non_root` (pointer-or-absent, mirroring the
    Kubernetes API's unset semantics).
  - Per regular container (`PodContainerSecurity`, init/ephemeral excluded
    in v1 — limitation): `name`, `image`, pointer fields `privileged`,
    `run_as_user`, `run_as_group`, `run_as_non_root`,
    `allow_privilege_escalation`, `read_only_root_filesystem`;
    `capabilities_add` (names only); probe presence booleans
    (`has_readiness_probe`, `has_liveness_probe`, `has_startup_probe`);
    resource presence booleans (`has_requests`, `has_limits` — cpu/memory
    key presence only, values not collected).
- `Validate()` bounds: container count, capability count/length/dupes,
  runAs ids ≥ 0, image length (existing max), SA name ≤ 253.
- Collector extraction decodes only these named fields from the pods list
  response (same permission). Env values/valueFrom remain undecoded by
  design, as today. Collector version bumped (Helm appVersion 0.2.0 →
  0.3.0); schema version stays 1.

## 3. Check catalogue v1 (`2027-01-02.1`)

Deterministic rules over pod spec metadata. Severity uses the existing
`security_findings` CHECK domain. Evidence is recorded in `details` jsonb
(non-sensitive metadata only) together with `explanation`, `guidance`,
`check_id`, and `catalogue_version`. Finding key:
`<check_id>|Pod|<namespace>/<name>` (pod-level) or
`<check_id>|Pod|<namespace>/<name>/<container>` (container-level).

### KSR-PRIV-001 — Privileged container (critical, category `privilege`)
- Resource/fields: Pod container `securityContext.privileged`.
- Condition: `privileged == true` (explicitly set).
- Evidence: container name, `privileged: true`, effective
  allowPrivilegeEscalation state.
- Limitations: unset privileged (false by default in Kubernetes) is not
  flagged. Guidance: set `privileged: false`; prefer capabilities drops.

### KSR-HOST-001 — Host namespaces requested (high, `host-access`)
- Fields: pod spec `hostNetwork`/`hostPID`/`hostIPC`.
- Condition: any true. Evidence: which flags are true.
- Limitations: some legitimate system workloads (CNI, node agents) need
  these; guidance says restrict to dedicated system namespaces/workloads
  and document justification. One finding per pod listing all true flags.

### KSR-CAP-001 — Dangerous Linux capabilities added (high, `capabilities`)
- Fields: container `capabilities.add` ∩ {ALL, SYS_ADMIN, NET_ADMIN,
  SYS_PTRACE, SYS_MODULE, BPF}.
- Evidence: dangerous additions found (normalized uppercase).
- Limitations: capability semantics vary by runtime; `SYS_PTRACE` also
  needed by legitimate debuggers. Guidance: drop ALL, add back only the
  minimum.

### KSR-ROOT-001 — No explicit non-root user constraint (medium, `identity`)
- Fields: effective `runAsNonRoot` (container ?? pod) and `runAsUser`
  (container ?? pod).
- Condition: effective runAsNonRoot is not `true` AND NOT (effective
  runAsUser set and != 0).
- Evidence: effective values with their source level.
- False positives: the image's own USER (invisible via the API) may
  already be non-root; the finding therefore says "not explicitly
  constrained in the pod spec", never "runs as root". Guidance: set
  pod/container `runAsNonRoot: true` and an explicit nonzero `runAsUser`.

### KSR-ESC-001 — Privilege escalation not explicitly disallowed (medium, `privilege`)
- Fields: container `allowPrivilegeEscalation` (unset defaults vary:
  true unless the runtime restricts it).
- Condition: effective value is not explicitly `false`.
- Evidence: effective value (unset/true). Limitation: privileged
  containers always allow escalation regardless; KSR-PRIV-001 covers the
  root cause. Guidance: set `allowPrivilegeEscalation: false`.

### KSR-SA-001 — Service-account token automount not explicitly disabled (low, `service-account`)
- Fields: pod `automountServiceAccountToken`, `serviceAccountName`.
- Condition: value is not explicitly `false` (unset follows cluster/pod
  defaults, commonly automounted).
- False positives: workloads that legitimately call the Kubernetes API.
  Guidance: set `automountServiceAccountToken: false` unless the workload
  needs API access; use least-privilege RBAC for its service account.
  (RBAC-object analysis itself is deferred, §6.)

### KSR-IMG-001 — Container image not pinned (low, `supply-chain`)
- Fields: container `image`.
- Condition: no digest (`@sha256:...`) and (no tag after the last `/`, or
  tag `latest`). Registry ports (`host:5000/img`) are not mistaken for tags.
- Evidence: the image reference. Limitation: mutable tags can still be
  repointed; guidance recommends digest pinning.

### KSR-PROBE-001 — Missing readiness probe (medium, `probes`)
- Condition: container has no `readinessProbe`. Evidence: container name.
  Guidance: add a readiness probe so unready pods leave the endpoints.

### KSR-PROBE-002 — Missing liveness probe (low, `probes`)
- Condition: container has no `livenessProbe` (a startup probe alone does
  not restart wedged processes; its presence is recorded as evidence).
  Guidance: add liveness (and keep startup separate if slow-starting).

### KSR-RES-001 — Missing resource requests or limits (low, `resources`)
- Condition: container lacks a `cpu` or `memory` key in requests and/or
  limits. Other resource keys (e.g. `ephemeral-storage`) do not count;
  quantities are never decoded or stored.
- Evidence: which of requests/limits are missing. Limitation: presence
  only — adequacy of values is not judged in v1. Guidance: set requests
  for scheduling and limits for noisy-neighbor protection.

### KSR-ROFS-001 — Writable root filesystem not prevented (info, `filesystem`)
- Condition: `readOnlyRootFilesystem` is not explicitly `true`.
- Evidence: effective value. Limitation: many images legitimately write
  to the rootfs; guidance suggests `emptyDir`/tmpfs mounts for scratch
  paths. Info severity keeps signal honest.

Explicitly **not** in v1: seccomp/AppArmor profile checks (collected
nowhere yet; profile types need their own semantics review), pod
`securityContext.windowsOptions`, init/ephemeral containers, deployment
template specs for scaled-to-zero workloads, RBAC objects, NetworkPolicies,
ServiceAccounts as objects, Node conditions beyond Ready (already the
health status), and any vulnerability/CVE data (no external feeds).

## 4. Engine, persistence, API

- New package `services/api/internal/security`: `catalogue.go` (versioned
  check definitions: ID, category, title, severity, explanation,
  guidance) and `engine.go` (pure `Evaluate(snapshot) []Finding` +
  transactional `EvaluateSnapshot` mirroring drift's evaluator).
- Evaluation runs only for snapshots with `SecurityMetadata`; produces a
  deterministic, key-sorted finding set with evidence. Timestamps use
  `snapshot.CollectedAt`. Empty result ≠ pass in UI copy (§5).
- Migration `000013_security_findings_lifecycle` mirrors 000011:
  add `finding_key` (backfilled `legacy/<id>`, then NOT NULL),
  `check_id`, `resource_kind`, `resource_namespace`, `resource_name`
  (NOT NULL DEFAULT ''), `status` (open/resolved, backfilled from
  `resolved_at`), `last_seen_at` (NOT NULL, backfilled `detected_at`),
  `reopen_count`; unique index `(cluster_id, finding_key)`. Down drops
  exactly those additions. CI migration job + `check-structure.sh`
  updated to include 000013 (up → down → up).
- Persistence: upsert on `(cluster_id, finding_key)` refreshing
  severity/title/category/details, reopening (reopen_count++) when
  previously resolved, preserving `detected_at`; resolve absent keys for
  `resource_kind='Pod'` in that cluster only when the snapshot was
  security-capable.
- API: `modules.Finding` gains additive fields `check_id`,
  `resource_kind`, `resource_namespace`, `resource_name`, `status`,
  `last_seen_at`, `reopen_count`; details carry explanation/guidance/
  evidence/catalogue_version. Route/authorization unchanged
  (`reports.read` + tenant RLS). Frontend `isSecurityFinding` guard
  extended to the new contract.

## 5. Dashboard

Security page (`/security`) and cluster Security tab lose the "planned"
framing and show real findings: title, check ID, category, severity,
affected pod (namespace/name/container), explanation, evidence rows,
status (open/resolved), detected/last-seen, and freshness from the
latest health snapshot (collected-at + stale badge). Honest states:
loading skeleton; error alert per section; empty-with-capable-collector
("no findings in the latest evaluation — not a security pass");
empty-with-incapable-collector ("collector does not report pod security
metadata yet — absence of findings is not a result"). Navigation,
styling, auth unchanged.

## 6. Explicit exclusions (documented, not silently skipped)

- RBAC object checks (excessive Roles/Bindings): would need new
  `get/list` on rbac.authorization.k8s.io — deferred pending a reviewed
  permission proposal; the SA-token check above covers the pod-side half.
- NetworkPolicy coverage: would need `list networkpolicies` — deferred
  for the same reason; absence of policies is also not per-se a finding
  (default-deny posture varies).
- Init/ephemeral containers, deployment-template-only workloads,
  seccomp/AppArmor, Windows options, image vulnerability scanning: out
  of v1 scope (see §3 limitations).
- Phase 8 remediation workflow: findings are read-only here; no
  remediation items are created by this engine.

## 7. Testing plan

- Go unit: every check positive/negative (engine table tests);
  contract `Validate()` bounds for new fields; collector extraction
  fixtures (fake API) incl. env-value exclusion proof (values never
  decoded — existing pattern extended); malformed snapshot rejection.
- Go integration (PostgreSQL, CI job): lifecycle dedupe/resolve/reopen,
  tenant isolation (provider/customer scoping), incapable-snapshot skip.
- Migrations: CI db job applies 000013 up → down → up + tenant-isolation
  SQL; `check-structure.sh` updated.
- Frontend: extended `test:dashboard` (security guard new fields,
  nested pod security payloads in health inventory, malformed records
  rejected, valid empties), `test:auth`, `typecheck`, production build.
- CI: full 12-job suite incl. Phase 4 live Kind e2e (real collector →
  real API → validators) and Helm lint (RBAC unchanged — asserted by
  keeping the chart diff empty except appVersion).

## 8. Acceptance checklist

- [x] Catalogue v1 documented with stable IDs, severities, evidence,
      limitations, guidance (this file, §3).
- [x] Collector extracts only named non-sensitive pod security metadata;
      zero new RBAC permissions (Helm diff is the appVersion bump only);
      env values/secrets never decoded (extraction test proves values
      present in the API response never reach the snapshot).
- [x] Contract validation bounds new fields; incapable snapshots skipped
      (marker/payload consistency enforced in `Validate()`).
- [x] Engine deterministic; lifecycle dedupe/resolve/reopen; stale-safe
      (resolution requires a capable snapshot; timestamps are the
      snapshot collection times).
- [x] Migration 000013 up/down/up verified in CI db job (PR run
      `53352287345`, "DB migrations + tenant isolation" PASS).
- [x] API additive fields; authz/RLS unchanged (`reports.read` + forced
      RLS, as before).
- [x] Dashboard shows real findings with honest empty/error/stale states;
      "planned" framing removed only where the engine now backs it
      (remediation remains planned/Phase 8).
- [x] Tests: Go unit+integration, frontend suites, build, CI 12/12.
      Local evidence (this sandbox has no Go/Docker): `npm run
      typecheck` PASS; `test:dashboard` PASS (incl. new security guard,
      pod-security inventory and details-parser cases); `test:auth`
      PASS; `next build` PASS (12 routes). CI run `53352287345` on PR
      #59: **12/12 PASS** — structure, PowerShell, gitleaks, npm audit,
      govulncheck, gofmt (via a temporary branch-scoped autofix whose
      formatting was adopted file-by-file, vendor excluded, then
      removed), Docker, Helm, DB migrations + tenant isolation,
      Go integration (PostgreSQL lifecycle + tenant scope), Keycloak
      smoke, OIDC e2e, and the Phase 4 live Kind e2e (real collector
      → API → engine path). Three defects were found and fixed during
      the run cycle: an inverted SA-automount condition, a wrong
      deployments path in the extraction test, and the Kind harness
      collector-version coupling after the chart appVersion bump;
      plus a microsecond-rounding flake in the integration fixture,
      fixed by truncating fixture timestamps before ingest.
- [x] Docs: PROJECT_STATE, master plan, collector/API READMEs updated;
      Linear KUB-20 updated with evidence (KUB-22 dashboard view follows
      the same evidence trail).
- [x] No Phase 8/9 work, no production deployment, no IdP change,
      no merge without explicit authorization.
