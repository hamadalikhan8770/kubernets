# Phase 4 — Collector Persistence and Scheduling: Execution Specification

Status: IMPLEMENTATION MERGED (PR #43; token rotation fix PR #44); SOFTWARE VALIDATION PASSED; LIVE DISPOSABLE-CLUSTER VERIFICATION COMPLETE (PR #56, CI job `Phase 4 live Kind e2e`, run 53216623152 — ephemeral CI runner only; not production-deployed)
Baseline: original repository main at `defa9b625c605ef53290f7129883abac5a3b98fc` (PR #42 merged)
Implementation delivery: historical branch `phase-4/collector-persistence`, PR #43
Scope: deliver one secure, end-to-end vertical slice from a read-only Kubernetes collector to tenant-scoped PostgreSQL health snapshots and the existing dashboard.

An earlier audit found the local Kubernetes context set to `kind-aegis-test`,
but no workload was deployed because authorization was not confirmed. That
historical context is not evidence of the current kubeconfig state. Do not
deploy to it. It was never used for this verification either.

Live verification completed in PR #56 via the `Phase 4 live Kind e2e` CI job
(run 53216623152) running `scripts/tests/phase4-kind-e2e.mjs` on an ephemeral
GitHub Ubuntu runner: a fresh disposable Kind cluster (dedicated kubeconfig
under `.local/phase4/`, global context untouched) with the existing Helm
chart's least-privilege RBAC verified by `kubectl auth can-i` plus live
`/version`/403 HTTP checks; the real collector delivered snapshots both from
an in-cluster Helm pod (HTTPS with a throwaway local CA via a local TLS
proxy container) and from a host binary (immediate + scheduled runs) to the
Go ingestion API; PostgreSQL persistence, server-derived status, 204/409
idempotency, credential negatives, and forced-RLS checks as the restricted
`kubeservice_app` role passed; the provider_admin dashboard showed the real
cluster/version/fresh snapshot through the frontend BFF; the test credential
was revoked (rejected afterwards) and all run-created resources were removed.
Scope limit: this evidence is from a CI runner. The same harness has not yet
been run on a Windows Docker Desktop machine; that remains a local
reproduction step (see `docs/local-development.md` §12), not completed
evidence. Phase 4 is not production-deployed.

This document records the Phase 4 engineering contract and implementation
scope. See the master roadmap for current phase progression and evidence.

## Product outcome

A configured collector reads only the approved Kubernetes resources, periodically creates a bounded health snapshot, authenticates to the KubeService API using a dedicated cluster-scoped machine credential, and submits the snapshot. The API derives provider/customer/cluster identity exclusively from the verified credential, persists the snapshot using the restricted application DB role and forced RLS, and makes the latest snapshot visible through the existing health endpoint/UI.

No Secret API calls, Kubernetes writes, arbitrary customer IDs, or human-user token reuse are allowed.

## Phase 4 boundaries

In scope:
- Dedicated collector machine identity and credential lifecycle.
- Secure snapshot-ingestion API.
- Tenant-scoped, idempotent snapshot persistence.
- Collector scheduling, cancellation, bounded retries, and safe logging.
- Least-privilege Kubernetes RBAC for the exact GET/LIST resources collected.
- Health status derived from real collected evidence.
- Integration tests, local test fixtures, docs, Compose/Helm config, CI checks.

Out of scope:
- Configuration-drift algorithm (Phase 5).
- Upgrade-readiness analysis (Phase 6).
- Security/reliability rule catalogue (Phase 7).
- Reports/remediation workflows (Phase 8).
- Production cloud deployment or paid services.
- Selection of the human OIDC provider (owner decision remains pending).

## Required design and security rules

1. Do not reuse OIDC human-user access/ID tokens as collector credentials.
2. Do not trust provider_id, customer_id, cluster_id, role, or tenant scope from a collector request body, query string, header other than the dedicated credential, or URL path.
3. Use a random, high-entropy, cluster-scoped machine credential. Store only a one-way digest/hash in PostgreSQL; show the raw credential once at creation. Support expiry and immediate revocation. Use constant-time comparison where comparison occurs in application code.
4. Prefer a token format with a non-secret lookup identifier plus a high-entropy secret, so verification does not require a full table scan. Ensure token lookup cannot expose credential digests to normal application handlers.
5. The API must derive provider/customer/cluster scope from the verified credential record and the existing cluster relationship in PostgreSQL. The cluster must be active and mapped to exactly one provider/customer.
6. Use a dedicated collector-auth route/middleware, separate from the human OIDC middleware. The collector route accepts only the documented POST method and rejects all other methods.
7. Persist with the existing restricted `kubeservice_app` database identity, parameterized SQL, explicit transaction boundaries, and the same tenant/RLS safeguards used elsewhere. Never use the database administrator role for application requests.
8. Make ingestion idempotent using a collector-generated UUID per snapshot and a database uniqueness constraint scoped to the cluster. A retried delivery must not create duplicate snapshots.
9. Bound request body size, number of nodes/pods/deployments/events, string lengths, and JSON payload size. Reject malformed timestamps, invalid IDs, unexpected fields where practical, and unsupported schema versions with generic safe errors.
10. Compute health status on the server from collected evidence. Never trust a submitted status value as the source of truth. Store collection timestamp and collector/schema version.
11. Use TLS for Kubernetes API and collector-to-service connections except explicitly local test endpoints. Never add InsecureSkipVerify. Do not log tokens, Authorization headers, raw environment secrets, or full sensitive payloads.
12. Collector must use only GET requests to nodes, namespaces, pods, deployments, and events. Never collect Secret objects or Secret contents. No Kubernetes mutation verbs.
13. Collector runtime must handle SIGINT/SIGTERM, have bounded network timeouts, use an immediate first collection then configurable periodic interval, avoid overlapping runs, and use bounded exponential backoff for retryable delivery failures.
14. Never store the raw collector token in a Helm values file, ConfigMap, Git, image layer, or Compose file. Helm should reference an externally created Kubernetes Secret by name/key. Document safe local-only setup.
15. Do not weaken existing JWT verification, role authorization, tenant transaction checks, branch protection, required CI checks, or secret scanning to make tests pass.

## Implementation sequence

### A. Audit and contracts
- Re-read the current main implementation and all architecture/DB/RLS/collector/Helm docs.
- Confirm current schema and the exact existing migration conventions.
- Define the collector snapshot JSON contract with explicit schema_version, collection_id, collected_at, collector_version, nodes, pods, deployments, and events.
- Decide and document credential storage, verification and revocation design before implementing.
- Confirm cluster lifecycle/status semantics; do not invent them if the schema lacks them.

### B. Credential lifecycle
- Add a migration for cluster-scoped collector credentials, expiry, revocation, tenant relationships, indexes and minimal necessary grants/RLS.
- Provide a safe way for an authorized provider administrator to create/revoke credentials. Use existing `provider.administer` authorization and tenant transaction mechanisms; only authorize an action after the cluster is proven to belong to the caller's provider/customer scope.
- Show a newly generated secret once. Never return it from list/read endpoints.
- Add tests for creation, one-time reveal, expiry, revocation, wrong cluster scope, wrong tenant, and unauthorized role.

### C. Ingestion API and persistence
- Add a dedicated collector POST endpoint outside the human OIDC route flow.
- Verify credential then derive tenant/cluster identity from the database.
- Validate and bound snapshot data before persistence.
- Insert an idempotent row into `cluster_health_snapshots`, with correct RLS tenant context.
- Add API integration tests against PostgreSQL 16 using actual non-superuser app role, including cross-tenant, revoked, expired, duplicate, malformed, oversize and unauthorized cases.
- Keep all failures fail-closed and return no credential/tenant internals.

### D. Collector runtime
- Extend the existing Kubernetes collector to submit snapshots to the ingestion endpoint.
- Add explicit configuration for ingestion URL, cluster credential, collection interval, timeouts and bounded retries.
- Preserve custom CA support and HTTPS enforcement.
- Run immediately once, then on a configurable schedule; stop cleanly on signals.
- Add tests for successful submit, API rejection, retry/backoff cancellation, timeouts, oversized responses and no token leakage.
- Keep Kubernetes collection strictly GET-only.

### E. Health API and UI
- Update health query to return latest real snapshot's status, collected_at, schema/version details and summary.
- Show stale/no-data states distinctly; do not report healthy when no current snapshot exists.
- Add tests for latest ordering, staleness behavior and tenant visibility.
- Update dashboard labels and timestamps to reflect real collection freshness.

### F. Kubernetes permissions, packaging and docs
- Add a dedicated least-privilege ClusterRole/ClusterRoleBinding (or documented namespace-scoped roles where feasible) for exactly the required resources and get/list verbs.
- Ensure no permissions for secrets, configmaps unless explicitly justified, writes, exec, logs, or wildcard resources.
- Update Helm chart to reference an existing Kubernetes Secret for the machine credential, never embed the token in Helm values/release history.
- Update Compose/local-development instructions with safe local credential provisioning; do not make local emulator tokens bypass auth.
- Update collector README, API README, database README, security docs, roadmap and project state.

### G. CI and release
- Add required automated tests to existing CI without renaming/removing current required contexts.
- Run Go tests, race tests, vet, govulncheck, DB migration apply/rollback/reapply, tenant isolation, frontend tests/build, Docker build, Helm lint/template, shell/PowerShell checks and secret scan.
- Independently review all changed code and inspect logs before opening PR.
- Update the master roadmap only with verified evidence.
- Open a draft PR from this branch/fork to `hamadalikhan8770/kubernets:main` only after local validation is complete; get maintainer approval for fork workflows; promote to ready only after CI and review.
- Do not merge automatically.

## Acceptance criteria

Phase 4 is COMPLETE only when all of these are true:

- A provider administrator can safely issue and revoke a cluster-scoped collector credential.
- Raw credential is visible only once and only its digest is stored.
- A collector can perform read-only Kubernetes collection and submit periodic snapshots over TLS.
- API verifies the machine credential independently of human OIDC and derives all tenant scope server-side.
- Data is persisted through the restricted application role with tenant/RLS enforcement.
- Retried snapshot delivery is idempotent.
- The health endpoint/dashboard shows latest real status and freshness; no data is not shown as healthy.
- Security tests prove there are no Secret reads, Kubernetes writes, token leaks, or cross-tenant writes/reads.
- PostgreSQL 16 integration, unit/race, Go vet/vulnerability, Docker, Helm, frontend, structure and secret checks pass.
- Local setup and operational troubleshooting are documented and the master roadmap reflects evidence.
- Real disposable-cluster verification is performed where a local Kubernetes cluster is available; otherwise mark it NEEDS VERIFICATION, not COMPLETE. **Satisfied in CI (PR #56, run 53216623152)** with the scope limits recorded at the top of this document; a Windows Docker Desktop run of the same harness remains outstanding local reproduction, not evidence.

## Required agent final report

Include exact files changed, migration numbers, endpoints, credential format and lifecycle, RBAC resources/verbs, tests and results, CI run/PR links, latest commit, known limitations and a truthful phase status. Do not claim the full SaaS or production deployment is complete.
