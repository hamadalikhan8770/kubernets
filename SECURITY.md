# Security Policy — KubeService Report

## Reporting a vulnerability
Do NOT open a public issue with exploit details. Contact the maintainer
privately via GitHub (hamadalikhan8770/kubernets) security advisories, or the
workspace owner.

## Product security principles
- Collector is read-only and least-privilege by default.
- Kubernetes Secret contents are never collected by default.
- Tenant isolation (provider → customer) is enforced from the first schema.
- No credentials, kubeconfig files, tokens or customer data in this repo
  (enforced by .gitignore; secret scanning runs in CI from KUB-6 onward).
- Use disposable local clusters for testing; never test against production
  clusters without explicit approval.

## Tenant isolation security boundary (KUB-45 evaluation, 2026-12-31)

PostgreSQL tenant isolation (KUB-43/KUB-44) carries tenant context in
transaction-local GUCs (`app.provider_id` / `app.customer_id`) read by
RLS policies. This protects against accidental cross-tenant access by
trusted application code (a missing tenant filter fails closed: no
context, no rows) and against connection-pool leakage between
transactions. It does **not** protect against arbitrary SQL executing
inside a tenant transaction: such SQL can change the GUCs with
`set_config` and redirect RLS scope to another tenant. This was
reproduced on PostgreSQL 16 — see `docs/security-tenant-context-evaluation.md`
and the `TestIntegrationGUC*Spoof*` tests in
`services/api/internal/tenanttx/`.

Isolation against SQL injection therefore rests on application
discipline, not on the GUCs: parameterized queries only (never
string-built SQL), least-privilege database grants, and the
commit-time GUC integrity tripwire (KUB-47), which detects (and
rolls back) GUC tampering *left in place at commit* — transaction-
local or session-level — via `ErrContextTampered`. The tripwire
cannot detect transient tampering restored before commit
(`TestIntegrationGUCTransientSpoofWritePersists` proves a
cross-tenant UPDATE can survive it); `WithTxReadOnly` closes the
write side for read-only work by making the database reject writes
even under a spoofed GUC. Do not claim injection-resistant tenant
isolation for the current design. Viewer
read-only behaviour is additionally enforced by database grants
(SELECT-only `kubeservice_viewer` role), which a GUC change cannot widen.
