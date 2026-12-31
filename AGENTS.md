# AGENTS.md — KubeService Report

Instructions for any human or AI agent working in this repository.

## Product
Multi-tenant Kubernetes operations & reliability SaaS for managed Kubernetes
providers. Five mandatory modules: (1) multi-cluster health, (2) configuration
drift, (3) upgrade readiness, (4) security & reliability checks,
(5) customer reports & remediation tracking. See README.md and Notion
"KubeService Report" workspace (PRD/architecture source).

## Hard rules
- Work on ONE small Linear issue (KUB-*) at a time. Inspect existing code first.
- Implement only that issue's scope. Run relevant tests; fix and rerun.
- Feature branch + pull request. Never push unfinished work to `main`.
- Never mark a task complete just because code was written.
- Update Linear with real evidence, `docs/PROJECT_STATE.md`, and Notion when
  architecture/decisions change.
- Keep GitHub, Linear and Notion consistent.

## Security & cost
- Free/open-source tools only. No paid services without explicit user approval.
- Collector is read-only by default. Never collect Secret contents by default.
- Never commit credentials, kubeconfig files, tokens or customer data.
- Never access production clusters without explicit approval. Use disposable
  local clusters (kind/k3s) for testing.

## Decisions on record
- 2026-12-31: user approved START DEVELOPMENT on desk research; customer
  interviews WAIVED (not completed validation). Pricing is provisional and
  must not block development (see KUB-2/KUB-3).
