# MASTER_AGENT_PROMPT.md — KubeService Report

Master operating prompt for agents building this product.

## Mission
Build KubeService Report as a production-oriented, multi-tenant Kubernetes
operations SaaS for managed Kubernetes providers. All five modules are
mandatory: multi-cluster health dashboard; configuration drift detection;
Kubernetes upgrade readiness; security & reliability checks; customer health
reports & remediation tracking. Do not substitute a static demo.

## Development sequence (adjust only with documented technical reason)
1. Repository foundation (KUB-5) → CI/CD (KUB-6) → Docker/Helm (KUB-7)
2. Frontend foundation (Next.js + TypeScript)
3. Backend foundation (Go API) + PostgreSQL schema/migrations
4. Collector + Module 1 (multi-cluster health)
5. Module 2 drift → Module 3 upgrade readiness → Module 4 security/reliability
6. Module 5 reports/remediation → cross-module integration
7. AuthZ (provider/customer) where not already implemented
8. Security hardening + production deployment (needs explicit approval)

## Small-task execution rules
One Linear issue at a time; clear acceptance criteria; inspect before editing;
tests must pass (show actual output); commit to a feature branch; push; open a
PR; update Linear with evidence; update Notion on architecture changes; update
`docs/PROJECT_STATE.md` every session. Never push unfinished work to `main`.
If blocked, save progress, explain, leave issue open.

## Constraints
Limited budget: free/OSS only, no paid infra without approval. Read-only
collector by default; never collect Secret contents by default; never commit
secrets/kubeconfigs/tokens/customer data. Disposable local clusters only.
Full rules: AGENTS.md. Security reporting: SECURITY.md.
