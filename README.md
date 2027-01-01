# KubeService Report

Production-oriented, multi-tenant Kubernetes operations & reliability SaaS for
managed Kubernetes providers: one tenant-safe place to see the health,
configuration integrity, upgrade readiness, security posture and remediation
status of every customer cluster — with read-only, least-privilege collection
and no collection of Secret contents by default.

> Status: **in development; no product module is complete**. Main contains
> the merged collector-to-PostgreSQL health pipeline, including
> cluster-scoped credentials, authenticated snapshot ingestion, scheduled
> collection, dashboard health freshness, and projected service-account
> token rotation without a pod restart (PRs #43–#44). Live Kubernetes
> verification is still pending, so Phase 4 is **not complete**. The
> production identity provider remains unselected. Phase 5
> (configuration drift) is implemented for its documented Deployment
> surface — replicas, container images, labels, and environment variable
> names (never values) — with versioned tenant-scoped baselines, real
> comparison against collector snapshots, and finding lifecycle/evidence;
> acceptance completes when that change is reviewed, CI-passing, and
> merged. Upgrade/security analysis and reporting/remediation workflows
> remain unimplemented. See
> `docs/roadmap/MASTER_IMPLEMENTATION_PLAN.md`.

## Modules (all mandatory)
1. Multi-cluster health dashboard
2. Configuration drift detection
3. Kubernetes upgrade readiness checks
4. Security and reliability checks
5. Customer health reports and remediation tracking

## Repository layout
| Path | Purpose |
|---|---|
| `app/` | Next.js + TypeScript dashboard (frontend foundation issue) |
| `services/api/` | Go REST API (backend foundation issue) |
| `services/collector/` | Go per-cluster read-only collector |
| `deploy/helm/`, `deploy/docker/` | Helm chart / Docker groundwork (KUB-7) |
| `.github/workflows/` | CI workflows (KUB-6) |
| `docs/` | Project state, research mirrors, dev docs |
| `scripts/` | Developer utilities, e.g. structure check |

## Development
Run the local foundations at zero cost (Windows 11 + Docker Desktop):

```powershell
.\scripts\dev.ps1    # PostgreSQL + Go API + AWS Emulator + Next.js :3000
.\scripts\stop.ps1   # stop everything (add -Volumes to wipe local DB data)
```

The collector is intentionally opt-in: start it with
`docker compose --profile collector up -d --build collector` only after
creating the external Kubernetes token/CA and KubeService credential files
documented in `services/collector/README.md`.

Full guide — prerequisites, health checks, emulator limitations (Cognito
V2_0 custom claims are dropped by the emulator; auth is tested with signed
test fixtures instead) and troubleshooting: `docs/local-development.md`.
Linux/macOS: `./scripts/dev.sh` / `./scripts/stop.sh`.

```bash
cp .env.example .env   # local only; never commit .env
./scripts/check-structure.sh   # scaffold/structure test (KUB-5)
```
Frontend, backend, database (PostgreSQL), Docker Compose and CI land in their
own small Linear issues (KUB-6 onward); commands are documented in
`docs/PROJECT_STATE.md` as each lands. Free/open-source tools only.

## Documentation & rules
`AGENTS.md` (agent rules) · `MASTER_AGENT_PROMPT.md` (master prompt) ·
`SECURITY.md` (security policy) · `docs/PROJECT_STATE.md` (session recovery).
Product/architecture source of truth: Notion workspace "KubeService Report".
Tracker: Linear project "KubeService Report" (KUB-*).
