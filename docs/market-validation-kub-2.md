# Market Validation — Target Segment & Personas (KUB-2)

- **Notion discovery note:** https://app.notion.com/p/Market-Validation-Target-Segment-Personas-KUB-2-4470816926cc8161807cfeb98e3cfd45
- **Notion root index:** KubeService Report → “Discovery & validation” + “Project status”
- **Linear:** KUB-2 https://linear.app/kubernets/issue/KUB-2/validate-target-customer-segment-and-personas
- **Status:** Desk research complete (4 batches, 2026-12-31). **Engineering approved by the user (2026-12-31). Customer interviews WAIVED by the user — not completed, and this document is NOT completed customer validation. Pricing remains provisional and does not block development** (final pricing owned by KUB-3). Live status: `docs/PROJECT_STATE.md`.

## Segment
Primary buyers: managed Kubernetes providers / MSPs with per-customer SLA duties (beta cut: ≥10 customer clusters). Secondary: internal platform/SRE teams at 10+ clusters. Excluded v1: single-cluster startups, teams needing cluster mutation (product is read-only).

## Personas
- **Provider Operator** — daily health/drift/upgrade monitoring across customer clusters.
- **Customer Viewer/Owner** — consumes own-tenant reports + remediation status only.
- **Provider Admin / Security Reviewer** — approves read-only collector, OIDC roles, DPA; holds veto.

## Pricing hypothesis (PROVISIONAL — to confirm in KUB-3)
Per-provider tier by connected customer-clusters (Starter ≤10 / Growth ≤50 / Pro ≤200), not per-node/per-core. Customer-viewer seats included. Provisional only; must not block development.

## Decision (supersedes earlier gate wording in Notion §5–§6)
**START DEVELOPMENT — approved by user, 2026-12-31.** The earlier conditional-go/interview-gate wording is superseded: interviews were waived by explicit product decision, desk research was judged sufficient to begin engineering, and no customer validation is claimed.

## Sources (desk research)
- CNCF Annual Cloud Native Survey 2025 (82% production use) and 2024 survey.
- Fairwinds Insights / Managed Kubernetes pricing; Komodor node-based pricing; SUSE Rancher Prime 2025 per-CPU repricing reports.
- Hyperscaler control-plane fees (~$0.10/cluster/hr standard, $0.60 extended) as budget anchor.
- Analyst TAM figures used directionally only (scopes conflict).

## Limitations
Desk research only. No customer conversations held; no pricing tested with buyers; market-size estimates vary by definition.

Full evidence and competitor notes: see Notion page above (read §8 for the current decision; §5–§6 are superseded as noted here).
