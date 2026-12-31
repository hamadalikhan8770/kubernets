# Market Validation — Target Segment & Personas (KUB-2)

- **Notion discovery note:** https://app.notion.com/p/Market-Validation-Target-Segment-Personas-KUB-2-4470816926cc8161807cfeb98e3cfd45
- **Notion root index:** KubeService Report → “Discovery & validation” (updated 2026-12-31)
- **Linear:** KUB-2 https://linear.app/kubernets/issue/KUB-2/validate-target-customer-segment-and-personas
- **Status:** Desk research complete (4 batches, 2026-12-31). **2–3 real conversations NOT yet done** — interview plan in Notion §6. Final pricing/gate sign-off owned by KUB-3.

## Segment
Primary buyers: managed Kubernetes providers / MSPs with per-customer SLA duties (beta cut: ≥10 customer clusters). Secondary: internal platform/SRE teams at 10+ clusters. Excluded v1: single-cluster startups, teams needing cluster mutation (product is read-only).

## Personas
- **Provider Operator** — daily health/drift/upgrade monitoring across customer clusters.
- **Customer Viewer/Owner** — consumes own-tenant reports + remediation status only.
- **Provider Admin / Security Reviewer** — approves read-only collector, OIDC roles, DPA; holds veto.

## Pricing hypothesis (to confirm in KUB-3)
Per-provider tier by connected customer-clusters (Starter ≤10 / Growth ≤50 / Pro ≤200), not per-node/per-core. Customer-viewer seats included.

## Gate
**CONDITIONAL GO** — pending §6 interviews + user sign-off. No-go triggers documented in Notion §5.

## Sources (desk research)
- CNCF Annual Cloud Native Survey 2025 (82% production use) and 2024 survey.
- Fairwinds Insights / Managed Kubernetes pricing; Komodor node-based pricing; SUSE Rancher Prime 2025 per-CPU repricing reports.
- Hyperscaler control-plane fees (~$0.10/cluster/hr standard, $0.60 extended) as budget anchor.
- Analyst TAM figures used directionally only (scopes conflict).

Full evidence, competitor notes, interview script/pass-bar and sign-off checklist: see Notion page above.

## Update 2026-12-31 — product decision
User approved START DEVELOPMENT. Interviews WAIVED (not completed validation).
Pricing provisional, does not block development. See docs/PROJECT_STATE.md.
