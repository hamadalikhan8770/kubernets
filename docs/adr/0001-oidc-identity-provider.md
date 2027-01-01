# ADR-0001: OIDC identity provider for real login (Phase 2 readiness)

- **Status:** Proposed — awaiting owner approval. No implementation
  has started; no code was changed by this record.
- **Date:** 2027-01-01
- **Linear:** KUB-50 (Backlog, unassigned, parent KUB-9)
- **Builds on:** KUB-41 (JWT verification), KUB-40 (middleware),
  KUB-42 (RBAC), KUB-43/44/47 (tenanttx), KUB-49 Phase 1
  (`GET /api/v1/clusters`), checkpoint `docs/checkpoints/2027-01-01.md`

## Summary in plain language

The API can already verify professionally-issued login tokens — it
just has no login provider connected, and no login screens. This
record recommends connecting **Clerk** (a managed identity service):
users log in on Clerk's hosted screens, the frontend receives a
short-lived token, and our existing API code verifies it unchanged.
The token must also carry three tenant facts our API already
requires (`provider_id`, `role`, and for viewers `customer_id`);
Clerk can stamp those from backend-controlled metadata at token
issuance. Cost: free up to 50,000 retained users, then about
$20/mo. Approval of this record (and creation of accounts/tenants
with real credentials, done by the owner outside git) is the gate
before any implementation begins.

## 1. Current state (audit, 2027-01-01)

| Component | State | Evidence |
|---|---|---|
| JWT verification (`internal/auth`) | Done, provider-agnostic | OIDC/JWKS; RS256/ES256 allowlist; iss/aud/sub/exp/nbf/iat checks; JWKS cache + rotation cooldown. Env: `OIDC_ISSUER`, `OIDC_AUDIENCE` required; `OIDC_JWKS_URL`, `OIDC_ALLOWED_ALGS`, `OIDC_CLOCK_SKEW` optional |
| Bearer middleware (KUB-40) | Done | Bearer header only; exactly one `Authorization` value; generic 401 |
| RBAC (KUB-42) | Done | `authz.Require(permission)`; all known roles hold `reports.read` |
| DB pool + clusters route (KUB-49) | Done | Fail-closed 503 without `DATABASE_URL`; tenant-scoped read-only listing |
| Tenant context (tenanttx) | Done | Claims → GUCs + DB `users`-row membership check per transaction (fail-closed) |
| Frontend (`app/`) | Empty scaffold | `.gitkeep` dirs + README only; **no `package.json`**; no login UI |
| Identity provider tenant | **Does not exist** | `.env.example` carries placeholder `https://issuer.example.com/` |

### Token contract the API already requires

| Claim | Required by | Notes |
|---|---|---|
| `iss`, `aud`, `sub`, `exp` (+ `iat`/`nbf` if present) | Verifier | Standard OIDC; `aud` must equal configured audience |
| `provider_id` (UUID) | `tenanttx.tenantFromClaims` | Always required; non-UUID → fail closed |
| `role` | tenanttx + authz | `provider_admin` / `provider_operator` (provider-wide) or `customer_viewer` |
| `customer_id` (UUID) | tenanttx (viewers) | Required for `customer_viewer`; ignored for provider roles |
| DB `users` row matching (`provider_id`, `sub`=subject, role, viewer customer) | tenanttx membership check | Missing/mismatched → fail closed (generic 500 at HTTP layer) |

`sub` is an opaque string to our code, so any IdP subject format
works. Signature/JWKS handling is standard OIDC discovery — **no
verifier change is expected for any mainstream IdP**.

## 2. Gaps between today and a real login

- **G1 — No IdP tenant:** issuer, audience, and JWKS URL values do
  not exist yet; `OIDC_*` is unconfigured in every real environment.
- **G2 — Custom-claims minting:** the IdP must inject per-user
  `provider_id` / `role` / (`customer_id`) from backend-controlled
  metadata, kept in sync with DB `users` rows. Today such claims
  only exist in test-minted tokens.
- **G3 — Provisioning:** no path creates an IdP user + matching DB
  `users` row + metadata. Manual SQL only.
- **G4 — Login UX/client:** no frontend. Token acquisition,
  storage, refresh/expiry handling, and the authorized API call are
  all undefined.
- **G5 — Environment configuration:** real `OIDC_*` values per
  environment (secrets kept out of git; publishable client IDs are
  configuration, not secrets, but still env-managed).

Out of scope for this decision: dashboard features beyond
proof-of-login → clusters, collector work, tenant-security redesign.

## 3. Options considered (researched 2027-01-01; prices are vendor list prices at research date — re-verify before signup)

| | Clerk (recommended) | Auth0 | AWS Cognito | Keycloak (self-hosted) |
|---|---|---|---|---|
| Free tier | 50,000 monthly retained users (MRU) | 25,000 MAU | 10,000 MAU (new accounts, Lite) | Unlimited users ($0 license) |
| Paid step | Pro $20/mo billed annually ($25 monthly) beyond 50k MRU, then ~$0.02/MRU | B2C Essentials from $35/mo (500 MAU); B2B from $150/mo | Lite $0.0055/MAU past free; Essentials $0.015/MAU | Infra + ops only: ~$1,230/mo all-in for HA at scale per cited analysis; single-node dev far less |
| Custom claims (`provider_id` etc.) | JWT templates / custom session claims from `public_metadata` shortcodes — dashboard-configured, no code | Post-login Actions (`setCustomClaim`); access tokens for own API generally require namespaced claims → likely verifier change or ID-token-as-bearer workaround | Pre-token-generation Lambda trigger adds claims (must run our code in AWS) | Protocol mappers (user attributes/groups/roles) directly into tokens — clean fit |
| Dev complexity | Lowest: hosted UI + components; JWT template designed for external APIs (set `aud` + tenant claims) | Medium: Actions (Node.js) + Universal Login config | Highest of the managed three: Lambda hooks, tier/feature split (Lite/Essentials/Plus), weakest DX | Highest overall: you operate the IdP (upgrades, patching, HA, incidents) |
| Security / ops burden | Vendor-operated; MFA/passkeys/bot protection built in | Vendor-operated; mature enterprise security; 1-day log retention on Free | Vendor-operated; threat protection is a paid Plus feature | Fully yours — misconfiguration risk is ours; needs real ops discipline |
| Production path | Clear (Pro/Business); B2B Organizations available | Clear ($ scales with MAU; enterprise SSO depth) | Clear and cheapest at very large MAU | Clear if operated well; cost tracks login rate, not users |
| Lock-in / exit | Standard OIDC/JWKS — swap issuer config to migrate (claims strategy is the coupling, see §5) | Standard OIDC; Actions code is Auth0-specific | Standard OIDC; Lambda hooks are AWS-specific | None (open source, spec-compliant) |

Sources: Auth0 pricing (Free 25k MAU; Actions limits) —
https://auth0.com/pricing ; Clerk pricing (50k MRU free, custom
session tokens/JWT templates included) — https://clerk.com/pricing ;
Clerk JWT templates/custom claims — https://clerk.com/docs/guides/sessions/jwt-templates ;
Keycloak HA cost analysis — https://skycloak.io/blog/keycloak-vs-auth0-comparison-guide/ ;
Cognito tiers — https://skycloak.io/blog/keycloak-vs-cognito-comparison/ .

## 4. Decision (proposed)

**Adopt Clerk as the Phase-2 identity provider, integrated via a
JWT template for API bearer tokens:**

1. Owner creates the Clerk application/tenant (credentials outside
   git; only public client configuration enters env files).
2. A JWT template named for this API sets `aud` to the configured
   audience and stamps `provider_id`, `role`, and (viewers)
   `customer_id` from backend-only `public_metadata`, which is kept
   in sync with the DB `users` row at provisioning time (G3).
3. Frontend (future `app/`) obtains template tokens and calls
   `GET /api/v1/clusters`; the existing verifier/middleware/RBAC/
   tenanttx stack is expected to work **unchanged**.

Rationale: fastest safe path for a pre-revenue solo project —
zero auth-server operations, generous free tier (50k MRU vs Auth0
25k MAU), dashboard-configured custom claims without writing IdP
code, and a standard-OIDC exit path (change `OIDC_ISSUER`/
`OIDC_AUDIENCE`/`OIDC_JWKS_URL`) if we later self-host Keycloak.

Known trade-offs, accepted explicitly:

- **Claims staleness:** Clerk refreshes session/JWT claims on its
  own cadence (custom claims can lag metadata changes briefly).
  Impact is fail-closed here: tenanttx re-verifies the DB `users`
  row on every transaction, so a stale role/tenant claim mismatching
  the DB row is rejected rather than honored.
- **Metadata is the sync surface:** `public_metadata` must be set
  only via backend API (never user-editable profile fields), and
  provisioning must write DB row + metadata together (G3).
- **Vendor dependency:** mitigated by standard OIDC + the §5 option.

Auth0 remains a credible alternative if the owner prefers its
ecosystem/enterprise path (accepting Actions code and a possible
namespaced-claims verifier change). Keycloak remains the long-term
self-hosted option once operating identity infra is justified.

## 5. Future option (separate decision, not part of Phase 2 MVP)

Derive tenant context from the DB `users` row by `sub` (token
carries only standard claims), removing IdP custom-claims coupling
entirely. This changes the tenanttx input contract and needs its
own security review — it is **not** approved by this record and
does not block the Clerk path.

## 6. Implementation plan (only after owner approval)

1. Owner creates Clerk tenant/app; chooses domain/branding basics.
2. Configure JWT template (`aud`, tenant claims from
   `public_metadata`) + `OIDC_*` env values in the target
   environment (secrets via env only).
3. Provisioning path: documented procedure + small script/tooling
   to create IdP user + DB `users` row + metadata atomically-ish
   (single-owner admin operation; no public signup for customers
   in MVP).
4. Minimal frontend login proof: hosted/embedded login → template
   token → `GET /api/v1/clusters` rendered (no dashboard features).
5. Tests: real-PG16 integration with IdP-shaped tokens per role +
   negative cases (unknown role 403, missing claims 500-class
   fail-closed, expired token 401); full CI 8/8.
6. Docs: `services/api/README.md` auth section, `.env.example`,
   PROJECT_STATE, checkpoint-style evidence on KUB-50.

### Exact planned files (implementation phase — none created yet)

Create:
- `app/package.json` (+ lockfile) and minimal Next.js auth wiring
  under `app/` (provider component, login route, API-call helper)
- IdP JWT template configuration (external dashboard; recorded in
  docs, not code)
- Provisioning helper script (path decided at implementation time,
  e.g. `scripts/provision-user`)
- Integration test additions under
  `services/api/internal/clusters/` (IdP-shaped token fixtures)

Modify:
- `.env.example` (public client configuration placeholders only)
- `services/api/README.md` (auth/login section)
- `docs/PROJECT_STATE.md`

Expected **unchanged**: `services/api/internal/auth/` (verifier
provider-agnostic), `internal/tenanttx/`, `internal/authz/`, all
`db/migrations/`, RBAC matrix, GUC security model.

## 7. Security considerations

- No fake authentication, no JWT bypass, no shared/test tokens in
  any environment beyond existing local test fixtures.
- No credentials/secrets/tokens committed; IdP secret keys live in
  deployment env only; frontend holds only the publishable client
  key + short-lived tokens.
- Token storage in the future frontend must follow the IdP's
  recommended pattern (no tokens in `localStorage` without explicit
  review); refresh/expiry handled by the IdP client SDK.
- Tenant GUC boundary (KUB-45/47) is untouched by this decision;
  identity is still only *authentication* + claims input to the
  existing fail-closed tenanttx membership check.

## 8. Cost implications

- Development/pre-production: **$0** (Clerk Hobby free tier,
  50,000 MRU).
- Beyond free tier: Pro $20/mo billed annually (50k MRU included,
  ~$0.02/MRU overage) — i.e., auth cost stays negligible until
  well past beta scale.
- No infrastructure to operate in Phase 2 (contrast Keycloak HA
  ≈ $1,230/mo all-in per cited analysis).

## 9. Open questions for owner approval

1. Approve Clerk as the Phase-2 IdP (vs Auth0/Keycloak/Cognito)?
2. Accept ≤60s custom-claims staleness with fail-closed DB check?
3. Provisioning model for MVP: owner-administered invites only
   (recommended) vs open signup?
4. Defer the DB-derived-context option (§5) to a later decision?

## References

- KUB-50 (this decision), parent KUB-9; Phase 1: KUB-49
- `docs/checkpoints/2027-01-01.md` (verified baseline + audit)
- `docs/security-tenant-context-evaluation.md` (GUC boundary)
- `services/api/README.md` (current auth/token contract)
- Vendor pricing/docs as cited in §3 (accessed 2027-01-01)
