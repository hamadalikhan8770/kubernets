# ADR-0001: OIDC identity provider for real login (Phase 2 readiness)

- **Status:** Proposed — awaiting owner approval (production provider).
  A separate loopback-only local Keycloak development setup now
  exists for local sign-in (see addendum below); it does not
  implement or prejudge the production provider decision.
- **Date:** 2027-01-01
- **Reviewed:** 2027-01-01 (documentation-only review under KUB-50;
  status remains Proposed, awaiting owner approval)
- **Linear:** KUB-50 (Backlog, unassigned, parent KUB-9)
- **Builds on:** KUB-41 (JWT verification), KUB-40 (middleware),
  KUB-42 (RBAC), KUB-43/44/47 (tenanttx), KUB-49 Phase 1
  (`GET /api/v1/clusters`), checkpoint `docs/checkpoints/2027-01-01.md`

## Local development addendum (2027-01-01)

Local dashboard login is provided by a loopback-only Keycloak
container (`compose.local.yml` service `keycloak`, pinned
`quay.io/keycloak/keycloak:26.8.4`, realm `kubeservice-local`),
wired through `scripts/dev.ps1`/`scripts/dev.sh` with generated
local-only passwords and a synthetic demo tenant
(`db/seeds/local_demo_tenant.sql`). It exists solely so the existing
OIDC verification chain (signature/issuer/audience/expiry, tenant
claims, membership, RLS) can be exercised end-to-end on a developer
machine at zero cost. **This is not the production
identity-provider decision**: the production provider, account
provisioning and real-provider login remain Proposed/pending owner
approval, and no production configuration is taken from the local
realm. See `docs/local-development.md` ("Local sign-in with
Keycloak").

## Summary in plain language

The API can already verify professionally-issued login tokens — it
just has no login provider connected, and no login screens. This
record recommends connecting **Clerk** (a managed identity service):
users log in on Clerk's hosted screens, the frontend receives a
short-lived token, and our existing API code verifies it unchanged.
The token must also carry three tenant facts our API already
requires (`provider_id`, `role`, and for viewers `customer_id`);
Clerk can stamp those from backend-controlled metadata at token
issuance.

Two corrections from the 2027-01-01 review change the economics
and the fine print of that recommendation:

1. **MFA costs money on Clerk.** Clerk's free Hobby plan does
   **not** include multi-factor authentication for production use.
   MFA (authenticator app, SMS, backup codes) and passkeys are Pro
   features: **$25/mo, or $20/mo billed annually**. Hobby remains
   usable for development/testing at $0 (MFA is testable free in
   development instances), but production accounts for the
   privileged `provider_admin` / `provider_operator` roles should
   not be created until the Pro gate in §5A.1 is met.
2. **Template tokens are standalone JWTs.** Clerk JWT-template
   tokens are not tied to a Clerk session (no `sid` claim):
   logout or session revocation stops *new* tokens being minted
   but does not invalidate an already-issued token, which stays
   acceptable to our stateless verifier until its `exp`. The
   previous "≤60s staleness" wording is **withdrawn as a
   guarantee** and replaced by the conditional bound in §5A.3.

Approval of this record (and creation of accounts/tenants with
real credentials, done by the owner outside git) is the gate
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
- **G6 — MFA for privileged roles:** `provider_admin` and
  `provider_operator` have provider-wide reach (see §5A.1), yet no
  MFA enforcement exists today, and on Clerk it is unavailable in
  production on the free Hobby plan. The enforcement scope
  (application-wide vs staff-only) is undecided.
- **G7 — Token freshness/revocation design:** template-token
  lifetime, what logout/session-revocation does and does not
  invalidate, and the metadata-change → fresh-token path must be
  pinned down and tested before production claims are made
  (§5A.2–§5A.3).

Out of scope for this decision: dashboard features beyond
proof-of-login → clusters, collector work, tenant-security redesign.

## 3. Options considered (researched 2027-01-01; prices are vendor list prices at research date — re-verify before signup)

| | Clerk (recommended, as amended) | Auth0 | AWS Cognito (Essentials) | Keycloak (self-hosted) |
|---|---|---|---|---|
| Free tier | Hobby: 50,000 monthly retained users (MRU) per app — **development/testing only for our purposes; no production MFA** | 25,000 MAU | Essentials: 10,000 direct/social MAU/mo per account/organization | Unlimited users ($0 license) |
| Paid step | Pro $25/mo ($20/mo billed annually) — required in production once MFA/passkeys are needed for privileged roles, regardless of MRU count; then ~$0.02/MRU over 50k | B2C Essentials from $35/mo (500 MAU); B2B from $150/mo | $0.015/MAU above 10,000 (direct/social); SAML/OIDC-federated MAU priced separately (50 free, then $0.015) | Infra + ops only: ~$1,230/mo all-in for HA at scale per cited analysis; single-node dev far less |
| MFA | **Not included on Hobby for production.** Pro includes authenticator-app/SMS/backup-code MFA and passkeys; "Require MFA" is an application-wide toggle (see §5A.1). SMS metered per message on Pro | Plan-dependent | Authenticator-app (TOTP) and SMS MFA included in Essentials (all tiers); email MFA and passkeys are Essentials+; SMS billed via SNS separately, TOTP is not | Built in (TOTP, WebAuthn); you operate it |
| Custom claims (`provider_id` etc.) | JWT templates / custom session claims from `public_metadata` shortcodes — dashboard-configured, no code | Post-login Actions (`setCustomClaim`); access tokens for own API generally require namespaced claims → likely verifier change or ID-token-as-bearer workaround | **Runtime claims via pre-token-generation Lambda (V2_0, Essentials/Plus only)** — our code runs at every token issuance; see §5A.5 | Protocol mappers (user attributes/groups/roles) directly into tokens — clean fit |
| Dev complexity | Lowest: hosted UI + components; JWT template designed for external APIs (set `aud` + tenant claims) | Medium: Actions (Node.js) + Universal Login config | Highest of the managed options here: AWS account/IAM/Region, pool+client+MFA configuration, managed-login or Amplify/SDK integration, **plus a Lambda function to deploy, version, monitor and keep correct in the sign-in path** | Highest overall: you operate the IdP (upgrades, patching, HA, incidents) |
| Security / ops burden | Vendor-operated. Hobby production lacks MFA/passkeys (see §5A.1) — Hobby is **not** an acceptable production configuration for privileged roles. Pro adds MFA, passkeys, custom session lifetime | Vendor-operated; mature enterprise security; 1-day log retention on Free | Vendor-operated; authenticator-app MFA available at $0 within the free tier; threat protection (risk-based adaptive auth) is Plus-only with no free tier; tokens verified offline remain acceptable after revocation until `exp` (see §5A.5) | Fully yours — misconfiguration risk is ours; needs real ops discipline |
| Production path | Clear (Pro/Business); B2B Organizations available | Clear ($ scales with MAU; enterprise SSO depth) | Clear and cheapest in pure invoice terms up to 10,000 MAU ($0) and at very large MAU on Lite; Essentials $0.015/MAU above the free tier | Clear if operated well; cost tracks login rate, not users |
| Lock-in / exit | Standard OIDC/JWKS — swap issuer config to migrate (claims strategy is the coupling, see §5) | Standard OIDC; Actions code is Auth0-specific | Standard OIDC; Lambda trigger code and pool configuration are AWS-specific | None (open source, spec-compliant) |

Sources: Clerk pricing (Hobby MFA "Not included"; Pro $25/mo or
$20/mo billed annually, MFA "Included") — https://clerk.com/pricing
and https://clerk.com/pricing.md ; Clerk JWT templates (custom JWTs
"not inherently tied to a session"; lifetime default 60s) —
https://clerk.com/docs/guides/sessions/jwt-templates ; Clerk custom
session tokens (60s refresh statement scoped to session tokens) —
https://clerk.com/docs/guides/sessions/customize-session-tokens ;
Clerk metadata visibility — https://clerk.com/docs/guides/users/extending ;
Clerk MFA options ("Require multi-factor authentication" toggle;
paid plan required for production MFA) —
https://clerk.com/docs/guides/configure/auth-strategies/sign-up-sign-in-options ;
Auth0 pricing (Free 25k MAU; Actions limits) —
https://auth0.com/pricing ; AWS Cognito pricing (Essentials
10,000-MAU free tier; $0.015/MAU) — https://aws.amazon.com/cognito/pricing/ ;
Cognito feature plans/MFA — https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-sign-in-feature-plans.html
and https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-mfa.html ;
Cognito pre-token-generation Lambda (V2_0 access-token claims) —
https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-token-generation.html ;
Cognito token revocation (revoked JWTs still pass offline
verification) — https://docs.aws.amazon.com/cognito/latest/developerguide/token-revocation.html ;
Keycloak HA cost analysis — https://skycloak.io/blog/keycloak-vs-auth0-comparison-guide/ .

## 4. Decision (proposed, as amended by the 2027-01-01 review)

**Adopt Clerk as the Phase-2 identity provider, integrated via a
JWT template for API bearer tokens — with the production
conditions below.** The recommendation is retained after
reassessment (§5A.6) but narrowed: it is Clerk **Pro for
production privileged access**, not Clerk Hobby.

1. Owner creates the Clerk application/tenant (credentials outside
   git; only public client configuration enters env files).
   Development/testing may use Hobby (including free development-
   instance MFA trials); **no real `provider_admin` /
   `provider_operator` production accounts before the Pro+MFA
   gate in §5A.1 is met.**
2. A JWT template named for this API sets `aud` to the configured
   audience and stamps `provider_id`, `role`, and (viewers)
   `customer_id` from backend-writable `public_metadata` (§5A.4),
   which is kept in sync with the DB `users` row at provisioning
   time (G3). Template **lifetime stays at the 60s default**;
   raising it reopens the staleness/revocation window (§5A.3) and
   needs explicit re-approval.
3. Frontend (future `app/`) obtains template tokens and calls
   `GET /api/v1/clusters`; the existing verifier/middleware/RBAC/
   tenanttx stack is expected to work **unchanged**.

Rationale: fastest safe path for a pre-revenue solo project —
zero auth-server operations, generous retained-user allowance
(50k MRU free on Hobby for development; 50k included on Pro),
dashboard-configured custom claims without writing IdP code, and
a standard-OIDC exit path (change `OIDC_ISSUER`/
`OIDC_AUDIENCE`/`OIDC_JWKS_URL`) if we later self-host Keycloak.
The $20/mo production floor (§8) is the price of MFA for
privileged roles; §5A.6 shows where Cognito Essentials would be
cheaper in invoice terms and why it is not recommended here.

Known trade-offs, accepted explicitly only with the §5A bounds:

- **Claims freshness:** an already-issued template token carries
  a snapshot from mint time until its own `exp`. There is no
  Clerk *guarantee* of ≤60s staleness for template tokens; the
  bound holds only if the 60s default lifetime is kept, a fresh
  token is minted after a metadata change, and the app does not
  cache tokens beyond `exp` (§5A.3). Impact is fail-closed here
  when the DB row is updated: tenanttx re-verifies the DB `users`
  row on every transaction, so a stale role/tenant claim that no
  longer matches the DB row is rejected rather than honored.
- **No session binding / no instant revocation:** template tokens
  have no `sid`; logout and Clerk session revocation stop *new*
  mints but do not invalidate already-issued tokens (§5A.2).
  The 60s default lifetime bounds that window by configuration,
  not by server-side session checks.
- **Metadata is the sync surface:** `public_metadata` is
  **frontend-readable and backend-writable only** (§5A.4). It
  must be set only via backend API (never user-editable profile
  fields such as `unsafe_metadata`), hold no secrets or sensitive
  data, and provisioning/downgrade must write DB row + metadata
  together (G3).
- **Vendor dependency:** mitigated by standard OIDC + the §5 option.

Auth0 remains a credible alternative if the owner prefers its
ecosystem/enterprise path (accepting Actions code and a possible
namespaced-claims verifier change). Cognito Essentials remains
the zero-invoice-cost fallback if $0 in production is a hard
constraint (§5A.5–§5A.6). Keycloak remains the long-term
self-hosted option once operating identity infra is justified.

## 5. Future option (separate decision, not part of Phase 2 MVP)

Derive tenant context from the DB `users` row by `sub` (token
carries only standard claims), removing IdP custom-claims coupling
entirely. This changes the tenanttx input contract and needs its
own security review — it is **not** approved by this record and
does not block the Clerk path. Related future option, also not
approved here: requiring immediate token revocation via
per-request session-state checks (which would favour Clerk
*session* tokens with `sid`, or a revocation-aware design),
accepting the latency/availability cost on every request.

## 5A. Documentation review findings (2027-01-01, under KUB-50)

Evidence gathered from vendor primary docs/pricing pages. This
section corrects and bounds §3/§4/§8 statements where marked.

### 5A.1 Clerk Hobby has no production MFA; Pro includes it — and what MFA privileged roles need

> Clerk pricing lists MFA as **"Not included"** on Hobby and
> **"Included"** on Pro ($25/mo; $20/mo billed annually) and
> Business. Clerk's MFA docs state MFA "requires a paid plan for
> production use, but you can try it for free in development
> mode," and that passkeys similarly gate above Hobby (pricing
> page). Pro also adds custom session lifetime (Hobby sessions
> have a fixed 7-day maximum lifetime — a *session* property,
> distinct from the 60s token lifetime).

**Why privileged roles need MFA before production.** In the
current RBAC model, `provider_admin` (future `provider.administer`)
and `provider_operator` (future `data.write`, a recorded
least-privilege assumption) hold `reports.read` with
**provider-wide reach across all customers**, while
`customer_viewer` is confined to its own customer and read-only.
A single compromised provider password therefore exposes every
customer's data today, and administrative/write capability
tomorrow. Password-only authentication is not proportionate to
that blast radius.

**Proposed production requirements (gate, not yet implemented):**

- MFA is **mandatory** for `provider_admin` and
  `provider_operator` before any real production privileged
  account exists. No password-only exceptions; any emergency
  break-glass account must be documented, monitored, and use the
  strongest available factor.
- Preferred factors: **passkey** (phishing-resistant) or
  **authenticator app (TOTP)**. **SMS codes are not acceptable as
  the sole second factor for privileged roles** (SIM-swap /
  interception risk; on Clerk Pro SMS is also metered per
  message, international rates "market rate" — avoid the cost
  and the weakness by using TOTP/passkeys).
- Backup codes enabled and stored safely by the user; **MFA
  reset must verify identity out-of-band before granting one** —
  Clerk deliberately leaves that verification policy to the
  application, and an MFA reset alone does not revoke existing
  sessions, so a suspected-compromise reset must also revoke
  sessions and reset the password (per Clerk's MFA-recovery
  docs).
- `customer_viewer`: MFA encouraged/optional at MVP (confined,
  read-only); step-up re-authentication should be revisited
  before any future sensitive viewer action. Note the scope
  decision below may impose MFA on viewers as a by-product.
- Enforcement-scope decision still open: Clerk's documented
  built-in control is an **application-wide** "Require MFA"
  toggle (users without MFA get a pending setup-MFA session task
  and are not treated as signed-in until they enrol). No
  per-role or per-Organization require-MFA toggle was found in
  the Clerk docs reviewed. Options for the implementation phase
  to choose and evidence: (a) require MFA for **all** users in
  the single app (simplest; adds enrolment friction for
  `customer_viewer`s, acceptable while users are
  owner-provisioned in small numbers); (b) separate Clerk
  application(s)/instance(s) for provider staff vs customers
  (extra configuration, and more than one issuer for the API to
  trust — a verifier/configuration change to re-approve); or
  (c) a backend check on factor evidence — **not sufficient on
  template tokens alone**, which carry no session-bound factor
  claims (a `two_factor_enabled` template value would show
  enrolment state, not that a second factor was verified for
  this sign-in). Option (c) must not be claimed as MFA
  enforcement unless a development-instance test proves what the
  token actually carries.

### 5A.2 JWT-template tokens are not bound to a Clerk session: expiration, logout, revocation

Clerk's JWT-template docs are explicit: default claims such as
`sid` (session ID) "are only included in session-bound tokens,
not in custom JWTs. **Custom JWTs are not inherently tied to a
session**," and session-tied claims (`sid`, `v`, `pla`, `fea`)
cannot be included; if `sid` plus extra claims are needed,
Clerk instead recommends a custom **session token**.

Consequences for this design:

- **Issuance is session-mediated, the token is not.** Template
  JWTs represent a currently signed-in user at generation time
  (frontend `getToken({template})`; backend creation is
  session-based), and shortcode values are substituted **when
  the token is generated**. After that the JWT is a standalone,
  stateless credential: `azp`, `exp`, `iat`, `iss`, `jti`,
  `nbf`, `sub`, plus the template claims (including our static
  `aud` and tenant claims). Our verifier checks signature and
  time/audience claims locally and never consults Clerk session
  state.
- **Expiration:** each template has a configurable lifetime;
  `exp = mint_time + lifetime`. **Default is 60 seconds**
  (allowed clock skew default 5s via `nbf`). The frontend must
  fetch a fresh token shortly before expiry and never cache a
  token past `exp` (our verifier rejects expired tokens anyway).
  Template fetches perform a network request and count toward
  Clerk rate limits, which is the operational pressure to raise
  the lifetime — resist it without re-approval, because every
  increase widens both the staleness and the
  stolen/revoked-token window below.
- **Logout / session revocation:** ending the Clerk session (user
  sign-out, admin `revokeSession`, device sign-out) prevents
  **new** template tokens being minted for that session, but an
  already-issued template token **remains acceptable until its
  `exp`** — there is no `sid` for our API to check and no
  per-token revocation list in the current design. The same
  applies to a **stolen/copied token**: usable until `exp`.
- **Mitigations already in the design:** (i) keep lifetime at
  the 60s default so the post-logout/revocation window is at
  most ~60s from mint (plus verifier clock-skew tolerance if
  configured); (ii) role/tenant *downgrades* also update the DB
  `users` row, and tenanttx's per-transaction membership check
  then rejects the stale higher-privilege claim immediately —
  but this does **not** help for IdP-only changes (ban/lock,
  session revoke) where the DB row is unchanged; the runbook
  (§6) therefore updates DB + IdP + sessions together;
  (iii) revoking the instance signing key would kill tokens
  early but is a nuclear, all-users option, not a per-user
  control. Immediate per-token revocation would require a
  different design (§5) and is not claimed here.

### 5A.3 The "60-second claims staleness" assumption — verified, and corrected

The original ADR stated custom claims "can lag metadata changes
briefly" and asked the owner to accept "≤60s staleness." Review
of Clerk's docs shows that sentence conflates two mechanisms:

| Statement | What Clerk docs actually say | Verdict |
|---|---|---|
| "Clerk refreshes the session token every 60 seconds, so a claim can be up to a minute out of date" | Stated in the **custom session token** docs (token-refresh mechanism for session tokens) | **Documented — for session tokens only** |
| JWT-template tokens are refreshed on the same cadence, guaranteeing ≤60s staleness | JWT-template docs state: shortcodes are substituted **when tokens are generated**; lifetime is configurable, **default 60s**; no template-token refresh-cadence guarantee was found | **Not established — do not state as guaranteed** |
| Server-side metadata changes appear after a delay | Metadata docs warn changes "won't appear in the session token until the next refresh" and advise forcing a refresh or handling delay in app logic (session-token context) | Delay is real; its bound depends on the token type/mechanism above |

**Corrected bound for our template design (arithmetic, not a
vendor guarantee):** after a `public_metadata` change, an
already-issued template token keeps the old snapshot until its
own `exp` — i.e. staleness ≤ remaining lifetime from mint time
(**≤60s only while the default lifetime is kept**), plus any
clock-skew tolerance our verifier is configured with. A *freshly
minted* token after the change carries the new values. If the
lifetime were raised to an hour, the bound becomes an hour. The
implementation phase must **evidence** this with a development
instance (change metadata → mint → observe claims; measure
time-to-fresh-token) before any production freshness claim is
repeated, and must force/await fresh mints on downgrade paths
rather than assuming background refresh.

### 5A.4 `public_metadata`: frontend-readable, backend-writable only

Per Clerk's metadata docs: **public** metadata has frontend
*read* access and Backend API read/write access; **private**
metadata is backend-only (read/write); **unsafe** metadata is
readable *and writable* from the frontend (explicitly tamperable
by the signed-in user).

Rules for this project:

- Tenant claims (`provider_id`, `role`, viewer `customer_id`)
  live in **`public_metadata` only** — set exclusively via the
  Backend API with the secret key (server-side code/dashboard),
  never via frontend-writable fields. `unsafe_metadata` must
  **never** carry authorization data (a user can set it to
  anything from the browser).
- Because public metadata is frontend-readable (exposed on the
  user object to the client) and template claims are visible to
  the token holder, **no secrets or sensitive information may be
  stored there**: no API keys, tokens, passwords, DSNs, recovery
  codes, other users'/customers' data, or sensitive personal
  data. The three ID/role values are identifiers, not secrets —
  their disclosure to their own holder is expected and accepted.
- Prefer individual fields in the template
  (`{{user.public_metadata.provider_id}}` etc.) over embedding
  the whole metadata object, to keep tokens lean and minimise
  exposure surface.
- Treat metadata↔DB sync as an operator procedure with
  read-back verification (§6): write DB row and metadata
  together, then confirm a freshly minted token carries the
  expected claims.

### 5A.5 AWS Cognito Essentials as the zero-budget alternative

Researched as the credible "$0 in production" alternative.
Findings (AWS primary docs/pricing):

- **Pricing/free tier:** new user pools default to the
  **Essentials** tier. Essentials and Lite include **10,000
  monthly active users (MAU) free per month per account/organization
  for users who sign in directly or via a social provider**
  (the free tier does not expire after 12 months; not available
  in GovCloud). Above that, Essentials is **$0.015/MAU**
  (e.g. 50,000 MAU → $600/mo). SAML/OIDC-federated users are
  counted separately (50 free, then $0.015/MAU) — not relevant
  to owner-provisioned direct users at MVP. MAU counting in
  Cognito is broad (sign-up/sign-in/sign-out, token refresh,
  attribute updates, even `AdminGetUser`), and the allowance is
  **per account/organization, not per pool**.
- **MFA:** authenticator-app (TOTP) and SMS MFA are available in
  all tiers, including within the free tier; email MFA and
  passkeys are Essentials+. SMS is billed separately via SNS;
  TOTP is not — so a **$0 production MFA** configuration exists
  (require TOTP, disable SMS). Enforcement is pool-wide:
  `MfaConfiguration` ON means **all** pool users must enrol;
  OPTIONAL leaves enrolment to users/app logic. Per-role-only
  MFA again implies separate pools or custom logic. (Same
  structural limitation as Clerk's application-wide toggle.)
- **Runtime custom claims:** Essentials/Plus support access-token
  customization via a **pre-token-generation Lambda trigger
  (event V2_0)**: at issuance/refresh, our Lambda receives user
  attributes/groups and returns `claimsToAddOrOverride` for the
  access token — so `provider_id`/`role`/`customer_id` can be
  mapped (from pool custom attributes set by backend/admin
  calls, or an external lookup) into the top-level claims our
  verifier expects; `aud` for access tokens must be the app
  client ID, which fits `OIDC_AUDIENCE` configuration. Extra
  costs apply to V2 access-token customization (AWS docs), plus
  normal Lambda charges ("no additional charge for using
  Cognito events to trigger Lambda" beyond Lambda rates
  themselves — small, but not zero, and the invoice is no
  longer literally $0).
- **Complexity added (the real price):** an AWS account/Region
  footprint with IAM roles/policies; pool, client, MFA, managed-
  login/branding and domain configuration (as code or click-ops
  we must maintain); frontend integration via Amplify/AWS SDK
  (Managed Login available on Essentials, still less polished
  than Clerk's prebuilt components); provisioning via Cognito
  Admin APIs; and **our own Lambda function deployed, versioned,
  logged and monitored in the sign-in critical path** — if it
  errors or is slow, token issuance suffers. Attribute
  self-service settings must also be locked down so users cannot
  edit the custom attributes the Lambda trusts.
- **Token lifetime/revocation symmetry:** Cognito access tokens
  are JWTs verified offline by our verifier; AWS documents that
  **revoked tokens still pass signature/expiration verification
  in third-party JWT libraries** even after `GlobalSignOut` /
  token revocation (revocation binds Cognito's own APIs and new
  refreshes). Default access-token validity is 60 minutes
  (configurable 5 minutes–24 hours) — so the post-revocation
  window is **worse than Clerk's 60s template default** unless
  lifetimes are shortened (with Managed Login's 1-hour session
  cookie caveat). Claims are likewise a snapshot until `exp`;
  refresh re-runs the Lambda and picks up attribute changes.

### 5A.6 Reassessment of the Clerk recommendation

| Criterion | Clerk Hobby | Clerk Pro | Cognito Essentials |
|---|---|---|---|
| Security for privileged roles | **Fails**: no production MFA/passkeys; fixed 7-day session lifetime | **Passes with conditions**: MFA + passkeys, custom session lifetime, app-wide Require-MFA (or chosen §5A.1 option); 60s template lifetime bounds logout/revocation + staleness windows by configuration | **Passes with conditions**: TOTP MFA at $0 (pool-wide), passkeys on Essentials; but 60-min default access-token validity widens the revocation window unless shortened, and the Lambda becomes trusted auth-path code |
| Recurring cost (production) | $0 — but only usable pre-production for us | **$20/mo billed annually ($25 monthly) floor from the first MFA-requiring production user**, flat to 50k MRU, then ~$0.02/MRU overage; SMS extra if enabled | **$0 up to 10,000 direct/social MAU** (+ cents-scale Lambda), then $0.015/MAU — $600/mo at 50,000 MAU; crosses Clerk Pro's $20 floor at ≈11,333 MAU (illustrative; MAU vs MRU counting differs) |
| Implementation complexity | Lowest (incl. free dev-instance testing) | Same low complexity; cost is the only change | Highest of the managed pair: AWS/IAM/pool/client setup + Lambda in the auth path + Amplify/SDK frontend work, all operated by us |

**Verdict: the Clerk recommendation is retained, narrowed to
Clerk Pro for production, and Hobby is demoted to
development/testing only.** Decisive factors for a pre-revenue
solo project with provider-wide privileged roles: (1) production
MFA for `provider_admin`/`provider_operator` is a hard security
gate, which Hobby cannot meet at any price and Pro meets for a
flat $20/mo; (2) that flat floor is cheaper than Cognito
Essentials beyond ~11.3k MAU and trivial compared with the
engineering/operational cost of building and running the Lambda
auth-path integration — Cognito's $0 headline survives only
below 10,000 MAU and only if TOTP (not SMS) is used; (3) the
60s-default template token gives a smaller
staleness/revoked-token window by configuration than Cognito's
default 60-minute access token. **If the owner sets a hard
$0-production-invoice constraint**, Cognito Essentials (TOTP
MFA, shortened access-token validity, V2_0 Lambda) is the
documented fallback and this ADR's recommendation should be
revised before implementation — that trade (auth-path Lambda +
AWS operations to save $20/mo) is the owner's explicit call in
§9, not an assumption.

## 6. Implementation plan (only after owner approval)

0. Owner answers §9 (provider + plan tier, MFA scope, template
   lifetime/revocation acceptance, provisioning model) and
   creates any external tenant (credentials outside git).
1. Owner creates Clerk tenant/app; chooses domain/branding
   basics. Development on Hobby/dev instance first; upgrade to
   Pro **before** real production privileged accounts (§5A.1).
2. Configure JWT template (`aud`, tenant claims from
   `public_metadata`, **lifetime kept at 60s default**) +
   `OIDC_*` env values in the target environment (secrets via
   env only). Configure the chosen MFA model (§5A.1) and
   preferred factors (passkey/TOTP; SMS off for privileged
   roles unless explicitly accepted).
3. Provisioning path: documented procedure + small script/tooling
   to create IdP user + DB `users` row + metadata
   (backend-writable `public_metadata` identifiers only, §5A.4)
   with read-back verification of a freshly minted token
   (single-owner admin operation; no public signup for customers
   in MVP). Downgrade/disable runbook: update DB row and IdP
   metadata, revoke Clerk sessions, and treat already-issued
   tokens as valid until their `exp` — at most the remaining
   configured lifetime (≤60s only while the default is kept,
   §5A.2–§5A.3).
4. Minimal frontend login proof: hosted/embedded login → template
   token → `GET /api/v1/clusters` rendered (no dashboard features).
5. Evidence tests on a development instance **before** production
   claims: metadata change → fresh-token claims/timing;
   logout/session-revoke → already-issued token behaviour until
   `exp`; Require-MFA pending-enrolment behaviour per role;
   real-PG16 integration with IdP-shaped tokens per role +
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
- **MFA gate:** no real production `provider_admin` /
  `provider_operator` accounts without MFA (passkey/TOTP
  preferred; SMS not sole factor for privileged roles) and a
  documented, out-of-band-verified MFA-reset procedure that also
  revokes sessions (§5A.1). Clerk Hobby must not be the
  production configuration for privileged roles.
- **Token lifetime discipline:** template lifetime stays at the
  60s default; raising it needs re-approval because it widens
  the stale-claims, post-logout, post-revocation and stolen-token
  windows (§5A.2–§5A.3). Already-issued tokens are not revoked
  by logout/session-revoke — design/runbooks must assume
  validity until `exp` and rely on short lifetime + DB-row
  mismatch fail-closed checks (§5A.2).
- **Metadata hygiene:** `public_metadata` is frontend-readable —
  identifiers (`provider_id`, `role`, `customer_id`) only; no
  secrets or sensitive data; never `unsafe_metadata` for
  authorization (§5A.4).
- Tenant GUC boundary (KUB-45/47) is untouched by this decision;
  identity is still only *authentication* + claims input to the
  existing fail-closed tenanttx membership check.

## 8. Cost implications (as amended by the 2027-01-01 review)

- Development/pre-production testing: **$0** on Clerk Hobby
  (50,000 MRU/app; MFA testable free in development instances) —
  acceptable only with **no real production privileged accounts**.
- **Production floor with MFA for privileged roles: Clerk Pro
  $20/mo billed annually ($25/mo monthly) from the first such
  user**, independent of MRU count (50,000 MRU included per app;
  graduated overage ~$0.02/MRU beyond). This replaces the
  previous "$0 until 50k users" framing, which did not price the
  MFA requirement. SMS MFA, if ever enabled, is metered per
  message on Pro (US/Canada $0.01, international market rate) —
  plan on TOTP/passkeys instead.
- Cognito Essentials alternative (§5A.5): **$0 up to 10,000
  direct/social MAU** (per account/organization) including TOTP
  MFA, plus small Lambda charges for the V2_0 trigger
  (normal Lambda rates; AWS notes additional costs apply to V2
  access-token customization) and any SNS/SES usage if those
  channels are enabled; $0.015/MAU beyond the free tier
  (≈$600/mo at 50,000 MAU; crosses $20/mo at ≈11,333 MAU).
  Cheapest invoice below 10k MAU; the cost is engineering/ops
  complexity, not hosting the IdP.
- No identity infrastructure to operate in Phase 2 under either
  managed option (contrast Keycloak HA ≈ $1,230/mo all-in per
  cited analysis).
- All vendor prices are list prices at the 2027-01-01 research
  date — re-verify before signup/payment; MAU (Cognito) and MRU
  (Clerk) count users differently, so crossovers are
  illustrative, not exact.

## 9. Open questions for owner approval (updated 2027-01-01)

1. **Provider + plan:** approve **Clerk Pro** ($20/mo billed
   annually production floor once MFA is required) as
   recommended — or direct **Cognito Essentials** ($0 ≤10,000
   direct/social MAU with TOTP MFA, accepting the Lambda/AWS
   complexity in §5A.5)?
2. **MFA scope:** application/pool-wide Require-MFA for all
   users including `customer_viewer` (simplest built-in), or a
   staff-separate app/pool design (extra configuration and,
   for Clerk, a multi-issuer verifier change to re-approve)?
   Either way, MFA is mandatory for `provider_admin` /
   `provider_operator` before production (§5A.1).
3. **Token window:** accept JWT-template tokens with lifetime
   kept at the 60s default, knowing logout/session-revocation
   does not invalidate already-issued tokens before `exp`
   (§5A.2) — or require an immediate-revocation design
   (session-state checks) as a production prerequisite?
4. Accept the corrected freshness model (§5A.3) — conditional
   ≤60s bound by configuration + DB-row fail-closed check +
   development-instance evidence tests — instead of a blanket
   guarantee?
5. Accept the `public_metadata` rules (identifiers only, no
   secrets/sensitive data, backend-writable only) and the
   DB+IdP+sessions downgrade runbook (§5A.4, §6)?
6. Provisioning model for MVP: owner-administered invites only
   (recommended) vs open signup?
7. Defer the DB-derived-context and immediate-revocation options
   (§5) to later separate decisions?

## References

- KUB-50 (this decision), parent KUB-9; Phase 1: KUB-49
- `docs/checkpoints/2027-01-01.md` (verified baseline + audit)
- `docs/security-tenant-context-evaluation.md` (GUC boundary)
- `services/api/README.md` (current auth/token contract)
- Vendor pricing/docs as cited in §3/§5A (accessed 2027-01-01):
  Clerk pricing + pricing.md; Clerk JWT templates; Clerk
  customize-session-tokens; Clerk user-metadata guide; Clerk
  sign-up/sign-in options (MFA) and MFA account recovery;
  Auth0 pricing; AWS Cognito pricing, feature-plans/MFA,
  pre-token-generation Lambda, token-revocation and refresh-token
  docs; Keycloak HA cost analysis (secondary).
