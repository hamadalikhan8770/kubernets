// Full-stack local OIDC e2e: real Keycloak authorization-code login
// (PKCE S256) -> verified access token -> Go API (/api/v1/me +
// /api/v1/clusters) -> PostgreSQL tenant membership + forced RLS.
//
// Run by CI with postgres+keycloak+api from compose.local.yml after
// migrations and db/seeds/local_demo_tenant.sql have been applied.
// This is a protocol-level login (form posting), not a browser; the
// browser/UI path is covered by app/scripts/test-oidc-flow.mjs and
// the dashboard helpers by app/scripts/test-dashboard-api.mjs.
//
// Environment:
//   KEYCLOAK_BASE_URL (default http://127.0.0.1:8180, transport only;
//     the asserted issuer remains http://localhost:8180/...)
//   API_BASE_URL      (default http://127.0.0.1:8080)
//   KEYCLOAK_DEMO_PROVIDER_ADMIN_PASSWORD     (required)
//   KEYCLOAK_DEMO_PROVIDER_OPERATOR_PASSWORD  (required)
//   KEYCLOAK_DEMO_CUSTOMER_VIEWER_PASSWORD    (required)
// Node >= 20 built-ins only. Never prints passwords or tokens.
import assert from "node:assert/strict";
import { createHash, createPublicKey, randomBytes, verify as cryptoVerify, constants } from "node:crypto";

const KC_BASE = (process.env.KEYCLOAK_BASE_URL || "http://127.0.0.1:8180").replace(/\/$/, "");
const API_BASE = (process.env.API_BASE_URL || "http://127.0.0.1:8080").replace(/\/$/, "");
const REALM = "kubeservice-local";
const ISSUER = `http://localhost:8180/realms/${REALM}`;
const CLIENT_ID = "kubeservice-local-app";
const REDIRECT_URI = "http://localhost:3000/api/auth/callback";
const API_AUDIENCE = "kubeservice-api";
const DEMO_PROVIDER_ID = "a1000000-0000-4000-8000-000000000001";
const DEMO_CUSTOMER_ID = "a1000000-0000-4000-8000-000000000002";
// Any well-formed UUID; the drift-baseline POST must be rejected by
// authorization (403) before cluster existence is consulted.
const NONEXISTENT_CLUSTER_ID = "c2000000-0000-4000-8000-000000000001";

const USERS = [
  { label: "provider_admin", username: "admin@kubeservice.local", passwordEnv: "KEYCLOAK_DEMO_PROVIDER_ADMIN_PASSWORD", sub: "b1000000-0000-4001-8000-000000000001", role: "provider_admin", customerId: null },
  { label: "provider_operator", username: "operator@kubeservice.local", passwordEnv: "KEYCLOAK_DEMO_PROVIDER_OPERATOR_PASSWORD", sub: "b1000000-0000-4001-8000-000000000002", role: "provider_operator", customerId: null },
  { label: "customer_viewer", username: "viewer@kubeservice.local", passwordEnv: "KEYCLOAK_DEMO_CUSTOMER_VIEWER_PASSWORD", sub: "b1000000-0000-4001-8000-000000000003", role: "customer_viewer", customerId: DEMO_CUSTOMER_ID },
];

let passed = 0;
function ok(message) {
  passed += 1;
  console.log(`PASS: ${message}`);
}

function transportUrl(url) {
  const u = new URL(url);
  const b = new URL(KC_BASE);
  u.protocol = b.protocol;
  u.host = b.host;
  return u;
}

async function pollUntil(url, timeoutMs, label) {
  const deadline = Date.now() + timeoutMs;
  let lastError = "";
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url, { redirect: "manual" });
      if (res.ok) return res;
      const body = (await res.text()).replace(/\s+/g, " ").slice(0, 160);
      lastError = `HTTP ${res.status} ${body}`;
    } catch (err) {
      const cause = err?.cause;
      lastError = [cause?.code, cause?.message, String(err)].filter(Boolean).join(" ");
    }
    await new Promise((r) => setTimeout(r, 3000));
  }
  throw new Error(`${label} did not become ready: ${lastError} (${url})`);
}

function cookiePairs(response) {
  const lines = response.headers.getSetCookie?.() ?? [response.headers.get("set-cookie") ?? ""];
  return lines.map((line) => line.split(";", 1)[0]).filter(Boolean);
}

function decodePayload(token) {
  return JSON.parse(Buffer.from(token.split(".")[1], "base64url").toString("utf8"));
}

function signatureValid(token, jwks) {
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  const header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
  if (header.alg !== "RS256") return false;
  const jwk = jwks.keys.find((k) => k.kid === header.kid && k.kty === "RSA");
  if (!jwk) return false;
  const key = createPublicKey({ key: jwk, format: "jwk" });
  return cryptoVerify(
    "RSA-SHA256",
    Buffer.from(`${parts[0]}.${parts[1]}`),
    { key, padding: constants.RSA_PKCS1_PADDING },
    Buffer.from(parts[2], "base64url"),
  );
}

async function loginForCode({ username, password }) {
  const state = randomBytes(32).toString("base64url");
  const nonce = randomBytes(32).toString("base64url");
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const authUrl = new URL(transportUrl(`${ISSUER}/protocol/openid-connect/auth`));
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("client_id", CLIENT_ID);
  authUrl.searchParams.set("redirect_uri", REDIRECT_URI);
  authUrl.searchParams.set("scope", "openid profile email");
  authUrl.searchParams.set("state", state);
  authUrl.searchParams.set("nonce", nonce);
  authUrl.searchParams.set("code_challenge", challenge);
  authUrl.searchParams.set("code_challenge_method", "S256");

  const page = await fetch(authUrl, { redirect: "manual" });
  assert.equal(page.status, 200, `login page must render (HTTP ${page.status})`);
  const html = await page.text();
  const formTag = html.match(/<form\b[^>]*\bid="kc-form-login"[^>]*>/i)?.[0]
    ?? html.match(/<form\b[^>]*>/i)?.[0];
  assert.ok(formTag, "login form must be present");
  const action = formTag.match(/\baction="([^"]+)"/i)?.[1];
  assert.ok(action, "login form action must be present");
  const actionUrl = action.replace(/&amp;/g, "&");

  const hidden = {};
  for (const m of html.matchAll(/<input\b[^>]*\btype="hidden"[^>]*>/gi)) {
    const name = m[0].match(/\bname="([^"]+)"/i)?.[1];
    const value = m[0].match(/\bvalue="([^"]*)"/i)?.[1] ?? "";
    if (name) hidden[name] = value;
  }
  const body = new URLSearchParams({
    username,
    password,
    credentialId: hidden.credentialId ?? "",
    ...hidden,
    username,
    password,
  });
  const post = await fetch(transportUrl(actionUrl), {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Cookie: cookiePairs(page).join("; "),
    },
    body,
    redirect: "manual",
  });
  const location = post.headers.get("location") || "";
  const loc = location ? new URL(location) : null;
  return {
    state,
    nonce,
    verifier,
    code: loc?.searchParams.get("code") || undefined,
    error: loc?.searchParams.get("error") || undefined,
    redirectState: loc?.searchParams.get("state") || undefined,
    status: post.status,
  };
}

async function accessTokenFor(user) {
  const password = process.env[user.passwordEnv];
  assert.ok(password, `${user.passwordEnv} must be set`);
  const login = await loginForCode({ username: user.username, password });
  assert.ok(login.code, `login for ${user.label} must redirect with a code (HTTP ${login.status}, error=${login.error})`);
  assert.equal(login.redirectState, login.state, "state must round-trip exactly");
  const tokenRes = await fetch(transportUrl(`${ISSUER}/protocol/openid-connect/token`), {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      client_id: CLIENT_ID,
      code: login.code,
      redirect_uri: REDIRECT_URI,
      code_verifier: login.verifier,
    }),
    redirect: "manual",
  });
  assert.equal(tokenRes.status, 200, `token exchange for ${user.label} must succeed`);
  const tokens = await tokenRes.json();
  assert.ok(tokens.access_token && tokens.id_token, "both tokens must be issued");

  const idPayload = decodePayload(tokens.id_token);
  assert.equal(idPayload.nonce, login.nonce, "id_token nonce must echo the request nonce");
  assert.equal(idPayload.sub, user.sub, `id_token sub (got ${idPayload.sub})`);
  return tokens.access_token;
}

async function apiGet(path, token) {
  return fetch(`${API_BASE}${path}`, {
    headers: {
      Accept: "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    redirect: "manual",
  });
}

// --- Readiness ---------------------------------------------------------------
const discoveryRes = await pollUntil(
  transportUrl(`${ISSUER}/.well-known/openid-configuration`),
  180_000,
  "Keycloak discovery",
);
const discovery = await discoveryRes.json();
assert.equal(discovery.issuer, ISSUER, "discovery issuer must be the localhost issuer");
ok("Keycloak discovery ready with expected issuer");

const jwksRes = await fetch(transportUrl(discovery.jwks_uri), { redirect: "manual" });
assert.equal(jwksRes.status, 200, "JWKS endpoint must respond");
const jwks = await jwksRes.json();
assert.ok(jwks.keys?.some((k) => k.kty === "RSA" && k.kid), "JWKS must publish an RSA key");

await pollUntil(`${API_BASE}/healthz`, 180_000, "API health");
ok("API /healthz ready");

// --- Happy path: every demo user through the full chain ----------------------
const tokensByLabel = {};
for (const user of USERS) {
  const accessToken = await accessTokenFor(user);
  tokensByLabel[user.label] = accessToken;

  // Token-level expectations (signature/iss/aud/claims) before the API call.
  const payload = decodePayload(accessToken);
  assert.equal(signatureValid(accessToken, jwks), true, "access token signature must verify");
  assert.equal(payload.iss, ISSUER, "access token issuer");
  const auds = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  assert.ok(auds.includes(API_AUDIENCE), `access token aud must contain ${API_AUDIENCE}`);
  assert.equal(payload.sub, user.sub, `access token sub (got ${payload.sub})`);
  assert.equal(payload.provider_id, DEMO_PROVIDER_ID, `provider_id claim (got ${payload.provider_id})`);
  assert.equal(payload.role, user.role, `role claim (got ${payload.role})`);
  if (user.customerId) {
    assert.equal(payload.customer_id, user.customerId, `customer_id claim (got ${payload.customer_id})`);
  } else {
    assert.equal(payload.customer_id, undefined, "provider users carry no customer_id claim");
  }
  ok(`${user.label}: verified access token claims (sub/provider/role${user.customerId ? "/customer" : ""})`);

  // /me: claims-only route behind JWT verification + RBAC.
  const meRes = await apiGet("/api/v1/me", accessToken);
  assert.equal(meRes.status, 200, `GET /me for ${user.label} must return 200 (got ${meRes.status})`);
  const me = await meRes.json();
  assert.equal(me.subject, user.sub, "me.subject");
  assert.equal(me.provider_id, DEMO_PROVIDER_ID, "me.provider_id");
  assert.equal(me.role, user.role, "me.role");
  assert.equal(me.customer_id || null, user.customerId, "me.customer_id");
  ok(`${user.label}: GET /api/v1/me 200 with tenant identity`);

  // /clusters: tenant membership + forced RLS. The demo seed creates
  // no clusters, so an empty list is the correct successful result.
  const clustersRes = await apiGet("/api/v1/clusters", accessToken);
  assert.equal(clustersRes.status, 200, `GET /clusters for ${user.label} must return 200 (got ${clustersRes.status})`);
  const clustersBody = await clustersRes.json();
  assert.ok(Array.isArray(clustersBody.clusters), "clusters payload must be a list");
  assert.equal(clustersBody.clusters.length, 0, "demo seed deliberately creates no clusters");
  ok(`${user.label}: GET /api/v1/clusters 200 (tenant membership + RLS, empty list)`);
}

// --- Negative cases ------------------------------------------------------------
const noToken = await apiGet("/api/v1/me", null);
assert.equal(noToken.status, 401, "missing token must be 401");
ok("negative: missing access token rejected (401)");

const invalidToken = await apiGet("/api/v1/me", "invalid.token.value");
assert.equal(invalidToken.status, 401, "malformed token must be 401");
ok("negative: invalid token rejected (401)");

const viewerToken = tokensByLabel.customer_viewer;
const [h, , s] = viewerToken.split(".");
const viewerPayload = decodePayload(viewerToken);
const forged = `${h}.${Buffer.from(JSON.stringify({ ...viewerPayload, role: "provider_admin" })).toString("base64url")}.${s}`;
const forgedRes = await apiGet("/api/v1/me", forged);
assert.equal(forgedRes.status, 401, "tampered token must be 401");
ok("negative: tampered token rejected (401)");

const viewerPost = await fetch(`${API_BASE}/api/v1/clusters/${NONEXISTENT_CLUSTER_ID}/drift-baselines`, {
  method: "POST",
  headers: {
    Authorization: `Bearer ${viewerToken}`,
    "Content-Type": "application/json",
    Accept: "application/json",
  },
  body: JSON.stringify({}),
  redirect: "manual",
});
assert.equal(viewerPost.status, 403, `customer_viewer must not create drift baselines (got ${viewerPost.status})`);
ok("negative: customer_viewer admin operation rejected (403)");

console.log(`Keycloak+API+PostgreSQL local OIDC e2e: PASS (${passed} checks)`);
