// CI smoke test: local Keycloak OIDC (deploy/keycloak + compose.local.yml).
//
// Performs REAL authorization-code flows against a running local
// Keycloak (public client, PKCE S256, state + nonce), verifies the
// returned ID/access tokens against the realm JWKS with
// node:crypto (RS256 signature, issuer, audience, expiry), and
// asserts the tenant claims the API requires. Negative cases: PKCE
// is required, a wrong code_verifier is rejected, a wrong password
// does not yield a code, and a tampered token payload fails
// signature verification.
//
// This is a protocol-level login (HTTP form posting to Keycloak's
// login page), not a browser. The browser/UI path is covered by
// app/scripts/test-oidc-flow.mjs (mock IdP) and the Go verifier /
// tenanttx tests (signed fixtures + PostgreSQL integration).
//
// Environment:
//   KEYCLOAK_BASE_URL (default http://127.0.0.1:8180; transport only --
//   the issuer asserted everywhere remains http://localhost:8180,
//   matching KC_HOSTNAME in compose.local.yml)
//   KEYCLOAK_DEMO_PROVIDER_ADMIN_PASSWORD     (required)
//   KEYCLOAK_DEMO_PROVIDER_OPERATOR_PASSWORD  (required)
//   KEYCLOAK_DEMO_CUSTOMER_VIEWER_PASSWORD    (required)
// No third-party dependencies: Node >= 20 built-ins only.
import assert from "node:assert/strict";
import { createHash, createPublicKey, randomBytes, verify as cryptoVerify, constants } from "node:crypto";

const BASE = (process.env.KEYCLOAK_BASE_URL || "http://127.0.0.1:8180").replace(/\/$/, "");
const REALM = "kubeservice-local";
// Issuer as minted by Keycloak (KC_HOSTNAME=http://localhost:8180).
// Transport may go to 127.0.0.1 (Docker publishes IPv4 loopback only;
// Node fetch to "localhost" can resolve ::1 and never fall back),
// but issuer/audience assertions always use this exact string.
const ISSUER = `http://localhost:8180/realms/${REALM}`;

function transportUrl(url) {
  const u = new URL(url);
  const b = new URL(BASE);
  u.protocol = b.protocol;
  u.host = b.host;
  return u;
}
const CLIENT_ID = "kubeservice-local-app";
const REDIRECT_URI = "http://localhost:3000/api/auth/callback";
const API_AUDIENCE = "kubeservice-api";
const DEMO_PROVIDER_ID = "a1000000-0000-4000-8000-000000000001";
const DEMO_CUSTOMER_ID = "a1000000-0000-4000-8000-000000000002";

const USERS = [
  {
    label: "provider_admin",
    username: "admin@kubeservice.local",
    passwordEnv: "KEYCLOAK_DEMO_PROVIDER_ADMIN_PASSWORD",
    sub: "b1000000-0000-4001-8000-000000000001",
    role: "provider_admin",
    customerId: undefined,
  },
  {
    label: "provider_operator",
    username: "operator@kubeservice.local",
    passwordEnv: "KEYCLOAK_DEMO_PROVIDER_OPERATOR_PASSWORD",
    sub: "b1000000-0000-4001-8000-000000000002",
    role: "provider_operator",
    customerId: undefined,
  },
  {
    label: "customer_viewer",
    username: "viewer@kubeservice.local",
    passwordEnv: "KEYCLOAK_DEMO_CUSTOMER_VIEWER_PASSWORD",
    sub: "b1000000-0000-4001-8000-000000000003",
    role: "customer_viewer",
    customerId: DEMO_CUSTOMER_ID,
  },
];

let passed = 0;
function ok(message) {
  passed += 1;
  console.log(`PASS: ${message}`);
}

function cookiePairs(response) {
  const lines = response.headers.getSetCookie?.() ?? [response.headers.get("set-cookie") ?? ""];
  return lines.map((line) => line.split(";", 1)[0]).filter(Boolean);
}

async function fetchDiscovery() {
  const url = `${ISSUER}/.well-known/openid-configuration`;
  const deadline = Date.now() + 180_000;
  let lastError = "";
  while (Date.now() < deadline) {
    try {
      const res = await fetch(transportUrl(url), { redirect: "manual" });
      if (res.ok) return await res.json();
      const body = (await res.text()).replace(/\s+/g, " ").slice(0, 200);
      lastError = `HTTP ${res.status} ${body}`;
    } catch (err) {
      const cause = err?.cause;
      lastError = [cause?.code, cause?.message, String(err)].filter(Boolean).join(" ");
    }
    await new Promise((r) => setTimeout(r, 3000));
  }
  throw new Error(`discovery endpoint did not become ready: ${lastError} (${url})`);
}

function b64urlDecode(segment) {
  return Buffer.from(segment, "base64url").toString("utf8");
}

function signatureValid(token, jwks) {
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  const header = JSON.parse(b64urlDecode(parts[0]));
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

function decodePayload(token) {
  return JSON.parse(b64urlDecode(token.split(".")[1]));
}

function assertTokenClaims(token, jwks, { audience, nonce } = {}) {
  const payload = decodePayload(token);
  assert.equal(signatureValid(token, jwks), true, "signature must verify against realm JWKS");
  assert.equal(payload.iss, ISSUER, "issuer must match exactly");
  const auds = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  assert.ok(auds.includes(audience), `aud must contain ${audience}, got ${JSON.stringify(payload.aud)}`);
  assert.ok(payload.exp > Math.floor(Date.now() / 1000), "token must not be expired");
  if (nonce !== undefined) assert.equal(payload.nonce, nonce, "nonce claim must echo the request nonce");
  return payload;
}

// Runs the browser-equivalent authorization-code login against
// Keycloak's HTML login form and returns { code, state } from the
// redirect, or the raw response when no code was issued.
async function loginForCode({ username, password, usePkce = true }) {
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
  if (usePkce) {
    authUrl.searchParams.set("code_challenge", challenge);
    authUrl.searchParams.set("code_challenge_method", "S256");
  }

  const page = await fetch(authUrl, { redirect: "manual" });
  // PKCE is enforced by the client configuration: without a
  // challenge Keycloak must refuse (error redirect or 400), never
  // render a usable login form flow.
  if (!usePkce) {
    const location = page.headers.get("location") || "";
    assert.ok(
      page.status === 400 || location.includes("error="),
      `authorization without PKCE must be rejected (got HTTP ${page.status})`,
    );
    return { rejected: true };
  }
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
    rejected: false,
    state,
    nonce,
    verifier,
    code: loc?.searchParams.get("code") || undefined,
    error: loc?.searchParams.get("error") || undefined,
    redirectState: loc?.searchParams.get("state") || undefined,
    status: post.status,
  };
}

async function exchangeCode({ code, verifier }) {
  return fetch(transportUrl(`${ISSUER}/protocol/openid-connect/token`), {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      client_id: CLIENT_ID,
      code,
      redirect_uri: REDIRECT_URI,
      code_verifier: verifier,
    }),
    redirect: "manual",
  });
}

const discovery = await fetchDiscovery();
assert.equal(discovery.issuer, ISSUER, "discovery issuer must be the configured localhost issuer");
assert.ok(discovery.authorization_endpoint?.startsWith(`${ISSUER}/`), "authorization endpoint under realm");
assert.ok(discovery.token_endpoint?.startsWith(`${ISSUER}/`), "token endpoint under realm");
assert.ok(discovery.jwks_uri?.startsWith(`${ISSUER}/`), "jwks_uri under realm");
assert.ok((discovery.code_challenge_methods_supported || []).includes("S256"), "S256 must be advertised");
assert.ok((discovery.id_token_signing_alg_values_supported || []).includes("RS256"), "RS256 must be advertised");
ok("OIDC discovery: issuer/endpoints/S256/RS256 correct");

const jwksRes = await fetch(transportUrl(discovery.jwks_uri), { redirect: "manual" });
assert.equal(jwksRes.status, 200, "JWKS endpoint must respond");
const jwks = await jwksRes.json();
assert.ok(jwks.keys?.some((k) => k.kty === "RSA" && k.kid), "JWKS must publish an RSA signing key");
ok("JWKS endpoint publishes an RSA signing key");

// PKCE is mandatory for this public client.
await loginForCode({ username: USERS[0].username, password: "unused", usePkce: false });
ok("PKCE required: authorization request without code_challenge rejected");

for (const user of USERS) {
  const password = process.env[user.passwordEnv];
  assert.ok(password, `${user.passwordEnv} must be set for the smoke test`);

  const login = await loginForCode({ username: user.username, password });
  assert.ok(login.code, `login for ${user.label} must redirect with a code (HTTP ${login.status}, error=${login.error})`);
  assert.equal(login.redirectState, login.state, "state must round-trip exactly");
  ok(`${user.label}: authorization-code login (state verified)`);

  const tokenRes = await exchangeCode({ code: login.code, verifier: login.verifier });
  assert.equal(tokenRes.status, 200, `token exchange for ${user.label} must succeed`);
  const tokens = await tokenRes.json();
  assert.ok(tokens.id_token && tokens.access_token, "both tokens must be issued");
  assert.equal(tokens.token_type, "Bearer");

  const idPayload = assertTokenClaims(tokens.id_token, jwks, { audience: CLIENT_ID, nonce: login.nonce });
  assert.equal(idPayload.sub, user.sub, `id_token sub must be the fixed demo user UUID (got ${idPayload.sub})`);
  const accessPayload = assertTokenClaims(tokens.access_token, jwks, { audience: API_AUDIENCE });
  assert.equal(accessPayload.sub, user.sub, `access_token sub must match (got ${accessPayload.sub})`);
  assert.equal(accessPayload.provider_id, DEMO_PROVIDER_ID, `provider_id claim from protocol mapper (got ${accessPayload.provider_id})`);
  assert.equal(accessPayload.role, user.role, `role claim from protocol mapper (got ${accessPayload.role})`);
  if (user.customerId) {
    assert.equal(accessPayload.customer_id, user.customerId, `customer_id claim for viewer (got ${accessPayload.customer_id})`);
  } else {
    assert.equal(accessPayload.customer_id, undefined, "provider users carry no customer_id claim");
  }
  ok(`${user.label}: tokens verify (signature/iss/aud/exp/nonce) and tenant claims are correct`);

  // Tampered payload (role escalation) must fail signature checks.
  const [h, , s] = tokens.access_token.split(".");
  const forgedPayload = {
    ...accessPayload,
    role: accessPayload.role === "provider_admin" ? "customer_viewer" : "provider_admin",
  };
  const forged = `${h}.${Buffer.from(JSON.stringify(forgedPayload)).toString("base64url")}.${s}`;
  assert.equal(signatureValid(forged, jwks), false, "tampered payload must not verify");
  ok(`${user.label}: tampered access token rejected`);
}

// Wrong PKCE verifier must be rejected at the token endpoint.
{
  const user = USERS[1];
  const login = await loginForCode({ username: user.username, password: process.env[user.passwordEnv] });
  assert.ok(login.code, "fresh code for wrong-verifier case");
  const res = await exchangeCode({ code: login.code, verifier: "not-the-issued-verifier-value-for-pkce-test" });
  assert.equal(res.status, 400, "wrong code_verifier must be rejected with 400");
  ok("PKCE verified: wrong code_verifier rejected at token endpoint");
}

// Wrong password must not yield an authorization code.
{
  const user = USERS[2];
  const login = await loginForCode({ username: user.username, password: `${process.env[user.passwordEnv]}-wrong` });
  assert.ok(!login.code, "wrong password must not produce a code");
  ok("wrong password rejected (no authorization code issued)");
}

console.log(`Keycloak local OIDC smoke: PASS (${passed} checks)`);
