import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { createServer } from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import next from "next";

const appDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const loginFlows = new Map();
const tokenRequests = [];
const apiRequests = [];
const signingKey = generateKeyPairSync("rsa", { modulusLength: 2048 });
const wrongSigningKey = generateKeyPairSync("rsa", { modulusLength: 2048 });
const signingJwk = {
  ...signingKey.publicKey.export({ format: "jwk" }),
  alg: "RS256",
  kid: "test-idp-key",
  use: "sig",
};

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.removeListener("error", reject);
      resolve(server.address().port);
    });
  });
}

function close(server) {
  return new Promise((resolve, reject) => {
    server.close((error) => (error ? reject(error) : resolve()));
  });
}

function cookiePairs(response) {
  const lines = response.headers.getSetCookie?.() ?? [response.headers.get("set-cookie") ?? ""];
  return lines.map((line) => line.split(";", 1)[0]).filter(Boolean);
}

function cookieValue(cookies, name) {
  const prefix = `${name}=`;
  const pair = cookies.find((item) => item.startsWith(prefix));
  assert.ok(pair, `missing ${name} cookie`);
  return pair.slice(prefix.length);
}

function cookieHeader(cookies) {
  return cookies.map((cookie) => cookie.split(";", 1)[0]).join("; ");
}

function signedToken(payload, privateKey = signingKey.privateKey) {
  const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT", kid: "test-idp-key" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const input = `${header}.${body}`;
  return `${input}.${sign("RSA-SHA256", Buffer.from(input), privateKey).toString("base64url")}`;
}

const provider = createServer(async (request, response) => {
  if (request.method === "GET" && request.url === "/jwks") {
    response.writeHead(200, { "Content-Type": "application/json" });
    response.end(JSON.stringify({ keys: [signingJwk] }));
    return;
  }
  if (request.method !== "POST" || request.url !== "/token") {
    response.writeHead(404).end();
    return;
  }
  const chunks = [];
  for await (const chunk of request) chunks.push(chunk);
  const form = new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
  const code = form.get("code") ?? "";
  const flow = loginFlows.get(code);
  tokenRequests.push({ code, form });
  if (code === "redirect") {
    response.writeHead(302, { Location: "/collect" }).end();
    return;
  }
  if (!flow) {
    response.writeHead(400).end();
    return;
  }
  const actualChallenge = createHash("sha256").update(form.get("code_verifier") ?? "").digest("base64url");
  if (actualChallenge !== flow.challenge) {
    response.writeHead(400).end();
    return;
  }
  if (code === "access-only") {
    response.writeHead(200, { "Content-Type": "application/json" });
    response.end(JSON.stringify({
      access_token: signedToken({ iss: "https://idp.example.test/", aud: "kubeservice-api" }),
      expires_in: 300,
    }));
    return;
  }
  if (code === "id-only") {
    response.writeHead(200, { "Content-Type": "application/json" });
    response.end(JSON.stringify({
      id_token: signedToken({
        iss: "https://issuer.example.test/",
        aud: "test-client",
        nonce: flow.nonce,
      }),
      expires_in: 300,
    }));
    return;
  }
  const nonce = code === "wrong-nonce"
    ? "not-the-issued-nonce"
    : code === "bad-nonce-type" ? 42 : flow.nonce;
  const idTokenPayload = {
    iss: code === "wrong-issuer" ? "https://attacker.example.test/" : "https://idp.example.test/",
    aud: code === "wrong-audience"
      ? "another-client"
      : code === "wrong-authorized-party" ? ["test-client", "another-client"] : "test-client",
    ...(code === "wrong-authorized-party" ? { azp: "another-client" } : {}),
    sub: code === "missing-subject" ? undefined : "test-subject",
    iat: Math.floor(Date.now() / 1000),
    exp: code === "expired-id-token"
      ? Math.floor(Date.now() / 1000) - 60
      : Math.floor(Date.now() / 1000) + 300,
    nonce,
  };
  response.writeHead(200, { "Content-Type": "application/json" });
  response.end(JSON.stringify({
    id_token: signedToken(idTokenPayload, code === "bad-signature" ? wrongSigningKey.privateKey : signingKey.privateKey),
    access_token: signedToken({
      iss: "https://idp.example.test/",
      aud: "kubeservice-api",
      sub: "test-subject",
      exp: Math.floor(Date.now() / 1000) + 300,
      token_use: "access",
    }),
    expires_in: 300,
  }));
});

const api = createServer(async (request, response) => {
  const chunks = [];
  for await (const chunk of request) chunks.push(chunk);
  apiRequests.push({
    method: request.method,
    url: request.url,
    authorization: request.headers.authorization,
    body: Buffer.concat(chunks).toString("utf8"),
  });
  response.writeHead(200, { "Content-Type": "application/json" });
  response.end(JSON.stringify({ user: "test" }));
});

let nextApp;
let nextServer;
let providerStarted = false;
let apiStarted = false;

try {
  const providerPort = await listen(provider);
  providerStarted = true;
  const apiPort = await listen(api);
  apiStarted = true;
  const nextPort = await new Promise((resolve, reject) => {
    const probe = createServer();
    probe.once("error", reject);
    probe.listen(0, "127.0.0.1", () => {
      const { port } = probe.address();
      probe.close((error) => (error ? reject(error) : resolve(port)));
    });
  });
  const localAppOrigin = `http://127.0.0.1:${nextPort}`;
  const appOrigin = "https://app.example.test";
  const providerOrigin = "https://idp.example.test";
  const apiOrigin = "https://api.example.test";
  process.env.APP_BASE_URL = appOrigin;
  process.env.OIDC_AUTHORIZATION_ENDPOINT = `${providerOrigin}/authorize`;
  process.env.OIDC_TOKEN_ENDPOINT = `${providerOrigin}/token`;
  process.env.OIDC_ISSUER = `${providerOrigin}/`;
  process.env.OIDC_JWKS_URI = `${providerOrigin}/jwks`;
  process.env.OIDC_CLIENT_ID = "test-client";
  process.env.API_BASE_URL = apiOrigin;
  const nativeFetch = globalThis.fetch;
  globalThis.fetch = (input, init) => {
    const requestUrl = input instanceof URL
      ? input
      : new URL(typeof input === "string" ? input : input.url);
    if (requestUrl.origin === appOrigin) {
      return nativeFetch(new URL(requestUrl.pathname + requestUrl.search, localAppOrigin), init);
    }
    if (requestUrl.origin === providerOrigin) {
      return nativeFetch(new URL(requestUrl.pathname + requestUrl.search, `http://127.0.0.1:${providerPort}`), init);
    }
    if (requestUrl.origin === apiOrigin) {
      return nativeFetch(new URL(requestUrl.pathname + requestUrl.search, `http://127.0.0.1:${apiPort}`), init);
    }
    return nativeFetch(input, init);
  };

  nextApp = next({
    dev: false,
    dir: appDir,
    hostname: "127.0.0.1",
    port: nextPort,
    quiet: true,
  });
  await nextApp.prepare();
  nextServer = createServer((request, response) => nextApp.getRequestHandler()(request, response));
  await new Promise((resolve, reject) => {
    nextServer.once("error", reject);
    nextServer.listen(nextPort, "127.0.0.1", resolve);
  });
  assert.equal(process.env.NODE_ENV, "production");

  const configuredAppBase = process.env.APP_BASE_URL;
  process.env.APP_BASE_URL = localAppOrigin;
  const insecureApp = await fetch(`${appOrigin}/api/auth/login`, { redirect: "manual" });
  assert.equal(new URL(insecureApp.headers.get("location")).searchParams.get("error"), "not-configured");
  process.env.APP_BASE_URL = configuredAppBase;

  const configuredTokenEndpoint = process.env.OIDC_TOKEN_ENDPOINT;
  process.env.OIDC_TOKEN_ENDPOINT = `http://127.0.0.1:${providerPort}/token`;
  const insecureProvider = await fetch(`${appOrigin}/api/auth/login`, { redirect: "manual" });
  assert.equal(new URL(insecureProvider.headers.get("location")).searchParams.get("error"), "not-configured");
  process.env.OIDC_TOKEN_ENDPOINT = configuredTokenEndpoint;
  const configuredAuthorizationEndpoint = process.env.OIDC_AUTHORIZATION_ENDPOINT;
  process.env.OIDC_AUTHORIZATION_ENDPOINT = `http://127.0.0.1:${providerPort}/authorize`;
  const insecureAuthorization = await fetch(`${appOrigin}/api/auth/login`, { redirect: "manual" });
  assert.equal(new URL(insecureAuthorization.headers.get("location")).searchParams.get("error"), "not-configured");
  process.env.OIDC_AUTHORIZATION_ENDPOINT = configuredAuthorizationEndpoint;
  const configuredJwksUri = process.env.OIDC_JWKS_URI;
  process.env.OIDC_JWKS_URI = `http://127.0.0.1:${providerPort}/jwks`;
  const insecureJwks = await fetch(`${appOrigin}/api/auth/login`, { redirect: "manual" });
  assert.equal(new URL(insecureJwks.headers.get("location")).searchParams.get("error"), "not-configured");
  process.env.OIDC_JWKS_URI = configuredJwksUri;

  async function beginLogin(code) {
    const response = await fetch(`${appOrigin}/api/auth/login`, { redirect: "manual" });
    assert.equal(response.status, 307);
    const authorization = new URL(response.headers.get("location"));
    assert.equal(authorization.searchParams.get("response_type"), "code");
    assert.equal(authorization.searchParams.get("client_id"), "test-client");
    assert.equal(authorization.searchParams.get("redirect_uri"), `${appOrigin}/api/auth/callback`);
    assert.equal(authorization.searchParams.get("code_challenge_method"), "S256");
    const issued = cookiePairs(response);
    const verifier = cookieValue(issued, "ksr_oidc_verifier");
    const challenge = authorization.searchParams.get("code_challenge");
    assert.equal(challenge, createHash("sha256").update(verifier).digest("base64url"));
    assert.notEqual(challenge, verifier);
    for (const name of ["ksr_oidc_state", "ksr_oidc_nonce", "ksr_oidc_verifier"]) {
      const header = response.headers.getSetCookie().find((item) => item.startsWith(`${name}=`));
      assert.match(header, /HttpOnly/i);
      assert.match(header, /SameSite=lax/i);
      assert.match(header, /Secure/i);
      assert.match(header, /Path=\/api\/auth\/callback/i);
    }
    const state = authorization.searchParams.get("state");
    const nonce = authorization.searchParams.get("nonce");
    assert.ok(state && nonce);
    loginFlows.set(code, { nonce, challenge });
    return { state, issued };
  }

  const stateFlow = await beginLogin("state-check");
  const beforeStateFailure = tokenRequests.length;
  const badState = await fetch(
    `${appOrigin}/api/auth/callback?code=state-check&state=wrong-state`,
    { headers: { Cookie: cookieHeader(stateFlow.issued) }, redirect: "manual" },
  );
  assert.equal(new URL(badState.headers.get("location")).searchParams.get("error"), "callback");
  assert.equal(tokenRequests.length, beforeStateFailure, "state mismatch must not exchange the authorization code");

  const nonceFlow = await beginLogin("wrong-nonce");
  const badNonce = await fetch(
    `${appOrigin}/api/auth/callback?code=wrong-nonce&state=${encodeURIComponent(nonceFlow.state)}`,
    { headers: { Cookie: cookieHeader(nonceFlow.issued) }, redirect: "manual" },
  );
  assert.equal(new URL(badNonce.headers.get("location")).searchParams.get("error"), "callback");
  assert.ok(!cookiePairs(badNonce).some((item) => item.startsWith("ksr_access_token=")));

  const nonceTypeFlow = await beginLogin("bad-nonce-type");
  const badNonceType = await fetch(
    `${appOrigin}/api/auth/callback?code=bad-nonce-type&state=${encodeURIComponent(nonceTypeFlow.state)}`,
    { headers: { Cookie: cookieHeader(nonceTypeFlow.issued) }, redirect: "manual" },
  );
  assert.equal(new URL(badNonceType.headers.get("location")).searchParams.get("error"), "callback");
  assert.ok(!cookiePairs(badNonceType).some((item) => item.startsWith("ksr_access_token=")));

  for (const code of [
    "bad-signature",
    "wrong-issuer",
    "wrong-audience",
    "wrong-authorized-party",
    "missing-subject",
    "expired-id-token",
  ]) {
    const flow = await beginLogin(code);
    const rejected = await fetch(
      `${appOrigin}/api/auth/callback?code=${code}&state=${encodeURIComponent(flow.state)}`,
      { headers: { Cookie: cookieHeader(flow.issued) }, redirect: "manual" },
    );
    assert.equal(new URL(rejected.headers.get("location")).searchParams.get("error"), "callback");
    assert.ok(!cookiePairs(rejected).some((item) => item.startsWith("ksr_access_token=")));
  }

  const accessOnlyFlow = await beginLogin("access-only");
  const accessOnly = await fetch(
    `${appOrigin}/api/auth/callback?code=access-only&state=${encodeURIComponent(accessOnlyFlow.state)}`,
    { headers: { Cookie: cookieHeader(accessOnlyFlow.issued) }, redirect: "manual" },
  );
  assert.equal(new URL(accessOnly.headers.get("location")).searchParams.get("error"), "exchange");
  assert.ok(!cookiePairs(accessOnly).some((item) => item.startsWith("ksr_access_token=")));

  const idOnlyFlow = await beginLogin("id-only");
  const idOnly = await fetch(
    `${appOrigin}/api/auth/callback?code=id-only&state=${encodeURIComponent(idOnlyFlow.state)}`,
    { headers: { Cookie: cookieHeader(idOnlyFlow.issued) }, redirect: "manual" },
  );
  assert.equal(new URL(idOnly.headers.get("location")).searchParams.get("error"), "exchange");
  assert.ok(!cookiePairs(idOnly).some((item) => item.startsWith("ksr_access_token=")));

  const redirectFlow = await beginLogin("redirect");
  const redirect = await fetch(
    `${appOrigin}/api/auth/callback?code=redirect&state=${encodeURIComponent(redirectFlow.state)}`,
    { headers: { Cookie: cookieHeader(redirectFlow.issued) }, redirect: "manual" },
  );
  assert.equal(new URL(redirect.headers.get("location")).searchParams.get("error"), "exchange");
  assert.ok(!cookiePairs(redirect).some((item) => item.startsWith("ksr_access_token=")));

  const validFlow = await beginLogin("valid");
  const callback = await fetch(
    `${appOrigin}/api/auth/callback?code=valid&state=${encodeURIComponent(validFlow.state)}`,
    { headers: { Cookie: cookieHeader(validFlow.issued) }, redirect: "manual" },
  );
  assert.equal(callback.status, 307);
  assert.equal(callback.headers.get("location"), `${appOrigin}/`);
  const sessionCookies = cookiePairs(callback);
  const accessToken = cookieValue(sessionCookies, "ksr_access_token");
  const sessionCookie = callback.headers.getSetCookie().find((item) => item.startsWith("ksr_access_token="));
  assert.match(sessionCookie, /HttpOnly/i);
  assert.match(sessionCookie, /SameSite=lax/i);
  assert.match(sessionCookie, /Secure/i);
  assert.match(sessionCookie, /Path=\//i);
  assert.ok(callback.headers.getSetCookie().some((item) => item.startsWith("ksr_oidc_state=;") && item.includes("Path=/api/auth/callback")));
  const exchanged = tokenRequests.find((item) => item.code === "valid");
  assert.equal(exchanged.form.get("grant_type"), "authorization_code");
  assert.equal(exchanged.form.get("client_id"), "test-client");

  const proxyResponse = await fetch(`${appOrigin}/api/backend/api/v1/me`, {
    headers: { Cookie: `ksr_access_token=${accessToken}` },
  });
  assert.equal(proxyResponse.status, 200);
  assert.equal(apiRequests.at(-1).url, "/api/v1/me");
  assert.equal(apiRequests.at(-1).authorization, `Bearer ${accessToken}`);
  const driftBaselineProxy = await fetch(`${appOrigin}/api/backend/api/v1/clusters/10000000-0000-4000-8000-000000000001/drift-baselines`, {
    method: "POST",
    headers: {
      Cookie: `ksr_access_token=${accessToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ deployments: [] }),
  });
  assert.equal(driftBaselineProxy.status, 200);
  assert.equal(apiRequests.at(-1).method, "POST");
  assert.equal(apiRequests.at(-1).url, "/api/v1/clusters/10000000-0000-4000-8000-000000000001/drift-baselines");
  assert.equal(apiRequests.at(-1).body, JSON.stringify({ deployments: [] }));
  const credentialCreateProxy = await fetch(`${appOrigin}/api/backend/api/v1/clusters/10000000-0000-4000-8000-000000000001/collector-credentials`, {
    method: "POST",
    headers: {
      Cookie: `ksr_access_token=${accessToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ expires_in_days: 30 }),
  });
  assert.equal(credentialCreateProxy.status, 200);
  assert.equal(apiRequests.at(-1).method, "POST");
  assert.equal(apiRequests.at(-1).url, "/api/v1/clusters/10000000-0000-4000-8000-000000000001/collector-credentials");
  assert.equal(apiRequests.at(-1).body, JSON.stringify({ expires_in_days: 30 }));
  assert.equal(apiRequests.at(-1).authorization, `Bearer ${accessToken}`);
  const credentialRevokeProxy = await fetch(`${appOrigin}/api/backend/api/v1/clusters/10000000-0000-4000-8000-000000000001/collector-credentials/20000000-0000-4000-8000-000000000001`, {
    method: "DELETE",
    headers: { Cookie: `ksr_access_token=${accessToken}` },
  });
  assert.equal(credentialRevokeProxy.status, 200);
  assert.equal(apiRequests.at(-1).method, "DELETE");
  assert.equal(apiRequests.at(-1).url, "/api/v1/clusters/10000000-0000-4000-8000-000000000001/collector-credentials/20000000-0000-4000-8000-000000000001");
  const requestsBeforeCredentialNegatives = apiRequests.length;
  const credentialListGet = await fetch(`${appOrigin}/api/backend/api/v1/clusters/10000000-0000-4000-8000-000000000001/collector-credentials`, {
    headers: { Cookie: `ksr_access_token=${accessToken}` },
  });
  assert.equal(credentialListGet.status, 404);
  const credentialBadClusterPost = await fetch(`${appOrigin}/api/backend/api/v1/clusters/not-a-uuid/collector-credentials`, {
    method: "POST",
    headers: {
      Cookie: `ksr_access_token=${accessToken}`,
      "Content-Type": "application/json",
    },
    body: "{}",
  });
  assert.equal(credentialBadClusterPost.status, 404);
  const credentialBadIdDelete = await fetch(`${appOrigin}/api/backend/api/v1/clusters/10000000-0000-4000-8000-000000000001/collector-credentials/not-a-uuid`, {
    method: "DELETE",
    headers: { Cookie: `ksr_access_token=${accessToken}` },
  });
  assert.equal(credentialBadIdDelete.status, 404);
  const credentialUnauthenticatedDelete = await fetch(`${appOrigin}/api/backend/api/v1/clusters/10000000-0000-4000-8000-000000000001/collector-credentials/20000000-0000-4000-8000-000000000001`, {
    method: "DELETE",
  });
  assert.equal(credentialUnauthenticatedDelete.status, 401);
  assert.equal(apiRequests.length, requestsBeforeCredentialNegatives, "disallowed or unauthenticated collector-credential BFF requests must not reach the API");
  const requestsBeforeDisallowedPost = apiRequests.length;
  const disallowedPost = await fetch(`${appOrigin}/api/backend/api/v1/admin`, {
    method: "POST",
    headers: {
      Cookie: `ksr_access_token=${accessToken}`,
      "Content-Type": "application/json",
    },
    body: "{}",
  });
  assert.equal(disallowedPost.status, 404);
  assert.equal(apiRequests.length, requestsBeforeDisallowedPost, "disallowed POST paths must not reach the API");
  const configuredApiBase = process.env.API_BASE_URL;
  process.env.API_BASE_URL = `http://127.0.0.1:${apiPort}`;
  const requestsBeforeInsecureApi = apiRequests.length;
  const insecureApi = await fetch(`${appOrigin}/api/backend/api/v1/me`, {
    headers: { Cookie: `ksr_access_token=${accessToken}` },
  });
  assert.equal(insecureApi.status, 503);
  assert.equal(apiRequests.length, requestsBeforeInsecureApi, "production must not send bearer tokens over HTTP");
  process.env.API_BASE_URL = `${apiOrigin}?unexpected=1`;
  const queryApiBase = await fetch(`${appOrigin}/api/backend/api/v1/me`, {
    headers: { Cookie: `ksr_access_token=${accessToken}` },
  });
  assert.equal(queryApiBase.status, 503);
  assert.equal(apiRequests.length, requestsBeforeInsecureApi, "production must reject API base URLs with query strings");
  process.env.API_BASE_URL = "https://user:password@api.example.test";
  const credentialApiBase = await fetch(`${appOrigin}/api/backend/api/v1/me`, {
    headers: { Cookie: `ksr_access_token=${accessToken}` },
  });
  assert.equal(credentialApiBase.status, 503);
  assert.equal(apiRequests.length, requestsBeforeInsecureApi, "production must reject API base URLs with credentials");
  process.env.API_BASE_URL = configuredApiBase;
  const allowlistedOnly = await fetch(`${appOrigin}/api/backend/api/v1/admin`, {
    headers: { Cookie: `ksr_access_token=${accessToken}` },
  });
  assert.equal(allowlistedOnly.status, 404);
  assert.equal(apiRequests.length, requestsBeforeDisallowedPost, "disallowed BFF paths must not reach the API");

  const logout = await fetch(`${appOrigin}/api/auth/logout`, {
    method: "POST",
    headers: { Origin: appOrigin, Cookie: `ksr_access_token=${accessToken}` },
  });
  assert.equal(logout.status, 200);
  const deletedSessionCookie = logout.headers.getSetCookie().find((item) => item.startsWith("ksr_access_token="));
  assert.ok(deletedSessionCookie);
  assert.match(deletedSessionCookie, /Path=\//i);
  assert.match(deletedSessionCookie, /Max-Age=0/i);

  const forbiddenLogout = await fetch(`${appOrigin}/api/auth/logout`, {
    method: "POST",
    headers: { Origin: "http://attacker.example", Cookie: `ksr_access_token=${accessToken}` },
  });
  assert.equal(forbiddenLogout.status, 403);

  const unauthenticatedProxy = await fetch(`${appOrigin}/api/backend/api/v1/me`);
  assert.equal(unauthenticatedProxy.status, 401);
  assert.equal(apiRequests.length, requestsBeforeDisallowedPost, "unauthenticated proxy request must not reach the API");
  console.log("OIDC PKCE, state/nonce, API access-token exchange, BFF proxy (incl. collector-credential POST/DELETE allowlist), and logout tests: PASS");
} finally {
  if (nextServer?.listening) await close(nextServer);
  if (nextApp) await nextApp.close();
  if (apiStarted) await close(api);
  if (providerStarted) await close(provider);
}
