#!/usr/bin/env node
// Phase 4 live verification: disposable Kind cluster -> least-
// privilege RBAC -> real collector -> Go ingestion API ->
// PostgreSQL persistence + RLS -> provider_admin dashboard.
//
// This harness creates its own throwaway Kind cluster (never an
// existing context), its own Compose project ("ksr-phase4") with
// its own ports/volumes, one synthetic "LOCAL TEST ONLY" cluster
// record under the seeded demo tenant, and one short-lived
// collector credential. Everything it creates is removed again at
// the end (credential revoked first). It never prints kubeconfig
// contents, tokens, passwords, or the raw collector credential;
// the raw credential is written only to
// .local/collector/kubeservice-credential (mode 0600) for the
// collector processes to read.
//
// Topology notes (local/CI only):
//   * Collector -> Kubernetes API: HTTPS with the cluster CA from
//     the generated kubeconfig (never InsecureSkipVerify).
//   * Host collector binary -> Go API: plain HTTP on loopback with
//     KUBESERVICE_ALLOW_INSECURE_HTTP=true. The Go API serves
//     plain HTTP locally (no TLS listener), and the delivery
//     client permits HTTP only for loopback IPs / the Compose
//     service name when the flag is set. This exception is
//     confined to this local topology; production stays HTTPS.
//   * In-cluster collector pod -> Go API: HTTPS to a throwaway
//     TLS-terminating proxy container (scripts/tests/
//     phase4-tls-proxy.py) that shares the Kind network (pod
//     reaches it by container name) and the Compose network
//     (forwards to http://api:8080). The throwaway CA reaches the
//     pod through a Kubernetes Secret, exactly like a real
//     deployment with a private CA. No InsecureSkipVerify.
//
// Run: node scripts/tests/phase4-kind-e2e.mjs
// Requires: Docker Engine/Desktop, Go >= 1.26 (host collector
// build), Node >= 20, plus kind/kubectl/helm/openssl (the first
// three are downloaded into .local/phase4/bin when missing;
// openssl is only needed for the in-cluster pod section).
// Environment:
//   PHASE4_REQUIRE_INCLUSTER=1  treat a skipped in-cluster pod
//                               section as failure (CI sets this)
//   PHASE4_KIND_VERSION / PHASE4_KUBECTL_VERSION /
//   PHASE4_HELM_VERSION         tool version pins (defaults below)
//   <existing demo/stack env>   respected when already set
// Node >= 20 built-ins only (plus the CLIs above).
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import fs from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const WORK = path.join(ROOT, ".local", "phase4");
const BIN = path.join(WORK, "bin");
const CERTS = path.join(WORK, "certs");
const LOGS = path.join(WORK, "logs");
const KUBECONFIG_FILE = path.join(WORK, "kubeconfig");
const KIND_CONFIG_FILE = path.join(WORK, "kind-config.yaml");
const COMPOSE_OVERRIDE_FILE = path.join(WORK, "compose.override.yml");
const SA_TOKEN_FILE = path.join(WORK, "sa-token");
const CREDENTIAL_FILE = path.join(ROOT, ".local", "collector", "kubeservice-credential");
const COLLECTOR_BIN = path.join(WORK, process.platform === "win32" ? "collector-bin.exe" : "collector-bin");
const HOST_COLLECTOR_VERSION = "phase4-host-e2e";
const POD_COLLECTOR_VERSION = "0.2.0"; // Chart appVersion

const KIND_VERSION = process.env.PHASE4_KIND_VERSION || "v0.33.0";
const KUBECTL_VERSION = process.env.PHASE4_KUBECTL_VERSION || "v1.38.0";
const HELM_VERSION = process.env.PHASE4_HELM_VERSION || "v4.3.3";
const REQUIRE_INCLUSTER = process.env.PHASE4_REQUIRE_INCLUSTER === "1";

const COMPOSE_PROJECT = "ksr-phase4";
const PG_HOST_PORT = process.env.PHASE4_PG_HOST_PORT || "45432";
const KC_HOST_PORT = "18180";
const API_HOST_PORT = "18080";
const PROXY_HOST_PORT = "8443";
const NEXT_PORT = "3000";
const API_BASE = `http://127.0.0.1:${API_HOST_PORT}`;
const KC_BASE = `http://127.0.0.1:${KC_HOST_PORT}`;
const ISSUER = `http://localhost:${KC_HOST_PORT}/realms/kubeservice-local`;
const NEXT_BASE = `http://localhost:${NEXT_PORT}`;
const DEMO_PROVIDER_ID = "a1000000-0000-4000-8000-000000000001";
const DEMO_CUSTOMER_ID = "a1000000-0000-4000-8000-000000000002";
const TEST_CLUSTER_NAME = "LOCAL TEST ONLY phase4 kind verification";
const COLLECTOR_NAMESPACE = "kubeservice-collector";
const HELM_RELEASE = "ksr";
const SA_NAME = "ksr-collector";

const state = {
  sections: [],
  failures: [],
  procs: [],
  clusterName: null,
  clusterId: null,
  gitVersion: null,
  credentialId: null,
  credentialRaw: null,
  credentialRevoked: false,
  tools: {},
  serverUrl: null,
  kubeCA: null,
};

function section(name, fn) {
  return async () => {
    try {
      const detail = await fn();
      state.sections.push({ name, status: "PASS", detail: detail || "" });
      console.log(`PASS: ${name}${detail ? ` — ${detail}` : ""}`);
    } catch (err) {
      state.sections.push({ name, status: "FAIL", detail: String(err?.message || err).slice(0, 400) });
      state.failures.push(`${name}: ${String(err?.message || err).slice(0, 400)}`);
      console.log(`FAIL: ${name} — ${String(err?.message || err).slice(0, 400)}`);
      throw err;
    }
  };
}

function skipSection(name, reason) {
  const status = REQUIRE_INCLUSTER ? "FAIL" : "SKIP";
  state.sections.push({ name, status, detail: reason });
  if (status === "FAIL") state.failures.push(`${name}: ${reason}`);
  console.log(`${status}: ${name} — ${reason}`);
}

function ok(message) {
  console.log(`PASS: ${message}`);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function findOnPath(binName) {
  const dirs = (process.env.PATH || "").split(path.delimiter).filter(Boolean);
  const candidates = process.platform === "win32"
    ? [binName, `${binName}.exe`, `${binName}.cmd`]
    : [binName];
  for (const dir of dirs) {
    for (const cand of candidates) {
      const full = path.join(dir, cand);
      try {
        if (fs.statSync(full).isFile()) return full;
      } catch { /* keep looking */ }
    }
  }
  return null;
}

function run(cmd, args, opts = {}) {
  const result = spawnSync(cmd, args, {
    cwd: opts.cwd || ROOT,
    env: opts.env || process.env,
    input: opts.input,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  });
  if (result.error) throw new Error(`${cmd} could not start: ${result.error.message}`);
  if (result.status !== 0) {
    const tail = [result.stdout, result.stderr].filter(Boolean).join("\n")
      .split("\n").filter((l) => l.trim()).slice(-6).join(" | ").slice(0, 600);
    throw new Error(`${cmd} ${args.slice(0, 2).join(" ")} exited ${result.status}: ${tail}`);
  }
  return (result.stdout || "").trim();
}

function runAllowFail(cmd, args, opts = {}) {
  const result = spawnSync(cmd, args, {
    cwd: opts.cwd || ROOT,
    env: opts.env || process.env,
    input: opts.input,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  });
  return { status: result.status ?? -1, stdout: (result.stdout || "").trim(), stderr: (result.stderr || "").trim() };
}

function spawnLogged(name, cmd, args, opts = {}) {
  fs.mkdirSync(LOGS, { recursive: true });
  const logFile = path.join(LOGS, `${name}.log`);
  const fd = fs.openSync(logFile, "a");
  const child = spawn(cmd, args, {
    cwd: opts.cwd || ROOT,
    env: { ...process.env, ...(opts.env || {}) },
    stdio: ["ignore", fd, fd],
    shell: process.platform === "win32" && (cmd.endsWith(".cmd") || cmd === "npm"),
  });
  child._logFile = logFile;
  state.procs.push(child);
  child.on("error", (err) => { child.spawnError = err; });
  return child;
}

function killTree(child) {
  if (!child || child.exitCode !== null) return;
  try {
    if (process.platform === "win32") {
      spawnSync("taskkill", ["/pid", String(child.pid), "/T", "/F"], { stdio: "ignore" });
    } else {
      child.kill("SIGTERM");
    }
  } catch { /* already gone */ }
}

async function waitForExit(child, timeoutMs) {
  if (child.exitCode !== null) return true;
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) return true;
    await sleep(250);
  }
  killTree(child);
  return child.exitCode !== null;
}

async function pollUntil(fn, timeoutMs, intervalMs, label) {
  const deadline = Date.now() + timeoutMs;
  let lastError = "";
  while (Date.now() < deadline) {
    try {
      const value = await fn();
      if (value) return value;
    } catch (err) {
      lastError = err?.cause?.code || err?.message || String(err);
    }
    await sleep(intervalMs);
  }
  throw new Error(`${label} did not become ready within ${Math.round(timeoutMs / 1000)}s${lastError ? ` (last: ${String(lastError).slice(0, 200)})` : ""}`);
}

async function fetchJson(url, opts = {}) {
  const res = await fetch(url, { redirect: "manual", ...opts });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* non-JSON body */ }
  return { status: res.status, json, text, headers: res.headers };
}

function httpsRequestWithCA(url, token) {
  return new Promise((resolve, reject) => {
    const req = https.request(url, {
      method: "GET",
      ca: state.kubeCA,
      headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
      timeout: 15000,
    }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const text = Buffer.concat(chunks).toString("utf8");
        let json = null;
        try { json = JSON.parse(text); } catch { /* ignore */ }
        resolve({ status: res.statusCode, json, text });
      });
    });
    req.on("error", reject);
    req.end();
  });
}

// ---------------------------------------------------------------------
// Stack environment (own Compose project + ports; nothing shared
// with a developer's running local stack).
// ---------------------------------------------------------------------
function genPassword() {
  return randomBytes(24).toString("base64").replace(/[^A-Za-z0-9]/g, "").slice(0, 24);
}

const stackEnv = {
  ...process.env,
  COMPOSE_PROJECT_NAME: COMPOSE_PROJECT,
  POSTGRES_PASSWORD: process.env.POSTGRES_PASSWORD || genPassword(),
  KUBESERVICE_APP_PASSWORD: process.env.KUBESERVICE_APP_PASSWORD || genPassword(),
  KEYCLOAK_ADMIN_PASSWORD: process.env.KEYCLOAK_ADMIN_PASSWORD || genPassword(),
  KEYCLOAK_DEMO_PROVIDER_ADMIN_PASSWORD: process.env.KEYCLOAK_DEMO_PROVIDER_ADMIN_PASSWORD || genPassword(),
  KEYCLOAK_DEMO_PROVIDER_OPERATOR_PASSWORD: process.env.KEYCLOAK_DEMO_PROVIDER_OPERATOR_PASSWORD || genPassword(),
  KEYCLOAK_DEMO_CUSTOMER_VIEWER_PASSWORD: process.env.KEYCLOAK_DEMO_CUSTOMER_VIEWER_PASSWORD || genPassword(),
  POSTGRES_HOST_PORT: PG_HOST_PORT,
  KEYCLOAK_HOST_PORT: KC_HOST_PORT,
};

function kubeEnv() {
  return { ...process.env, KUBECONFIG: KUBECONFIG_FILE };
}

function composeArgs(...extra) {
  return ["compose", "-f", "docker-compose.yml", "-f", "compose.local.yml", "-f", COMPOSE_OVERRIDE_FILE, "-p", COMPOSE_PROJECT, ...extra];
}

function composeRun(...extra) {
  return run("docker", composeArgs(...extra), { env: stackEnv });
}

function psql(sql, { user = "kubeservice", password } = {}) {
  const args = composeArgs("exec", "-T", ...(password ? ["-e", `PGPASSWORD=${password}`] : []),
    "postgres", "psql", "-U", user, "-d", "kubeservice", "-v", "ON_ERROR_STOP=1", "-q", "-t", "-A", "-c", sql);
  return run("docker", args, { env: stackEnv });
}

function psqlFile(filePath) {
  const sql = fs.readFileSync(filePath, "utf8");
  const args = composeArgs("exec", "-T", "postgres", "psql", "-U", "kubeservice", "-d", "kubeservice", "-v", "ON_ERROR_STOP=1", "-q");
  return run("docker", args, { env: stackEnv, input: sql });
}

function snapshotCount(collectorVersion) {
  const where = collectorVersion ? `WHERE collector_version = '${collectorVersion}'` : "";
  const out = psql(`SELECT count(*) FROM cluster_health_snapshots ${where};`);
  return Number.parseInt(out.trim().split("\n").pop(), 10);
}

// ---------------------------------------------------------------------
// Tool acquisition (kind/kubectl/helm into .local/phase4/bin).
// ---------------------------------------------------------------------
async function downloadTo(url, dest) {
  const res = await fetch(url, { redirect: "follow" });
  if (!res.ok) throw new Error(`download failed (HTTP ${res.status}): ${url}`);
  const buf = Buffer.from(await res.arrayBuffer());
  fs.writeFileSync(dest, buf);
  return buf.length;
}

function archName() {
  return process.arch === "arm64" ? "arm64" : "amd64";
}

async function ensureTool(name, version, download) {
  const onPath = findOnPath(name);
  if (onPath) { state.tools[name] = onPath; return onPath; }
  const local = path.join(BIN, process.platform === "win32" ? `${name}.exe` : name);
  if (fs.existsSync(local)) { state.tools[name] = local; return local; }
  fs.mkdirSync(BIN, { recursive: true });
  console.log(`INFO: ${name} not found; downloading ${version} into .local/phase4/bin`);
  await download(local);
  try { fs.chmodSync(local, 0o755); } catch { /* Windows */ }
  state.tools[name] = local;
  return local;
}

async function ensureTools() {
  const isWin = process.platform === "win32";
  const arch = archName();
  await ensureTool("kind", KIND_VERSION, async (dest) => {
    const asset = isWin ? `kind-windows-${arch}` : `kind-linux-${arch}`;
    await downloadTo(`https://github.com/kubernetes-sigs/kind/releases/download/${KIND_VERSION}/${asset}`, dest);
  });
  await ensureTool("kubectl", KUBECTL_VERSION, async (dest) => {
    const osName = isWin ? "windows" : "linux";
    const ext = isWin ? ".exe" : "";
    await downloadTo(`https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/${osName}/${arch}/${"kubectl"}${ext}`, dest);
  });
  await ensureTool("helm", HELM_VERSION, async (dest) => {
    const osName = isWin ? "windows" : "linux";
    const ext = isWin ? "zip" : "tar.gz";
    const asset = `helm-${HELM_VERSION}-${osName}-${arch}.${ext}`;
    const archive = path.join(BIN, asset);
    await downloadTo(`https://get.helm.sh/${asset}`, archive);
    const destDir = path.join(BIN, `helm-${osName}-${arch}`);
    runAllowFail("tar", ["-xf", archive, "-C", BIN]);
    const extracted = path.join(destDir, isWin ? "helm.exe" : "helm");
    fs.copyFileSync(extracted, dest);
    fs.rmSync(archive, { force: true });
  });
}

function kubectl(...args) {
  return run(state.tools.kubectl, ["--kubeconfig", KUBECONFIG_FILE, ...args], { env: kubeEnv() });
}

function kubectlAllowFail(...args) {
  return runAllowFail(state.tools.kubectl, ["--kubeconfig", KUBECONFIG_FILE, ...args], { env: kubeEnv() });
}

// ---------------------------------------------------------------------
// Keycloak protocol-level tokens (same helper shape as
// scripts/tests/keycloak-api-e2e.mjs).
// ---------------------------------------------------------------------
function cookieJarCapture(response, jar) {
  const lines = response.headers.getSetCookie?.() ?? [response.headers.get("set-cookie") ?? ""];
  for (const line of lines) {
    const pair = line.split(";")[0];
    const idx = pair.indexOf("=");
    if (idx > 0) jar.set(pair.slice(0, idx).trim(), pair.slice(idx + 1));
  }
}

function cookieHeader(jar) {
  return [...jar.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
}

// Keycloak requests go to the 127.0.0.1 transport host (the
// published port); the asserted issuer remains the localhost URL
// from KC_HOSTNAME. This mirrors the proven keycloak-api-e2e flow.
function kcTransport(url) {
  const u = new URL(url);
  const b = new URL(KC_BASE);
  u.protocol = b.protocol;
  u.host = b.host;
  return u;
}

function keycloakErrorSnippet(html) {
  const m = html.match(/kc-feedback-text[^>]*>([^<]+)</)
    || html.match(/pf-c-alert__title[^>]*>([^<]+)</)
    || html.match(/Invalid[^<]{0,80}/);
  return m ? m[1].trim().slice(0, 160) : "no error text found";
}

async function loginForAccessToken({ username, password }) {
  const passwordValue = typeof password === "function" ? password() : password;
  const stateValue = randomBytes(32).toString("base64url");
  const nonce = randomBytes(32).toString("base64url");
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const authUrl = new URL(`${ISSUER}/protocol/openid-connect/auth`);
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("client_id", "kubeservice-local-app");
  authUrl.searchParams.set("redirect_uri", `${NEXT_BASE}/api/auth/callback`);
  authUrl.searchParams.set("scope", "openid profile email");
  authUrl.searchParams.set("state", stateValue);
  authUrl.searchParams.set("nonce", nonce);
  authUrl.searchParams.set("code_challenge", challenge);
  authUrl.searchParams.set("code_challenge_method", "S256");

  const jar = new Map();
  const page = await fetch(kcTransport(authUrl), { redirect: "manual" });
  cookieJarCapture(page, jar);
  assert.equal(page.status, 200, `Keycloak login page must render (HTTP ${page.status})`);
  const html = await page.text();
  const formTag = html.match(/<form\b[^>]*\bid="kc-form-login"[^>]*>/i)?.[0]
    ?? html.match(/<form\b[^>]*>/i)?.[0];
  assert.ok(formTag, "login form must be present");
  const action = formTag.match(/\baction="([^"]+)"/i)?.[1]?.replace(/&amp;/g, "&");
  assert.ok(action, "login form action must be present");
  const hidden = {};
  for (const m of html.matchAll(/<input\b[^>]*\btype="hidden"[^>]*>/gi)) {
    const name = m[0].match(/\bname="([^"]+)"/i)?.[1];
    const value = m[0].match(/\bvalue="([^"]*)"/i)?.[1] ?? "";
    if (name) hidden[name] = value;
  }
  const body = new URLSearchParams({
    username,
    password: passwordValue,
    credentialId: hidden.credentialId ?? "",
    ...hidden,
    username,
    password: passwordValue,
  });
  const loginRes = await fetch(kcTransport(action), {
    method: "POST",
    redirect: "manual",
    headers: { Cookie: cookieHeader(jar), "Content-Type": "application/x-www-form-urlencoded" },
    body,
  });
  cookieJarCapture(loginRes, jar);
  if (![302, 303].includes(loginRes.status)) {
    const snippet = loginRes.status === 200 ? keycloakErrorSnippet(await loginRes.clone().text()) : "";
    console.log(`INFO: login failure diagnostics: page-cookie-names=${JSON.stringify([...jar.keys()])} action=${(() => { try { const u = new URL(action); return `${u.origin}${u.pathname}?keys=${[...u.searchParams.keys()].join(",")}`; } catch { return "unparseable"; } })()}`);
    assert.fail(`login POST must redirect (HTTP ${loginRes.status}${snippet ? `; Keycloak error: ${snippet}` : ""})`);
  }
  const location = new URL(loginRes.headers.get("location"));
  const code = location.searchParams.get("code");
  assert.ok(code, "authorization code must be returned");
  const tokenRes = await fetch(`${KC_BASE}/realms/kubeservice-local/protocol/openid-connect/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      client_id: "kubeservice-local-app",
      code,
      redirect_uri: `${NEXT_BASE}/api/auth/callback`,
      code_verifier: verifier,
    }),
  });
  assert.equal(tokenRes.status, 200, `token exchange must succeed (HTTP ${tokenRes.status})`);
  const tokens = await tokenRes.json();
  assert.ok(tokens.access_token, "access token must be issued");
  return tokens.access_token;
}

const DEMO_USERS = {
  provider_admin: {
    username: "admin@kubeservice.local",
    password: () => stackEnv.KEYCLOAK_DEMO_PROVIDER_ADMIN_PASSWORD,
  },
  provider_operator: {
    username: "operator@kubeservice.local",
    password: () => stackEnv.KEYCLOAK_DEMO_PROVIDER_OPERATOR_PASSWORD,
  },
  customer_viewer: {
    username: "viewer@kubeservice.local",
    password: () => stackEnv.KEYCLOAK_DEMO_CUSTOMER_VIEWER_PASSWORD,
  },
};

async function apiAuthed(path, token, opts = {}) {
  return fetchJson(`${API_BASE}${path}`, {
    ...opts,
    headers: { Authorization: `Bearer ${token}`, ...(opts.headers || {}) },
  });
}

// ---------------------------------------------------------------------
// Real frontend login through the Next BFF (PKCE cookies, Keycloak
// form posting) — the genuine provider_admin browser-equivalent
// flow, minus the browser pixels.
// ---------------------------------------------------------------------
async function loginViaNext(user) {
  const nextJar = new Map();
  const kcJar = new Map();
  const loginRes = await fetch(`${NEXT_BASE}/api/auth/login`, { redirect: "manual" });
  cookieJarCapture(loginRes, nextJar);
  assert.equal(loginRes.status, 307, `frontend login must redirect to the IdP (HTTP ${loginRes.status})`);
  const authUrl = new URL(loginRes.headers.get("location"));

  const page = await fetch(kcTransport(authUrl), { redirect: "manual", headers: { Cookie: cookieHeader(kcJar) } });
  cookieJarCapture(page, kcJar);
  assert.equal(page.status, 200, `Keycloak login page must render (HTTP ${page.status})`);
  const html = await page.text();
  const formTag = html.match(/<form\b[^>]*\bid="kc-form-login"[^>]*>/i)?.[0]
    ?? html.match(/<form\b[^>]*>/i)?.[0];
  assert.ok(formTag, "login form must be present");
  const action = formTag.match(/\baction="([^"]+)"/i)?.[1]?.replace(/&amp;/g, "&");
  assert.ok(action, "login form action must be present");
  const hidden = {};
  for (const m of html.matchAll(/<input\b[^>]*\btype="hidden"[^>]*>/gi)) {
    const name = m[0].match(/\bname="([^"]+)"/i)?.[1];
    const value = m[0].match(/\bvalue="([^"]*)"/i)?.[1] ?? "";
    if (name) hidden[name] = value;
  }
  const loginPost = await fetch(kcTransport(action), {
    method: "POST",
    redirect: "manual",
    headers: { Cookie: cookieHeader(kcJar), "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      username: user.username,
      password: user.password(),
      credentialId: hidden.credentialId ?? "",
      ...hidden,
      username: user.username,
      password: user.password(),
    }),
  });
  cookieJarCapture(loginPost, kcJar);
  if (![302, 303].includes(loginPost.status)) {
    const snippet = loginPost.status === 200 ? keycloakErrorSnippet(await loginPost.clone().text()) : "";
    assert.fail(`login POST must redirect (HTTP ${loginPost.status}${snippet ? `; Keycloak error: ${snippet}` : ""})`);
  }
  const callbackUrl = loginPost.headers.get("location");
  assert.ok(callbackUrl && callbackUrl.includes("code="), "callback must carry the authorization code");

  const callback = await fetch(callbackUrl, {
    redirect: "manual",
    headers: { Cookie: cookieHeader(nextJar) },
  });
  cookieJarCapture(callback, nextJar);
  assert.ok([302, 307].includes(callback.status), `frontend callback must redirect (HTTP ${callback.status})`);
  const session = nextJar.get("ksr_access_token");
  if (!session) {
    const loc = callback.headers.get("location") || "";
    let redacted = loc;
    try { const u = new URL(loc); redacted = `${u.origin}${u.pathname}?error=${u.searchParams.get("error") || ""}`; } catch { redacted = "unparseable"; }
    assert.fail(`frontend callback must set the access-token session cookie (HTTP ${callback.status}, location=${redacted}, set-cookie-names=${JSON.stringify([...nextJar.keys()])})`);
  }
  return cookieHeader(nextJar);
}

// Mirrors contract.HealthStatus for cross-checking server-derived
// snapshot status against the stored summary.
function healthStatusRecompute(s) {
  if (!s.nodes || s.nodes.length === 0) return "unknown";
  if (s.nodes.some((n) => !n.ready)) return "degraded";
  if ((s.pods || []).some((p) => p.phase === "Failed" || (p.phase !== "Succeeded" && !p.ready))) return "degraded";
  if ((s.deployments || []).some((d) => d.available < d.desired)) return "degraded";
  if ((s.events || []).some((e) => String(e.type).toLowerCase() === "warning")) return "degraded";
  return "healthy";
}

// ---------------------------------------------------------------------
// Sections
// ---------------------------------------------------------------------
async function checkPrereqs() {
  assert.ok(Number(process.versions.node.split(".")[0]) >= 20, `Node >= 20 required (got ${process.version})`);
  const docker = findOnPath("docker");
  assert.ok(docker, "docker CLI not found on PATH — install Docker Engine or Docker Desktop");
  const info = runAllowFail(docker, ["info", "--format", "{{.ServerVersion}}"]);
  assert.equal(info.status, 0, "Docker daemon is not reachable (docker info failed) — start Docker and re-run");
  const go = findOnPath("go");
  assert.ok(go, "go CLI not found on PATH — install Go >= 1.26 (needed to build the host collector binary)");
  const goVersion = runAllowFail(go, ["version"]);
  assert.equal(goVersion.status, 0, "go version failed");
  state.tools.go = go;
  state.tools.docker = docker;
  return `node ${process.version}; docker server ${info.stdout || "ok"}; ${goVersion.stdout.replace(/^go version /, "")}`;
}

async function createKindCluster() {
  fs.mkdirSync(WORK, { recursive: true });
  const existing = runAllowFail(state.tools.kind, ["get", "clusters"]).stdout.split("\n").map((s) => s.trim()).filter(Boolean);
  let name = "ksr-phase4-verification";
  if (existing.includes(name)) {
    name = `${name}-${randomBytes(2).toString("hex")}`;
  }
  state.clusterName = name;
  fs.writeFileSync(KIND_CONFIG_FILE, [
    "kind: Cluster",
    "apiVersion: kind.x-k8s.io/v1alpha4",
    "nodes:",
    "  - role: control-plane",
    "",
  ].join("\n"));
  run(state.tools.kind, [
    "create", "cluster", "--name", name,
    "--kubeconfig", KUBECONFIG_FILE,
    "--config", KIND_CONFIG_FILE,
    "--wait", "300s",
  ], { env: kubeEnv(), input: undefined });
  const nodesJson = JSON.parse(kubectl("get", "nodes", "-o", "json"));
  const nodes = nodesJson.items || [];
  assert.ok(nodes.length >= 1, "kind cluster must have at least one node");
  for (const node of nodes) {
    const ready = (node.status?.conditions || []).some((c) => c.type === "Ready" && c.status === "True");
    assert.ok(ready, `node ${node.metadata?.name} must be Ready`);
  }
  const versionJson = JSON.parse(kubectl("version", "-o", "json"));
  state.gitVersion = versionJson.serverVersion?.gitVersion;
  assert.ok(state.gitVersion, "Kubernetes server gitVersion must be reported");
  const kubeconfigText = fs.readFileSync(KUBECONFIG_FILE, "utf8");
  const serverMatch = kubeconfigText.match(/server:\s*(https:\/\/\S+)/);
  const caMatch = kubeconfigText.match(/certificate-authority-data:\s*([A-Za-z0-9+/=]+)/);
  assert.ok(serverMatch && caMatch, "generated kubeconfig must contain server and CA data");
  state.serverUrl = serverMatch[1];
  state.kubeCA = Buffer.from(caMatch[1], "base64");
  fs.writeFileSync(path.join(WORK, "kube-ca.crt"), state.kubeCA, { mode: 0o644 });
  ok(`kind cluster ${name} created with dedicated kubeconfig (global context untouched)`);
  return `cluster=${name} kubernetes=${state.gitVersion} nodes=${nodes.length}`;
}

async function startStack() {
  fs.mkdirSync(WORK, { recursive: true });
  fs.writeFileSync(COMPOSE_OVERRIDE_FILE, [
    "# Generated by scripts/tests/phase4-kind-e2e.mjs — throwaway Phase 4 ports only.",
    "services:",
    "  api:",
    "    ports: !override",
    `      - "127.0.0.1:${API_HOST_PORT}:8080"`,
    "    environment:",
    `      OIDC_ISSUER: "http://localhost:${KC_HOST_PORT}/realms/kubeservice-local"`,
    "  keycloak:",
    "    ports: !override",
    `      - "127.0.0.1:${KC_HOST_PORT}:8080"`,
    "    environment:",
    `      KC_HOSTNAME: "http://localhost:${KC_HOST_PORT}"`,
    "",
  ].join("\n"));
  // Best-effort pre-clean of ONLY this harness's own Compose project
  // (leftovers from a previously killed run).
  runAllowFail("docker", composeArgs("down", "-v", "--remove-orphans"), { env: stackEnv });
  composeRun("up", "-d", "postgres");
  await pollUntil(async () => {
    const r = runAllowFail("docker", composeArgs("exec", "-T", "postgres", "pg_isready", "-h", "127.0.0.1", "-p", "5432", "-U", "kubeservice", "-d", "kubeservice"), { env: stackEnv });
    return r.status === 0;
  }, 180_000, 3000, "PostgreSQL");
  const migrationsDir = path.join(ROOT, "db", "migrations");
  const files = fs.readdirSync(migrationsDir).filter((f) => f.endsWith(".up.sql")).sort();
  assert.ok(files.length > 0, "migration files must exist");
  for (const f of files) psqlFile(path.join(migrationsDir, f));
  psqlFile(path.join(ROOT, "db", "seeds", "local_demo_tenant.sql"));
  composeRun("up", "-d", "--build", "keycloak", "api");
  await pollUntil(async () => {
    const r = await fetchJson(`http://127.0.0.1:${KC_HOST_PORT}/realms/kubeservice-local/.well-known/openid-configuration`);
    return r.status === 200;
  }, 600_000, 5000, "Keycloak discovery");
  await pollUntil(async () => {
    const r = await fetchJson(`${API_BASE}/healthz`);
    return r.status === 200 && r.json?.status === "ok";
  }, 300_000, 3000, "Go API /healthz");
  // Parity diagnostic (booleans/lengths only, never values): the
  // demo passwords Keycloak imported must be the ones this process
  // holds. `docker compose config` shows the resolved environment
  // Compose actually used, without printing it here.
  const cfgText = run("docker", composeArgs("config", "--format", "json"), { env: stackEnv });
  const cfg = JSON.parse(cfgText);
  const kcEnv = cfg.services?.keycloak?.environment || {};
  const parity = {};
  for (const key of ["KEYCLOAK_DEMO_PROVIDER_ADMIN_PASSWORD", "KEYCLOAK_DEMO_PROVIDER_OPERATOR_PASSWORD", "KEYCLOAK_DEMO_CUSTOMER_VIEWER_PASSWORD"]) {
    parity[key] = kcEnv[key] === stackEnv[key];
  }
  const envFilePresent = fs.existsSync(path.join(ROOT, ".env"));
  console.log(`INFO: compose env parity (values never printed): ${JSON.stringify(parity)}; KC_HOSTNAME=${kcEnv.KC_HOSTNAME}; repo-root .env present=${envFilePresent}`);
  assert.ok(Object.values(parity).every(Boolean),
    `compose env parity mismatch (values never printed): ${JSON.stringify(parity)}; repo-root .env present=${envFilePresent}`);
  assert.equal(kcEnv.KC_HOSTNAME, `http://localhost:${KC_HOST_PORT}`, "KC_HOSTNAME override must resolve to the harness port");
  // Keycloak-side observation (no secret values): did the
  // entrypoint import the realm, and which users exist?
  const kcLogs = runAllowFail("docker", composeArgs("logs", "--no-color", "keycloak"), { env: stackEnv });
  const importLines = kcLogs.stdout.split("\n").filter((l) => l.includes("keycloak-local")).slice(-4);
  console.log(`INFO: keycloak entrypoint lines: ${JSON.stringify(importLines)}`);
  try {
    const adminTokenRes = await fetchJson(`${KC_BASE}/realms/master/protocol/openid-connect/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "password",
        client_id: "admin-cli",
        username: process.env.KEYCLOAK_ADMIN_USERNAME || "kubeservice-idp-admin",
        password: stackEnv.KEYCLOAK_ADMIN_PASSWORD,
      }),
    });
    if (adminTokenRes.status === 200 && adminTokenRes.json?.access_token) {
      const usersRes = await fetchJson(`${KC_BASE}/admin/realms/kubeservice-local/users`, {
        headers: { Authorization: `Bearer ${adminTokenRes.json.access_token}` },
      });
      const summary = (usersRes.json || []).map((u) => ({ username: u.username, enabled: u.enabled }));
      console.log(`INFO: keycloak demo-realm users (admin API, HTTP ${usersRes.status}): ${JSON.stringify(summary)}`);
    } else {
      console.log(`INFO: keycloak admin token exchange HTTP ${adminTokenRes.status} (diagnostic only)`);
    }
  } catch (err) {
    console.log(`INFO: keycloak admin diagnostic failed: ${String(err?.message || err).slice(0, 200)}`);
  }
  return `postgres migrations=${files.length} + demo seed; keycloak+api healthy (project ${COMPOSE_PROJECT})`;
}

async function insertTestCluster() {
  const newId = randomUUID();
  const version = state.gitVersion.replace(/'/g, "");
  psql(`INSERT INTO clusters (id, provider_id, customer_id, name, kube_version, region, status)
        VALUES ('${newId}', '${DEMO_PROVIDER_ID}', '${DEMO_CUSTOMER_ID}', '${TEST_CLUSTER_NAME}', '${version}', 'local-kind', 'active')
        ON CONFLICT (provider_id, customer_id, name) DO NOTHING;`);
  const id = psql(`SELECT id::text FROM clusters WHERE provider_id='${DEMO_PROVIDER_ID}' AND customer_id='${DEMO_CUSTOMER_ID}' AND name='${TEST_CLUSTER_NAME}' LIMIT 1;`)
    .trim().split("\n").pop().trim();
  assert.match(id, /^[0-9a-f-]{36}$/i, "test cluster row must exist after insert");
  state.clusterId = id;
  const adminToken = await loginForAccessToken(DEMO_USERS.provider_admin);
  const res = await apiAuthed("/api/v1/clusters", adminToken);
  assert.equal(res.status, 200, `clusters API must answer 200 (HTTP ${res.status})`);
  const row = (res.json?.clusters || []).find((c) => c.id === id);
  assert.ok(row, "clusters API must list the LOCAL TEST ONLY cluster for provider_admin");
  assert.equal(row.name, TEST_CLUSTER_NAME);
  assert.equal(row.kube_version, state.gitVersion);
  assert.equal(row.region, "local-kind");
  assert.equal(row.status, "active");
  assert.equal(row.provider_id, DEMO_PROVIDER_ID);
  assert.equal(row.customer_id, DEMO_CUSTOMER_ID);
  const viewerToken = await loginForAccessToken(DEMO_USERS.customer_viewer);
  const viewerRes = await apiAuthed("/api/v1/clusters", viewerToken);
  assert.equal(viewerRes.status, 200);
  assert.ok((viewerRes.json?.clusters || []).some((c) => c.id === id),
    "customer_viewer of the demo customer must see the test cluster (tenant scope)");
  return `cluster_id=${id} name="${TEST_CLUSTER_NAME}" kube_version=${state.gitVersion} region=local-kind status=active`;
}

async function startNext() {
  const nextCli = path.join(ROOT, "app", "node_modules", "next", "dist", "bin", "next");

  assert.ok(fs.existsSync(nextCli), `Next.js CLI not found: ${nextCli}`);

  state.nextSpawnError = null;

  // Run Next directly through node.exe. This avoids Windows npm.cmd
  // shell-launch ambiguity and preserves the actual child-process error.
  state.nextChild = spawnLogged("next-dev", process.execPath, [nextCli, "dev"], {
    cwd: path.join(ROOT, "app"),
    env: {
      PORT: NEXT_PORT,
      APP_BASE_URL: NEXT_BASE,
      API_BASE_URL: API_BASE,
      OIDC_ISSUER: ISSUER,
      OIDC_AUTHORIZATION_ENDPOINT: `${KC_BASE}/realms/kubeservice-local/protocol/openid-connect/auth`,
      OIDC_TOKEN_ENDPOINT: `${KC_BASE}/realms/kubeservice-local/protocol/openid-connect/token`,
      OIDC_JWKS_URI: `${KC_BASE}/realms/kubeservice-local/protocol/openid-connect/certs`,
      OIDC_CLIENT_ID: "kubeservice-local-app",
      NEXT_TELEMETRY_DISABLED: "1",
    },
  });

  state.nextChild.once("error", (err) => {
    state.nextSpawnError = err?.message || String(err);
  });

  const deadline = Date.now() + 120000;
  let lastError = "No HTTP response yet";

  while (Date.now() < deadline) {
    if (state.nextSpawnError) {
      throw new Error(`Next.js process could not start: ${state.nextSpawnError}`);
    }

    if (state.nextChild.exitCode !== null) {
      const logPath = path.join(LOGS, "next-dev.log");
      const logTail = fs.existsSync(logPath)
        ? fs.readFileSync(logPath, "utf8").slice(-3000)
        : "(Next.js log missing)";

      throw new Error(
        `Next.js exited early (code=${state.nextChild.exitCode}, signal=${state.nextChild.signalCode || "none"}): ${logTail}`
      );
    }

    try {
      const r = await fetchJson(`${NEXT_BASE}/login`);

      if (r.status === 200) {
        return `frontend dev server ready on ${NEXT_BASE} using direct Node CLI`;
      }

      lastError = `HTTP ${r.status}`;
    } catch (err) {
      lastError = err?.cause?.code || err?.message || String(err);
    }

    await sleep(1500);
  }

  const logPath = path.join(LOGS, "next-dev.log");
  const logTail = fs.existsSync(logPath)
    ? fs.readFileSync(logPath, "utf8").slice(-3000)
    : "(Next.js log missing)";

  throw new Error(`Next.js did not become ready: ${lastError}; log: ${logTail}`);
}
async function createCredentialViaBff(adminCookie) {
  const res = await fetch(`${NEXT_BASE}/api/backend/api/v1/clusters/${state.clusterId}/collector-credentials`, {
    method: "POST",
    headers: { Cookie: adminCookie, "Content-Type": "application/json" },
    body: JSON.stringify({}),
  });
  const text = await res.text();
  assert.equal(res.status, 201, `BFF credential creation must return 201 (HTTP ${res.status})`);
  const json = JSON.parse(text);
  assert.equal(json.cluster_id, state.clusterId);
  assert.match(json.id, /^[0-9a-f-]{36}$/i);
  assert.ok(typeof json.credential === "string" && json.credential.startsWith(`ksc_${json.id}.`),
    "raw credential must be returned exactly once at creation");
  assert.ok(json.expires_at, "credential expiry must be returned");
  state.credentialId = json.id;
  state.credentialRaw = json.credential;
  fs.mkdirSync(path.dirname(CREDENTIAL_FILE), { recursive: true });
  fs.writeFileSync(CREDENTIAL_FILE, json.credential, { mode: 0o600 });
  try { fs.chmodSync(CREDENTIAL_FILE, 0o600); } catch { /* Windows ACLs differ */ }
  const secretPart = json.credential.split(".")[1];
  const expectedHash = createHash("sha256").update(Buffer.from(secretPart, "base64url")).digest("hex");
  const storedHash = psql(`SELECT encode(secret_hash, 'hex') FROM collector_credential_secrets WHERE credential_id='${json.id}';`)
    .trim().split("\n").pop().trim();
  assert.equal(storedHash.toLowerCase(), expectedHash,
    "PostgreSQL must store only the SHA-256 digest of the credential secret");
  const operatorToken = await loginForAccessToken(DEMO_USERS.provider_operator);
  const operatorRes = await apiAuthed(`/api/v1/clusters/${state.clusterId}/collector-credentials`, operatorToken, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({}),
  });
  assert.equal(operatorRes.status, 403, `provider_operator must not issue credentials (HTTP ${operatorRes.status})`);
  return `created via authenticated BFF as provider_admin; digest-only storage verified; provider_operator rejected (403); expires_at=${json.expires_at}`;
}

function generateCerts() {
  fs.mkdirSync(CERTS, { recursive: true });
  const caKey = path.join(CERTS, "ca.key");
  const caCrt = path.join(CERTS, "ca.crt");
  const srvKey = path.join(CERTS, "server.key");
  const srvCsr = path.join(CERTS, "server.csr");
  const srvCrt = path.join(CERTS, "server.crt");
  const ext = path.join(CERTS, "ext.cnf");
  fs.writeFileSync(ext, "subjectAltName=DNS:ksr-phase4-tlsproxy,DNS:host.kubeservice.internal,DNS:localhost,IP:127.0.0.1\n");
  run("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-keyout", caKey, "-out", caCrt, "-days", "2", "-nodes", "-subj", "/CN=KubeService Phase4 Test CA"]);
  run("openssl", ["req", "-newkey", "rsa:2048", "-keyout", srvKey, "-out", srvCsr, "-nodes", "-subj", "/CN=host.kubeservice.internal"]);
  run("openssl", ["x509", "-req", "-in", srvCsr, "-CA", caCrt, "-CAkey", caKey, "-CAcreateserial", "-out", srvCrt, "-days", "2", "-extfile", ext]);
  return { caCrt, srvCrt, srvKey };
}

function httpsGetNoVerify(url) {
  return new Promise((resolve, reject) => {
    const req = https.request(url, { method: "GET", rejectUnauthorized: false, timeout: 10000 }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString("utf8") }));
    });
    req.on("error", reject);
    req.end();
  });
}

function firstNetworkOf(containerRef) {
  const out = run("docker", ["inspect", "--format", "{{range $name, $_ := .NetworkSettings.Networks}}{{$name}}\n{{end}}", containerRef]);
  const name = out.split("\n").map((s) => s.trim()).filter(Boolean)[0];
  assert.ok(name, `container ${containerRef} must be attached to a Docker network`);
  return name;
}

async function installHelmCollector() {
  const openssl = findOnPath("openssl");
  if (!openssl) {
    skipSection("in-cluster collector pod", "openssl unavailable on host (needed to mint the throwaway local CA)");
    return "skipped";
  }
  const { caCrt, srvCrt, srvKey } = generateCerts();
  // The collector delivery client only permits plain HTTP to
  // loopback IPs (or the Compose service name "api"); every other
  // destination must use HTTPS with a trusted CA. So the in-cluster
  // pod posts to a throwaway TLS-terminating proxy container that
  // shares the Kind network (reachable by container name) and the
  // Compose network (reaches the API as http://api:8080). The proxy
  // image is built from the repo's test script plus the throwaway
  // certs; container and image are removed in cleanup.
  const buildDir = path.join(WORK, "proxybuild");
  fs.mkdirSync(path.join(buildDir, "certs"), { recursive: true });
  fs.copyFileSync(path.join(ROOT, "scripts", "tests", "phase4-tls-proxy.py"), path.join(buildDir, "phase4-tls-proxy.py"));
  fs.copyFileSync(srvCrt, path.join(buildDir, "certs", "server.crt"));
  fs.copyFileSync(srvKey, path.join(buildDir, "certs", "server.key"));
  fs.writeFileSync(path.join(buildDir, "Dockerfile"), [
    "FROM python:3.12-alpine",
    "COPY phase4-tls-proxy.py /phase4-tls-proxy.py",
    "COPY certs/server.crt /certs/server.crt",
    "COPY certs/server.key /certs/server.key",
    "EXPOSE 8443",
    'ENTRYPOINT ["python3", "/phase4-tls-proxy.py", "--cert", "/certs/server.crt", "--key", "/certs/server.key", "--listen", "0.0.0.0:8443", "--target", "http://api:8080"]',
    "",
  ].join("\n"));
  run("docker", ["build", "-t", "ksr-phase4-tlsproxy:local", buildDir]);
  const kindNet = firstNetworkOf(`${state.clusterName}-control-plane`);
  const apiContainer = run("docker", composeArgs("ps", "-q", "api"), { env: stackEnv }).trim();
  assert.ok(apiContainer, "api container must exist for the proxy second hop");
  const composeNet = firstNetworkOf(apiContainer);
  runAllowFail("docker", ["rm", "-f", "ksr-phase4-tlsproxy"]);
  run("docker", ["run", "-d", "--name", "ksr-phase4-tlsproxy",
    "--network", kindNet, "--network", composeNet, "ksr-phase4-tlsproxy:local"]);
  state.proxyContainer = "ksr-phase4-tlsproxy";
  await pollUntil(async () => {
    const r = runAllowFail("docker", ["exec", state.proxyContainer, "python3", "-c",
      "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://api:8080/healthz', timeout=5).status==200 else 1)"]);
    return r.status === 0;
  }, 120_000, 3000, "TLS proxy container -> Go API (api:8080) hop");
  ok("TLS proxy container reaches the Go API over the Compose network (http://api:8080)");

  kubectlAllowFail("create", "namespace", COLLECTOR_NAMESPACE);
  const applySecret = (yaml) => {
    const r = runAllowFail(state.tools.kubectl, ["--kubeconfig", KUBECONFIG_FILE, "-n", COLLECTOR_NAMESPACE, "apply", "-f", "-"], { env: kubeEnv(), input: yaml });
    assert.equal(r.status, 0, `kubectl apply of harness Secret failed: ${r.stderr.slice(0, 300)}`);
  };
  applySecret(kubectl("-n", COLLECTOR_NAMESPACE, "create", "secret", "generic", "ksr-collector-credential",
    `--from-file=credential=${CREDENTIAL_FILE}`, "--dry-run=client", "-o", "yaml"));
  applySecret(kubectl("-n", COLLECTOR_NAMESPACE, "create", "secret", "generic", "ksr-api-ca",
    `--from-file=ca.crt=${caCrt}`, "--dry-run=client", "-o", "yaml"));

  const baseline = snapshotCount(POD_COLLECTOR_VERSION);
  run("docker", ["build", "-f", "services/collector/Dockerfile", "-t", `kubeservice-collector:${POD_COLLECTOR_VERSION}`, "."]);
  run(state.tools.kind, ["load", "docker-image", `kubeservice-collector:${POD_COLLECTOR_VERSION}`, "--name", state.clusterName]);
  const helm = state.tools.helm;
  run(helm, [
    "--kubeconfig", KUBECONFIG_FILE,
    "install", HELM_RELEASE, path.join(ROOT, "deploy", "helm", "kubeservice-collector"),
    "-n", COLLECTOR_NAMESPACE,
    "--set", "collector.enabled=true",
    "--set", "collector.apiURL=https://ksr-phase4-tlsproxy:8443",
    "--set", "collector.credentialSecret.name=ksr-collector-credential",
    "--set", "collector.apiCASecret.name=ksr-api-ca",
    "--set", "collector.interval=30s",
    "--set", "image.repository=kubeservice-collector",
    "--set", `image.tag=${POD_COLLECTOR_VERSION}`,
    "--set", "image.pullPolicy=Never",
    "--wait", "--timeout", "300s", "--debug",
  ], { env: kubeEnv() });
  kubectl("wait", "--for=condition=Ready", "pod", "-l", `app=${HELM_RELEASE}-collector`,
    "-n", COLLECTOR_NAMESPACE, "--timeout=180s");
  await pollUntil(async () => snapshotCount(POD_COLLECTOR_VERSION) > baseline, 300_000, 5000,
    "in-cluster collector snapshot delivery");
  state.sections.push({ name: "in-cluster collector pod", status: "PASS", detail: "Helm chart installed; pod delivered snapshot(s) via HTTPS+CA through the local TLS proxy to the Go API" });
  console.log("PASS: in-cluster collector pod — Helm chart installed; pod delivered snapshot(s) via HTTPS+CA through the local TLS proxy to the Go API");
  return "installed";
}

async function verifyRbac() {
  // Token for the collector ServiceAccount (written to file only).
  const fd = fs.openSync(SA_TOKEN_FILE, "w");
  const res = spawnSync(state.tools.kubectl,
    ["--kubeconfig", KUBECONFIG_FILE, "-n", COLLECTOR_NAMESPACE, "create", "token", SA_NAME, "--duration=90m"],
    { env: kubeEnv(), stdio: ["ignore", fd, "pipe"], encoding: "utf8" });
  fs.closeSync(fd);
  assert.equal(res.status, 0, "kubectl create token for the collector SA must succeed");
  const token = fs.readFileSync(SA_TOKEN_FILE, "utf8").trim();
  assert.ok(token.length > 20, "SA token must be issued to file");

  const roleJson = JSON.parse(kubectl("get", "clusterrole", `${HELM_RELEASE}-collector`, "-o", "json"));
  const verbs = new Set();
  const resources = new Set();
  const groups = new Set();
  const nonResources = new Set();
  for (const rule of roleJson.rules || []) {
    (rule.verbs || []).forEach((v) => verbs.add(v));
    (rule.resources || []).forEach((r) => resources.add(r));
    (rule.apiGroups || []).forEach((g) => groups.add(g));
    (rule.nonResourceURLs || []).forEach((u) => nonResources.add(u));
  }
  assert.ok(!verbs.has("*") && !resources.has("*") && !groups.has("*"), "ClusterRole must contain no wildcards");
  for (const v of verbs) assert.ok(["get", "list"].includes(v), `unexpected verb granted: ${v}`);
  for (const r of resources) assert.ok(["nodes", "namespaces", "pods", "events", "deployments"].includes(r), `unexpected resource granted: ${r}`);
  assert.deepEqual([...nonResources], ["/version"], "only GET /version non-resource access may be granted");

  const asArgs = [`--as=system:serviceaccount:${COLLECTOR_NAMESPACE}:${SA_NAME}`,
    "--as-group=system:serviceaccounts", `--as-group=system:serviceaccounts:${COLLECTOR_NAMESPACE}`];
  const canI = (verb, resource, extra = []) => {
    // kubectl auth can-i exits non-zero on a "no" answer, so use
    // the allow-fail runner and judge by stdout only.
    const r = kubectlAllowFail("auth", "can-i", verb, resource, "-n", "default", ...asArgs, ...extra);
    const answer = r.stdout.trim().split("\n").pop().trim();
    if (answer !== "yes" && answer !== "no") {
      throw new Error(`can-i ${verb} ${resource} inconclusive (exit ${r.status}): ${r.stderr.slice(0, 200)}`);
    }
    return answer;
  };
  const allowed = [
    ["get", "nodes"], ["list", "nodes"],
    ["get", "namespaces"], ["list", "namespaces"],
    ["get", "pods"], ["list", "pods"],
    ["get", "events"], ["list", "events"],
    ["get", "deployments.apps"], ["list", "deployments.apps"],
  ];
  for (const [verb, r] of allowed) {
    const answer = canI(verb, r);
    assert.equal(answer, "yes", `collector SA must be allowed: ${verb} ${r} (got ${answer})`);
  }
  const denied = [
    ["get", "secrets"], ["list", "secrets"],
    ["get", "configmaps"], ["list", "configmaps"],
    ["create", "pods"], ["delete", "pods"], ["update", "pods"],
    ["create", "deployments.apps"], ["patch", "deployments.apps"], ["delete", "deployments.apps"],
    ["delete", "nodes"], ["create", "pods/exec"],
  ];
  for (const [verb, r] of denied) {
    const answer = canI(verb, r);
    assert.equal(answer, "no", `collector SA must be denied: ${verb} ${r} (got ${answer})`);
  }
  const versionRes = await httpsRequestWithCA(`${state.serverUrl}/version`, token);
  assert.equal(versionRes.status, 200, `GET /version with SA token must succeed (HTTP ${versionRes.status})`);
  assert.equal(versionRes.json?.gitVersion, state.gitVersion, "/version gitVersion must match kubectl version");
  const secretsRes = await httpsRequestWithCA(`${state.serverUrl}/api/v1/secrets`, token);
  assert.equal(secretsRes.status, 403, `listing Secrets with SA token must be 403 (HTTP ${secretsRes.status})`);
  const cmRes = await httpsRequestWithCA(`${state.serverUrl}/api/v1/configmaps`, token);
  assert.equal(cmRes.status, 403, `listing ConfigMaps with SA token must be 403 (HTTP ${cmRes.status})`);
  return "can-i allow/deny matrix, ClusterRole rules, and live /version+403 HTTP checks all match least-privilege";
}

async function runHostCollector() {
  run(state.tools.go, ["build", "-o", COLLECTOR_BIN, "./services/collector/cmd/collector"]);
  const baseline = snapshotCount(HOST_COLLECTOR_VERSION);
  const child = spawnLogged("host-collector", COLLECTOR_BIN, [], {
    env: {
      KUBERNETES_API_URL: state.serverUrl,
      KUBERNETES_TOKEN_FILE: SA_TOKEN_FILE,
      KUBERNETES_CA_FILE: path.join(WORK, "kube-ca.crt"),
      KUBESERVICE_API_URL: API_BASE,
      KUBESERVICE_ALLOW_INSECURE_HTTP: "true",
      KUBESERVICE_COLLECTOR_TOKEN_FILE: CREDENTIAL_FILE,
      COLLECTOR_INTERVAL: "10s",
      COLLECTOR_TIMEOUT: "60s",
      COLLECTOR_RETRY_ATTEMPTS: "2",
      COLLECTOR_VERSION: HOST_COLLECTOR_VERSION,
    },
  });
  state.hostCollectorChild = child;
  try {
      const deadline = Date.now() + 300_000;
      const collectorLog = path.join(LOGS, "host-collector.log");

      const collectorLogTail = () => fs.existsSync(collectorLog)
        ? fs.readFileSync(collectorLog, "utf8").slice(-3000)
        : "(collector log unavailable)";

      while (true) {

        if (child.spawnError) {
          throw new Error(`Host collector failed to spawn: ${child.spawnError.message}`);
        }

        if (child.exitCode !== null) {
          throw new Error(
            `Host collector exited early (code=${child.exitCode}, signal=${child.signalCode || "none"}): ${collectorLogTail()}`
          );
        }

        if (snapshotCount(HOST_COLLECTOR_VERSION) >= baseline + 2) {
          break;
        }

        if (Date.now() >= deadline) {
          throw new Error(
            `Host collector scheduled deliveries timed out. Log: ${collectorLogTail()}`
          );
        }

        await sleep(3000);
      }
  } finally {
    if (child.exitCode === null) child.kill(process.platform === "win32" ? "SIGTERM" : "SIGTERM");
    await waitForExit(child, 30000);
  }
  const spanOut = psql(`SELECT COALESCE(EXTRACT(EPOCH FROM (max(collected_at) - min(collected_at))), 0)::int
                        FROM cluster_health_snapshots WHERE collector_version='${HOST_COLLECTOR_VERSION}';`);
  const spanSeconds = Number.parseInt(spanOut.trim().split("\n").pop(), 10);
  assert.ok(spanSeconds >= 5, `immediate + scheduled collections must be ~10s apart (observed span ${spanSeconds}s)`);
  ok(`host collector delivered immediate + scheduled snapshots to the Go API (span ${spanSeconds}s)`);
  return `snapshots>=2 with collector_version=${HOST_COLLECTOR_VERSION}; span=${spanSeconds}s`;
}

async function verifySnapshotsInDb() {
  const rowText = psql(`SELECT json_build_object(
      'provider_id', provider_id::text, 'customer_id', customer_id::text,
      'cluster_id', cluster_id::text, 'collection_id', collection_id::text,
      'collected_at', collected_at, 'status', status,
      'schema_version', schema_version, 'collector_version', collector_version,
      'summary', summary)::text
    FROM cluster_health_snapshots
    WHERE cluster_id='${state.clusterId}' AND collector_version='${HOST_COLLECTOR_VERSION}'
    ORDER BY collected_at DESC, ingest_sequence DESC LIMIT 1;`);
  const row = JSON.parse(rowText.trim().split("\n").pop());
  assert.equal(row.provider_id, DEMO_PROVIDER_ID);
  assert.equal(row.customer_id, DEMO_CUSTOMER_ID);
  assert.equal(row.cluster_id, state.clusterId);
  assert.equal(row.schema_version, 1);
  assert.equal(row.collector_version, HOST_COLLECTOR_VERSION);
  const s = row.summary;
  assert.equal(s.schema_version, 1);
  assert.equal(s.collection_id, row.collection_id);
  assert.equal(s.collector_version, HOST_COLLECTOR_VERSION);
  assert.equal(s.server_version, state.gitVersion, "snapshot server_version must equal the Kind apiserver gitVersion");
  assert.ok(Array.isArray(s.nodes) && s.nodes.length >= 1, "snapshot must contain real nodes");
  assert.ok(Array.isArray(s.pods), "snapshot must contain pods array");
  assert.ok(Array.isArray(s.deployments), "snapshot must contain deployments array");
  assert.ok(Array.isArray(s.events), "snapshot must contain events array");
  const recomputed = healthStatusRecompute(s);
  assert.equal(row.status, recomputed, `server-derived status must match recomputation (${recomputed})`);
  state.latestSnapshot = s;
  return `collection_id=${row.collection_id} status=${row.status} nodes=${s.nodes.length} pods=${s.pods.length} deployments=${s.deployments.length} events=${s.events.length}`;
}

async function ingestWithToken(token, body) {
  return fetchJson(`${API_BASE}/api/v1/collector/snapshots`, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

async function ingestNegatives() {
  const before = snapshotCount();
  const dup = await ingestWithToken(state.credentialRaw, state.latestSnapshot);
  assert.equal(dup.status, 204, `exact duplicate delivery must be idempotent 204 (HTTP ${dup.status})`);
  assert.equal(snapshotCount(), before, "duplicate delivery must not create a second row");
  const mutated = JSON.parse(JSON.stringify(state.latestSnapshot));
  assert.ok(mutated.nodes.length >= 1);
  mutated.nodes[0] = { ...mutated.nodes[0], name: `${mutated.nodes[0].name}-mutated` };
  const conflict = await ingestWithToken(state.credentialRaw, mutated);
  assert.equal(conflict.status, 409, `same collection_id with different payload must be 409 (HTTP ${conflict.status})`);
  assert.equal(conflict.json?.error, "collection_id_conflict");
  const bogus = `ksc_${randomUUID()}.${randomBytes(32).toString("base64url")}`;
  const bogusRes = await ingestWithToken(bogus, state.latestSnapshot);
  assert.equal(bogusRes.status, 401, `unknown credential must be 401 (HTTP ${bogusRes.status})`);
  const garbageRes = await ingestWithToken("not-a-credential", state.latestSnapshot);
  assert.equal(garbageRes.status, 401, `malformed credential must be 401 (HTTP ${garbageRes.status})`);
  assert.equal(snapshotCount(), before, "rejected deliveries must not persist rows");
  return "duplicate=204 (no new row), conflicting reuse=409, bogus/malformed credentials=401";
}

async function verifyRls() {
  const runAs = (provider, customer) => {
    const sql = `SELECT set_config('app.provider_id','${provider}',true);
                 SELECT set_config('app.customer_id','${customer}',true);
                 SELECT count(*) FROM cluster_health_snapshots WHERE cluster_id='${state.clusterId}';`;
    const out = psql(sql, { user: "kubeservice_app", password: stackEnv.KUBESERVICE_APP_PASSWORD });
    return Number.parseInt(out.trim().split("\n").pop(), 10);
  };
  const wrongProvider = runAs(randomUUID(), DEMO_CUSTOMER_ID);
  const wrongCustomer = runAs(DEMO_PROVIDER_ID, randomUUID());
  const correct = runAs(DEMO_PROVIDER_ID, DEMO_CUSTOMER_ID);
  assert.equal(wrongProvider, 0, "RLS must hide snapshots from another provider");
  assert.equal(wrongCustomer, 0, "RLS must hide snapshots from another customer");
  assert.ok(correct >= 2, `RLS must expose snapshots to the owning tenant (got ${correct})`);
  return `kubeservice_app: wrong provider=${wrongProvider} rows, wrong customer=${wrongCustomer} rows, owning tenant=${correct} rows`;
}

async function verifyDashboard() {
  const cookie = await loginViaNext(DEMO_USERS.provider_admin);
  const home = await fetch(`${NEXT_BASE}/`, { headers: { Cookie: cookie } });
  assert.equal(home.status, 200, `dashboard home must render (HTTP ${home.status})`);
  const html = await home.text();
  assert.ok(html.includes("KubeService"), "dashboard shell must render");
  // The home page is a client component: it loads identity and
  // clusters through the BFF exactly as asserted here. This is
  // the protocol-level equivalent of what the signed-in browser
  // renders (browser pixel path is covered by test-oidc-flow).
  const meRes = await fetch(`${NEXT_BASE}/api/backend/api/v1/me`, { headers: { Cookie: cookie } });
  assert.equal(meRes.status, 200, `BFF identity must answer 200 (HTTP ${meRes.status})`);
  const me = await meRes.json();
  assert.equal(me.subject, "b1000000-0000-4001-8000-000000000001", "dashboard identity must be the demo provider_admin subject");
  assert.equal(me.role, "provider_admin");
  const clustersRes = await fetch(`${NEXT_BASE}/api/backend/api/v1/clusters`, { headers: { Cookie: cookie } });
  assert.equal(clustersRes.status, 200, `BFF clusters must answer 200 (HTTP ${clustersRes.status})`);
  const clustersJson = await clustersRes.json();
  const listed = (clustersJson.clusters || []).find((c) => c.id === state.clusterId);
  assert.ok(listed, "dashboard cluster list (via BFF) must include the LOCAL TEST ONLY cluster");
  assert.equal(listed.name, TEST_CLUSTER_NAME);
  assert.equal(listed.kube_version, state.gitVersion, "dashboard must show the real Kubernetes version");
  assert.equal(listed.region, "local-kind", "dashboard must show region local-kind");
  assert.equal(listed.status, "active");
  const health = await fetch(`${NEXT_BASE}/api/backend/api/v1/clusters/${state.clusterId}/health`, { headers: { Cookie: cookie } });
  assert.equal(health.status, 200, `BFF health must answer 200 (HTTP ${health.status})`);
  const hj = await health.json();
  assert.equal(hj.cluster_id, state.clusterId);
  assert.equal(hj.has_snapshot, true);
  assert.equal(hj.stale, false);
  assert.equal(hj.schema_version, 1);
  assert.ok([HOST_COLLECTOR_VERSION, POD_COLLECTOR_VERSION].includes(hj.collector_version),
    `health collector_version must be a real collector (got ${hj.collector_version})`);
  assert.equal(hj.summary?.server_version, state.gitVersion);
  assert.ok(Array.isArray(hj.summary?.nodes) && hj.summary.nodes.length >= 1);
  const collectedMs = Date.parse(hj.collected_at);
  assert.ok(Number.isFinite(collectedMs) && Date.now() - collectedMs < 15 * 60 * 1000,
    "health collected_at must be fresh");
  state.dashboardCookie = cookie;
  return `sign-in as provider_admin; home shows name/version/region; health snapshot fresh (status=${hj.status}, collector=${hj.collector_version})`;
}

async function revokeCredential() {
  const res = await fetch(`${NEXT_BASE}/api/backend/api/v1/clusters/${state.clusterId}/collector-credentials/${state.credentialId}`, {
    method: "DELETE",
    headers: { Cookie: state.dashboardCookie },
  });
  assert.ok([200, 204].includes(res.status), `BFF credential revocation must succeed (HTTP ${res.status})`);
  state.credentialRevoked = true;
  const fresh = { ...state.latestSnapshot, collection_id: randomUUID(), collected_at: new Date().toISOString() };
  const after = await ingestWithToken(state.credentialRaw, fresh);
  assert.equal(after.status, 401, `revoked credential must be rejected (HTTP ${after.status})`);
  return "credential revoked via BFF DELETE; subsequent delivery rejected (401)";
}

// ---------------------------------------------------------------------
// Cleanup: only what this run created.
// ---------------------------------------------------------------------
async function cleanup() {
  const notes = [];
  for (const child of [...state.procs].reverse()) {
    killTree(child);
  }
  await Promise.allSettled(state.procs.map((c) => waitForExit(c, 10000)));
  if (state.clusterId && state.credentialId && !state.credentialRevoked) {
    try {
      const token = await loginForAccessToken(DEMO_USERS.provider_admin);
      await apiAuthed(`/api/v1/clusters/${state.clusterId}/collector-credentials/${state.credentialId}`, token, { method: "DELETE" });
      notes.push("test credential revoked during cleanup");
    } catch { notes.push("cleanup credential revocation attempted (best effort)"); }
  }
  if (state.clusterId) {
    const del = runAllowFail("docker", composeArgs("exec", "-T", "postgres", "psql", "-U", "kubeservice", "-d", "kubeservice",
      "-v", "ON_ERROR_STOP=1", "-q", "-t", "-A", "-c",
      `WITH del AS (DELETE FROM clusters WHERE id='${state.clusterId}' AND name='${TEST_CLUSTER_NAME}' RETURNING 1) SELECT count(*) FROM del;`),
      { env: stackEnv });
    notes.push(del.status === 0 ? `test cluster record deleted (rows=${del.stdout.trim().split("\n").pop()})` : "test cluster record delete attempted (best effort)");
  }
  if (state.proxyContainer) {
    runAllowFail("docker", ["rm", "-f", state.proxyContainer]);
    runAllowFail("docker", ["rmi", "ksr-phase4-tlsproxy:local"]);
    notes.push("throwaway TLS proxy container/image removed");
  }
  const down = runAllowFail("docker", composeArgs("down", "-v", "--remove-orphans"), { env: stackEnv });
  notes.push(down.status === 0 ? `compose project ${COMPOSE_PROJECT} removed (own volumes only)` : "compose teardown attempted (best effort)");
  if (state.clusterName && state.tools.kind) {
    const del = runAllowFail(state.tools.kind, ["delete", "cluster", "--name", state.clusterName]);
    notes.push(del.status === 0 ? `kind cluster ${state.clusterName} deleted` : "kind cluster delete attempted (best effort)");
  }
  for (const f of [SA_TOKEN_FILE, CREDENTIAL_FILE, KUBECONFIG_FILE,
    path.join(CERTS, "ca.key"), path.join(CERTS, "server.key"), path.join(CERTS, "server.csr")]) {
    try { fs.rmSync(f, { force: true }); } catch { /* ignore */ }
  }
  notes.push("kubeconfig/token/key material and raw credential file removed from .local");
  return notes.join("; ");
}

async function main() {
  fs.mkdirSync(WORK, { recursive: true });
  fs.mkdirSync(LOGS, { recursive: true });
  console.log("Phase 4 live Kind verification starting (disposable cluster, dedicated kubeconfig, own Compose project)");
  const runSection = (name, fn) => section(name, fn)();
  try {
    await runSection("prerequisites", checkPrereqs);
    await runSection("tool acquisition (kind/kubectl/helm)", ensureTools);
    await runSection("disposable Kind cluster", createKindCluster);
    await runSection("PostgreSQL + Keycloak + Go API stack", startStack);
    await runSection("LOCAL TEST ONLY cluster record", insertTestCluster);
    await runSection("frontend + provider_admin sign-in", startNext);
    const adminCookie = await loginViaNext(DEMO_USERS.provider_admin);
    await runSection("collector credential lifecycle", () => createCredentialViaBff(adminCookie));
    // In-cluster Helm/pod section manages its own PASS/SKIP
    // bookkeeping. A failure here is recorded (and fails the run)
    // but must not abort the primary host-collector pipeline
    // evidence below; RBAC verification will fail on its own if
    // the Helm install never created the ServiceAccount/Role.
    try {
      await installHelmCollector();
    } catch (err) {
      state.sections.push({ name: "in-cluster collector pod", status: "FAIL", detail: String(err?.message || err).slice(0, 400) });
      state.failures.push(`in-cluster collector pod: ${String(err?.message || err).slice(0, 400)}`);
      console.log(`FAIL: in-cluster collector pod — ${String(err?.message || err).slice(0, 400)}`);
    }
    await runSection("least-privilege RBAC verification", verifyRbac);
    await runSection("host collector immediate + scheduled delivery", runHostCollector);
    await runSection("PostgreSQL snapshot verification", verifySnapshotsInDb);
    await runSection("ingestion idempotency + credential negatives", ingestNegatives);
    await runSection("PostgreSQL row-level security", verifyRls);
    await runSection("provider_admin dashboard (real data)", verifyDashboard);
    await runSection("credential revocation", revokeCredential);
  } catch (err) {
    state.failures.push(`aborted: ${String(err?.message || err).slice(0, 400)}`);
    console.log(`ERROR: ${String(err?.message || err).slice(0, 400)}`);
  } finally {
    try {
      const detail = await cleanup();
      state.sections.push({ name: "cleanup", status: "PASS", detail });
      console.log(`PASS: cleanup — ${detail}`);
    } catch (err) {
      state.sections.push({ name: "cleanup", status: "FAIL", detail: String(err?.message || err).slice(0, 400) });
      state.failures.push(`cleanup: ${String(err?.message || err).slice(0, 400)}`);
      console.log(`FAIL: cleanup — ${String(err?.message || err).slice(0, 400)}`);
    }
  }
  console.log("SUMMARY:");
  for (const s of state.sections) console.log(`  ${s.status}: ${s.name}${s.detail ? ` — ${s.detail}` : ""}`);
  if (state.failures.length > 0) {
    console.log(`RESULT: FAIL (${state.failures.length} failing section(s))`);
    process.exit(1);
  }
  console.log("RESULT: PASS — disposable Kind cluster -> RBAC -> collector -> API -> PostgreSQL -> dashboard verified live");
}

main().catch((err) => {
  console.log(`ERROR: ${String(err?.message || err).slice(0, 400)}`);
  process.exit(1);
});
