// Regression tests for app/lib/dashboard-api.ts: identity and
// cluster loads are classified independently, with distinct safe
// messages per HTTP status. Run via `npm run test:dashboard`
// (Node >= 22 type stripping for the .ts helper import).
import assert from "node:assert/strict";
import {
  describeDashboardError,
  fetchClusterHealth,
  loadDashboardJson,
} from "../lib/dashboard-api.ts";

function fakeFetch({ status = 200, body = null, throwError = false }) {
  return async () => {
    if (throwError) throw new TypeError("fetch failed");
    return {
      ok: status >= 200 && status < 300,
      status,
      json: async () => {
        if (body instanceof Error) throw body;
        return body;
      },
    };
  };
}

// Status classification distinguishes 401 / 403 / 500 / 503 / others.
assert.match(describeDashboardError("identity", 401), /expired/i);
assert.match(describeDashboardError("clusters", 401), /expired/i);
assert.match(describeDashboardError("identity", 403), /not authorized/i);
assert.match(describeDashboardError("clusters", 403), /not authorized/i);
assert.match(describeDashboardError("identity", 503), /unavailable/i);
assert.match(describeDashboardError("clusters", 503), /unavailable/i);
assert.match(describeDashboardError("clusters", 503), /sign-in is still valid/i);
assert.match(describeDashboardError("identity", 500), /server error/i);
assert.match(describeDashboardError("clusters", 418), /HTTP 418/);
assert.match(describeDashboardError("identity", null), /Could not reach/i);
console.log("PASS: dashboard error messages distinguish 401/403/500/503/network");

// Successful identity with a failed cluster request keeps the two
// outcomes independent (the regression this guards: Promise.all +
// throw erased the identity on any cluster failure).
const me = await loadDashboardJson(
  "/api/backend/api/v1/me",
  "identity",
  fakeFetch({ body: { subject: "u1", provider_id: "p1", customer_id: null, role: "provider_admin" } }),
);
assert.equal(me.status, "ok");
assert.equal(me.data.subject, "u1");

const clusters503 = await loadDashboardJson(
  "/api/backend/api/v1/clusters",
  "clusters",
  fakeFetch({ status: 503, body: { error: "service_unavailable" } }),
);
assert.equal(clusters503.status, "error");
assert.equal(clusters503.httpStatus, 503);
assert.match(clusters503.message, /sign-in is still valid/i);

const clusters401 = await loadDashboardJson(
  "/api/backend/api/v1/clusters",
  "clusters",
  fakeFetch({ status: 401, body: { error: "unauthorized" } }),
);
assert.equal(clusters401.status, "error");
assert.equal(clusters401.httpStatus, 401);

// Network failure on identity does not throw and is classified.
const meNetwork = await loadDashboardJson(
  "/api/backend/api/v1/me",
  "identity",
  fakeFetch({ throwError: true }),
);
assert.equal(meNetwork.status, "error");
assert.equal(meNetwork.httpStatus, null);
assert.match(meNetwork.message, /Could not reach/i);

// Unreadable JSON body on a 200 is an error result, not a throw.
const badJson = await loadDashboardJson(
  "/api/backend/api/v1/clusters",
  "clusters",
  fakeFetch({ body: new SyntaxError("bad json") }),
);
assert.equal(badJson.status, "error");
assert.match(badJson.message, /unreadable/i);

console.log("Dashboard API load/classify tests: PASS");

// --- health-result classification (PR #58 review, Issue 1) ---
// A failed health request must never be collapsed into
// "no snapshot yet": snapshot / no-snapshot / HTTP error / network
// failure are four distinct outcomes.
const healthBody = (hasSnapshot) => ({
  cluster_id: "c1", name: "alpha", status: hasSnapshot ? "healthy" : "unknown",
  collected_at: hasSnapshot ? "2026-12-31T10:00:00Z" : null,
  has_snapshot: hasSnapshot, stale: false,
  schema_version: 1, collector_version: "0.2.0", summary: {},
});

const h401 = await fetchClusterHealth("c1", fakeFetch({ status: 401, body: { error: "unauthorized" } }));
assert.equal(h401.kind, "http-error");
assert.equal(h401.httpStatus, 401);
assert.match(h401.message, /expired/i);
assert.match(h401.message, /cluster health/i);

const h403 = await fetchClusterHealth("c1", fakeFetch({ status: 403, body: { error: "forbidden" } }));
assert.equal(h403.kind, "http-error");
assert.equal(h403.httpStatus, 403);
assert.match(h403.message, /not authorized/i);

const h500 = await fetchClusterHealth("c1", fakeFetch({ status: 500, body: { error: "internal" } }));
assert.equal(h500.kind, "http-error");
assert.equal(h500.httpStatus, 500);
assert.match(h500.message, /server error/i);
assert.match(h500.message, /loading health/i);

const h503 = await fetchClusterHealth("c1", fakeFetch({ status: 503, body: { error: "unavailable" } }));
assert.equal(h503.kind, "http-error");
assert.equal(h503.httpStatus, 503);
assert.match(h503.message, /unavailable/i);
assert.match(h503.message, /sign-in is still valid/i);

const hNetwork = await fetchClusterHealth("c1", fakeFetch({ throwError: true }));
assert.equal(hNetwork.kind, "network-error");
assert.match(hNetwork.message, /Could not reach/i);
assert.match(hNetwork.message, /cluster health/i);

const hNone = await fetchClusterHealth("c1", fakeFetch({ body: healthBody(false) }));
assert.equal(hNone.kind, "no-snapshot", "successful response without a snapshot is its own outcome");
assert.equal(hNone.health.has_snapshot, false);

const hSnap = await fetchClusterHealth("c1", fakeFetch({ body: healthBody(true) }));
assert.equal(hSnap.kind, "snapshot");
assert.equal(hSnap.health.has_snapshot, true);
assert.equal(hSnap.health.status, "healthy");

const hBadJson = await fetchClusterHealth("c1", fakeFetch({ body: new SyntaxError("bad json") }));
assert.equal(hBadJson.kind, "http-error", "unreadable 200 body is an error outcome, not a snapshot");
assert.match(hBadJson.message, /unreadable/i);
assert.match(hBadJson.message, /cluster health/i);

console.log("Dashboard health-result classification tests: PASS");

// --- module-section isolation (PR #58 review, Issue 2) ---
// Per-section loads on the cluster workspace use the "module"
// context and resolve independently: one section's 503 is an error
// result for that section only, never a throw that discards the
// sections that loaded fine.
assert.match(describeDashboardError("health", 401), /cluster health/i);
assert.match(describeDashboardError("health", null), /Could not reach/i);
assert.match(describeDashboardError("module", 401), /expired/i);
assert.match(describeDashboardError("module", 503), /sign-in is still valid/i);
assert.match(describeDashboardError("module", null), /Could not reach/i);

const [driftOk, upgradeDown] = await Promise.all([
  loadDashboardJson("/api/backend/api/v1/clusters/c1/drift", "module", fakeFetch({ body: { drift: [] } })),
  loadDashboardJson("/api/backend/api/v1/clusters/c1/upgrade", "module", fakeFetch({ status: 503, body: { error: "unavailable" } })),
]);
assert.equal(driftOk.status, "ok", "a healthy section still succeeds when a sibling fails");
assert.deepEqual(driftOk.data.drift, []);
assert.equal(upgradeDown.status, "error");
assert.equal(upgradeDown.httpStatus, 503);
assert.match(upgradeDown.message, /unavailable/i);

const moduleNetwork = await loadDashboardJson("/x", "module", fakeFetch({ throwError: true }));
assert.equal(moduleNetwork.status, "error");
assert.equal(moduleNetwork.httpStatus, null);

console.log("Dashboard module-section isolation tests: PASS");

// --- dashboard-metrics derivations (Phase 3) ---
// Only real API shapes are summarized: no snapshot is ever healthy,
// versions/warnings/latest-collection come only from responses.
const {
  effectiveStatus,
  snapshotInventory,
  summarizeOverview,
  warningEventsFromHealth,
} = await import("../lib/dashboard-metrics.ts");

const fixtureClusters = [
  { id: "c1", name: "alpha", kube_version: "v1.34.0", region: "local-kind", status: "active" },
  { id: "c2", name: "beta", kube_version: "v1.34.0", region: "eu-west", status: "active" },
  { id: "c3", name: "gamma", kube_version: null, region: null, status: "enrolling" },
  { id: "c4", name: "delta", kube_version: "v1.33.2", region: "eu-west", status: "degraded" },
];
const fixtureHealth = {
  c1: {
    cluster_id: "c1", name: "alpha", status: "healthy",
    collected_at: "2026-12-31T10:00:00Z", has_snapshot: true, stale: false,
    schema_version: 1, collector_version: "0.2.0",
    summary: {
      server_version: "v1.34.0",
      nodes: [{ name: "n1", ready: true, kubelet_version: "v1.34.0" }],
      pods: [{ namespace: "default", name: "web", phase: "Running", ready: true }],
      deployments: [{ namespace: "default", name: "web", desired: 2, ready: 2, available: 2, updated: 2 }],
      events: [
        { namespace: "default", name: "web", reason: "Pulled", type: "Normal", count: 1, message: "ok" },
        { namespace: "default", name: "web", reason: "FailedScheduling", type: "Warning", count: 3, message: "0/1 nodes available" },
      ],
    },
  },
  c2: {
    cluster_id: "c2", name: "beta", status: "degraded",
    collected_at: "2026-12-31T09:00:00Z", has_snapshot: true, stale: true,
    schema_version: 1, collector_version: "0.2.0", summary: { nodes: [], pods: [], deployments: [], events: [] },
  },
  c3: null,
  c4: {
    cluster_id: "c4", name: "delta", status: "unknown",
    collected_at: null, has_snapshot: false, stale: false,
    schema_version: null, collector_version: null, summary: {},
  },
};

// Health outcomes as fetchClusterHealth classifies them. c3 used to
// be `null` (fetch failed OR never attempted) — the exact ambiguity
// that hid API failures as "awaiting first collection".
const fixtureResults = {
  c1: { kind: "snapshot", health: fixtureHealth.c1 },
  c2: { kind: "snapshot", health: fixtureHealth.c2 },
  c3: {
    kind: "no-snapshot",
    health: {
      cluster_id: "c3", name: "gamma", status: "unknown",
      collected_at: null, has_snapshot: false, stale: false,
      schema_version: null, collector_version: null, summary: {},
    },
  },
  c4: { kind: "no-snapshot", health: fixtureHealth.c4 },
};

assert.equal(effectiveStatus(fixtureClusters[0], fixtureResults.c1), "healthy");
assert.equal(effectiveStatus(fixtureClusters[1], fixtureResults.c2), "degraded");
assert.equal(effectiveStatus(fixtureClusters[2], fixtureResults.c3), "unknown", "enrolling without snapshot is unknown, never healthy");
assert.equal(effectiveStatus(fixtureClusters[3], fixtureResults.c4), "degraded", "registered degraded status is preserved without a snapshot");
assert.equal(effectiveStatus(fixtureClusters[2], null), "unknown", "not-yet-loaded is unknown, never healthy");

const overview = summarizeOverview(fixtureClusters, fixtureResults);
assert.equal(overview.total, 4);
assert.equal(overview.healthy, 1);
assert.equal(overview.degraded, 2);
assert.equal(overview.unknown, 1);
assert.equal(overview.unreachable, 0);
assert.equal(overview.unavailable, 0);
assert.equal(overview.awaitingCollector, 2, "successful no-snapshot responses are counted as awaiting collection");
assert.equal(overview.latestCollectedAt, "2026-12-31T10:00:00Z");
assert.deepEqual(overview.versions, [
  { version: "v1.34.0", count: 2 },
  { version: "v1.33.2", count: 1 },
]);
assert.equal(overview.warnings.length, 1, "only Warning events from real snapshots surface");
assert.equal(overview.warnings[0].clusterName, "alpha");
assert.equal(overview.warnings[0].reason, "FailedScheduling");
assert.equal(overview.warnings[0].count, 3);

const inventory = snapshotInventory(fixtureHealth.c1.summary);
assert.equal(inventory.serverVersion, "v1.34.0");
assert.equal(inventory.nodes[0].kubelet_version, "v1.34.0");
assert.equal(inventory.pods.length, 1);
assert.equal(inventory.deployments[0].available, 2);
assert.equal(inventory.events.length, 2);
assert.deepEqual(snapshotInventory(undefined), { serverVersion: null, nodes: [], pods: [], deployments: [], events: [] });
assert.deepEqual(snapshotInventory({ nodes: "bad", pods: [42] }), { serverVersion: null, nodes: [], pods: [], deployments: [], events: [] });
assert.deepEqual(warningEventsFromHealth(fixtureHealth.c4, "delta"), [], "no snapshot means no warnings, not invented ones");

const emptyOverview = summarizeOverview([], {});
assert.equal(emptyOverview.total, 0);
assert.equal(emptyOverview.latestCollectedAt, null);
assert.deepEqual(emptyOverview.versions, []);
assert.deepEqual(emptyOverview.warnings, []);

// Regression (PR #58 review, Issue 1): HTTP/network health failures
// are "unavailable" — never "awaiting first collection", never
// healthy, and a registered degraded record must not leak through a
// failed health load as a degraded count either.
const regressionClusters = [
  { id: "r1", name: "with-snapshot", kube_version: "v1.34.0", region: "x", status: "active" },
  { id: "r2", name: "never-collected", kube_version: "v1.34.0", region: "x", status: "enrolling" },
  { id: "r3", name: "http-503", kube_version: "v1.34.0", region: "x", status: "active" },
  { id: "r4", name: "network-down", kube_version: "v1.34.0", region: "x", status: "degraded" },
  { id: "r5", name: "unauthorized", kube_version: "v1.34.0", region: "x", status: "active" },
];
const regressionResults = {
  r1: { kind: "snapshot", health: { cluster_id: "r1", name: "with-snapshot", status: "healthy", collected_at: "2026-12-31T10:00:00Z", has_snapshot: true, stale: false, schema_version: 1, collector_version: "0.2.0", summary: {} } },
  r2: { kind: "no-snapshot", health: { cluster_id: "r2", name: "never-collected", status: "unknown", collected_at: null, has_snapshot: false, stale: false, schema_version: null, collector_version: null, summary: {} } },
  r3: { kind: "http-error", httpStatus: 503, message: "Cluster health is unavailable right now. Your sign-in is still valid; reload to try again." },
  r4: { kind: "network-error", message: "Could not reach the API to load cluster health. Your sign-in is still valid; reload to try again." },
  r5: { kind: "http-error", httpStatus: 401, message: "Your session is missing or has expired, so cluster health could not be loaded. Sign in again." },
};
const regression = summarizeOverview(regressionClusters, regressionResults);
assert.equal(regression.total, 5);
assert.equal(regression.healthy, 1);
assert.equal(regression.awaitingCollector, 1, "only the successful no-snapshot response awaits collection");
assert.equal(regression.unavailable, 3, "HTTP and network failures are unavailable, not awaiting");
assert.equal(regression.unknown, 1, "the never-collected cluster is unknown");
assert.equal(regression.degraded, 0, "registered degraded status must not leak through a failed health load");
assert.equal(regression.unreachable, 0);
assert.equal(effectiveStatus(regressionClusters[2], regressionResults.r3), "unavailable");
assert.equal(effectiveStatus(regressionClusters[3], regressionResults.r4), "unavailable");
assert.equal(effectiveStatus(regressionClusters[4], regressionResults.r5), "unavailable");

console.log("Dashboard metrics derivation tests: PASS");
console.log("Dashboard unavailable-health regression tests: PASS");
