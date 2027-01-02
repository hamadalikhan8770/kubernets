// Regression tests for app/lib/dashboard-api.ts: identity and
// cluster loads are classified independently, with distinct safe
// messages per HTTP status. Run via `npm run test:dashboard`
// (Node >= 22 type stripping for the .ts helper import).
import assert from "node:assert/strict";
import {
  describeDashboardError,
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

assert.equal(effectiveStatus(fixtureClusters[0], fixtureHealth.c1), "healthy");
assert.equal(effectiveStatus(fixtureClusters[1], fixtureHealth.c2), "degraded");
assert.equal(effectiveStatus(fixtureClusters[2], null), "unknown", "enrolling without snapshot is unknown, never healthy");
assert.equal(effectiveStatus(fixtureClusters[3], fixtureHealth.c4), "degraded", "registered degraded status is preserved without a snapshot");

const overview = summarizeOverview(fixtureClusters, fixtureHealth);
assert.equal(overview.total, 4);
assert.equal(overview.healthy, 1);
assert.equal(overview.degraded, 2);
assert.equal(overview.unknown, 1);
assert.equal(overview.unreachable, 0);
assert.equal(overview.awaitingCollector, 2, "clusters without snapshots are counted as awaiting collection");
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

console.log("Dashboard metrics derivation tests: PASS");
