// Regression tests for app/lib/dashboard-api.ts: identity and
// cluster loads are classified independently, with distinct safe
// messages per HTTP status. Run via `npm run test:dashboard`
// (Node >= 22 type stripping for the .ts helper import).
import assert from "node:assert/strict";
import {
  canWritePhase8,
  describeDashboardError,
  fetchAssignees,
  fetchClusterHealth,
  fetchRemediationDetail,
  fetchRemediationItems,
  fetchReports,
  fetchReportSchedules,
  generateReport,
  isAssignee,
  isRemediationEvent,
  isRemediationItemView,
  isReportContent,
  isReportSchedule,
  isReportSummary,
  remediationQuery,
  transitionRemediationItem,
  isDriftFinding,
  isHealthView,
  isRemediationItem,
  isSecurityFinding,
  isUpgradeAssessment,
  loadDashboardJson,
  moduleList,
  parseDriftBaseline,
  parseSecurityDetails,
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
  updated_at: "2026-12-31T10:00:00Z",
  collected_at: hasSnapshot ? "2026-12-31T10:00:00Z" : null,
  has_snapshot: hasSnapshot, stale: false,
  schema_version: 1, collector_version: "0.2.0",
  // A real snapshot summary always carries the four inventory arrays
  // (collector initializes them non-nil); no-snapshot is {}.
  summary: hasSnapshot
    ? { server_version: "v1.34.0", nodes: [], pods: [], deployments: [], events: [] }
    : {},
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

// --- health response validation (PR #58 final review) ---
// HTTP 200 with a malformed body is invalid-response — never a
// successful no-snapshot. In particular {}, a missing has_snapshot,
// and "false"/1 must not classify as no-snapshot.
const validHealthBase = {
  cluster_id: "c1", name: "alpha", status: "unknown",
  updated_at: "2026-12-31T10:00:00Z",
  collected_at: null, has_snapshot: false, stale: false,
  schema_version: null, collector_version: null, summary: {},
};
const missingHasSnapshot = { ...validHealthBase };
delete missingHasSnapshot.has_snapshot;
const missingClusterId = { ...validHealthBase };
delete missingClusterId.cluster_id;

assert.equal(isHealthView(validHealthBase), true, "valid no-snapshot body passes");
assert.equal(isHealthView({ ...validHealthBase, has_snapshot: true, collected_at: "2026-12-31T10:00:00Z", summary: { nodes: [], pods: [], deployments: [], events: [] } }), true, "valid snapshot body passes");
// Phase 7 pod security payloads inside the health inventory.
const secPod = {
  namespace: "default", name: "web", phase: "Running", ready: true, service_account: "web-sa",
  security: {
    host_network: true, host_pid: false, host_ipc: false, automount_sa_token: false,
    run_as_user: 1000, run_as_non_root: true,
    containers: [{
      name: "main", image: "registry.example/web:v1", privileged: true, run_as_user: 0,
      allow_privilege_escalation: false, capabilities_add: ["SYS_ADMIN"],
      has_readiness_probe: true, has_liveness_probe: false, has_startup_probe: false,
      has_requests: true, has_limits: false,
    }],
  },
};
const secSummary = (pod, extra = {}) => ({ security_metadata: true, nodes: [], pods: [pod], deployments: [], events: [], ...extra });
const secHealth = (summary) => ({ ...validHealthBase, has_snapshot: true, collected_at: "2026-12-31T10:00:00Z", summary });
assert.equal(isHealthView(secHealth(secSummary(secPod))), true, "pod security payload passes");
assert.equal(isHealthView(secHealth(secSummary({ ...secPod, security: { ...secPod.security, containers: [{ ...secPod.security.containers[0], capabilities_add: [1] }] } }))), false, "non-string capability rejected");
assert.equal(isHealthView(secHealth(secSummary({ ...secPod, security: { ...secPod.security, host_network: "yes" } }))), false, "non-boolean host flag rejected");
assert.equal(isHealthView(secHealth(secSummary(secPod, { security_metadata: "yes" }))), false, "non-boolean capability marker rejected");
assert.equal(isHealthView(secHealth({ nodes: [], pods: [{ namespace: "default", name: "web", phase: "Running", ready: true }], deployments: [], events: [] })), true, "pre-Phase-7 pod without security still passes");
assert.equal(isHealthView({}), false, "empty object is not a health view");
assert.equal(isHealthView(null), false);
assert.equal(isHealthView([]), false);
assert.equal(isHealthView("health"), false);
assert.equal(isHealthView(missingHasSnapshot), false, "missing has_snapshot");
assert.equal(isHealthView({ ...validHealthBase, has_snapshot: "false" }), false, 'has_snapshot "false" string');
assert.equal(isHealthView({ ...validHealthBase, has_snapshot: "true" }), false);
assert.equal(isHealthView({ ...validHealthBase, has_snapshot: 1 }), false, "has_snapshot number");
assert.equal(isHealthView({ ...validHealthBase, has_snapshot: 0 }), false, "has_snapshot 0 must not read as false");
assert.equal(isHealthView(missingClusterId), false, "missing cluster_id");
assert.equal(isHealthView({ ...validHealthBase, name: null }), false);
assert.equal(isHealthView({ ...validHealthBase, status: 42 }), false);
assert.equal(isHealthView({ ...validHealthBase, stale: "no" }), false);
assert.equal(isHealthView({ ...validHealthBase, collected_at: 123 }), false);
assert.equal(isHealthView({ ...validHealthBase, schema_version: "1" }), false);
assert.equal(isHealthView({ ...validHealthBase, collector_version: false }), false);
assert.equal(isHealthView({ ...validHealthBase, summary: [] }), false, "summary array");
assert.equal(isHealthView({ ...validHealthBase, summary: null }), false);
assert.equal(isHealthView({ ...validHealthBase, updated_at: 42 }), false, "present-but-mistyped updated_at");
const missingUpdatedAt = { ...validHealthBase };
delete missingUpdatedAt.updated_at;
assert.equal(isHealthView(missingUpdatedAt), false, "updated_at is always serialized by the health handler");

const invEmpty = await fetchClusterHealth("c1", fakeFetch({ body: {} }));
assert.equal(invEmpty.kind, "invalid-response", "HTTP 200 {} is invalid, not no-snapshot");
assert.match(invEmpty.message, /invalid/i);
assert.match(invEmpty.message, /health/i);

const invMissing = await fetchClusterHealth("c1", fakeFetch({ body: missingHasSnapshot }));
assert.equal(invMissing.kind, "invalid-response");

const invStringFalse = await fetchClusterHealth("c1", fakeFetch({ body: { ...validHealthBase, has_snapshot: "false" } }));
assert.equal(invStringFalse.kind, "invalid-response", '"false" must never classify as no-snapshot');

const invNumber = await fetchClusterHealth("c1", fakeFetch({ body: { ...validHealthBase, has_snapshot: 0 } }));
assert.equal(invNumber.kind, "invalid-response");

const stillValidNone = await fetchClusterHealth("c1", fakeFetch({ body: validHealthBase }));
assert.equal(stillValidNone.kind, "no-snapshot", "genuinely valid no-snapshot body still classifies as no-snapshot");

console.log("Dashboard health response-validation tests: PASS");

// --- nested health inventory validation (PR #58 final hardening) ---
// Mirrors the collector snapshot contract: a snapshot summary always
// carries nodes/pods/deployments/events arrays with typed entries.
const snapWith = (summary) => ({
  ...validHealthBase,
  has_snapshot: true,
  collected_at: "2026-12-31T10:00:00Z",
  summary,
});
const emptyInventory = { nodes: [], pods: [], deployments: [], events: [] };
const fullInventory = {
  server_version: "v1.34.0",
  nodes: [{ name: "node-1", ready: true, kubelet_version: "v1.34.0" }],
  pods: [{ namespace: "default", name: "web-abc", phase: "Running", ready: true, reason: "Running" }],
  deployments: [{
    namespace: "default", name: "web", desired: 2, ready: 2, available: 2, updated: 2,
    labels: { app: "web" },
    containers: [{ name: "app", image: "nginx:1.27", env_names: ["MODE"] }],
  }],
  events: [{ namespace: "default", name: "web-abc", reason: "Pulled", type: "Normal", count: 1, message: "ok" }],
};

assert.equal(isHealthView(snapWith(emptyInventory)), true, "empty inventory arrays are valid");
assert.equal(isHealthView(snapWith(fullInventory)), true, "contract-shaped populated inventory is valid");
assert.equal(isHealthView(snapWith({ pods: [], deployments: [], events: [] })), false, "missing nodes array");
assert.equal(isHealthView(snapWith({ ...emptyInventory, nodes: "x" })), false);
assert.equal(isHealthView(snapWith({ ...emptyInventory, nodes: [{}] })), false, "node missing name/ready");
assert.equal(isHealthView(snapWith({ ...emptyInventory, nodes: [{ name: "n", ready: "yes" }] })), false, "node ready must be boolean");
assert.equal(isHealthView(snapWith({ ...emptyInventory, nodes: [{ name: "n", ready: true, kubelet_version: 5 }] })), false);
assert.equal(isHealthView(snapWith({ ...emptyInventory, pods: [{ namespace: "d", name: "p", ready: true }] })), false, "pod missing phase");
assert.equal(isHealthView(snapWith({ ...emptyInventory, pods: [{ namespace: "d", name: "p", phase: "Running", ready: 1 }] })), false, "pod ready must be boolean");
assert.equal(isHealthView(snapWith({ ...emptyInventory, deployments: [{ namespace: "d", name: "w", desired: "2", ready: 2, available: 2, updated: 2 }] })), false, "deployment counts must be numbers");
assert.equal(isHealthView(snapWith({ ...emptyInventory, deployments: [{ namespace: "d", name: "w", desired: 2, ready: 2, available: 2 }] })), false, "deployment missing updated");
assert.equal(isHealthView(snapWith({ ...emptyInventory, deployments: [{ namespace: "d", name: "w", desired: 2, ready: 2, available: 2, updated: 2, labels: { app: 1 } }] })), false, "label values must be strings");
assert.equal(isHealthView(snapWith({ ...emptyInventory, deployments: [{ namespace: "d", name: "w", desired: 2, ready: 2, available: 2, updated: 2, containers: "x" }] })), false);
assert.equal(isHealthView(snapWith({ ...emptyInventory, deployments: [{ namespace: "d", name: "w", desired: 2, ready: 2, available: 2, updated: 2, containers: [{ name: "app" }] }] })), false, "container missing image");
assert.equal(isHealthView(snapWith({ ...emptyInventory, deployments: [{ namespace: "d", name: "w", desired: 2, ready: 2, available: 2, updated: 2, containers: [{ name: "app", image: "i", env_names: "MODE" }] }] })), false, "env_names must be an array");
assert.equal(isHealthView(snapWith({ ...emptyInventory, deployments: [{ namespace: "d", name: "w", desired: 2, ready: 2, available: 2, updated: 2, containers: [{ name: "app", image: "i", env_names: [1] }] }] })), false, "env_names entries must be strings");
assert.equal(isHealthView(snapWith({ ...emptyInventory, events: [{ namespace: "d", name: "p", reason: "R", type: "Warning", count: "3", message: "m" }] })), false, "event count must be a number");
assert.equal(isHealthView(snapWith({ ...emptyInventory, events: [{ namespace: "d", name: "p", reason: "R", type: "Warning", count: 3 }] })), false, "event missing message");
assert.equal(isHealthView(snapWith({ ...emptyInventory, server_version: 123 })), false, "server_version must be a string");

const invNested = await fetchClusterHealth("c1", fakeFetch({
  body: snapWith({ ...emptyInventory, deployments: [{ namespace: "d", name: "w", desired: "2", ready: 2, available: 2, updated: 2 }] }),
}));
assert.equal(invNested.kind, "invalid-response", "malformed nested inventory is invalid-response, not snapshot");

const validSnap = await fetchClusterHealth("c1", fakeFetch({ body: snapWith(fullInventory) }));
assert.equal(validSnap.kind, "snapshot", "contract-valid populated inventory classifies as snapshot");

console.log("Dashboard nested health-inventory validation tests: PASS");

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

// --- module response validation (PR #58 final review) ---
// Missing/mistyped list fields are invalid (null) so the section
// shows an error — never a silently empty findings list. A genuine
// empty array stays valid-empty.
assert.deepEqual(moduleList({ drift: [] }, "drift"), [], "valid empty array is genuinely empty");
assert.deepEqual(moduleList({ drift: [{ id: "f1" }] }, "drift"), [{ id: "f1" }]);
assert.equal(moduleList({}, "drift"), null, "missing array field");
assert.equal(moduleList({ drift: "nope" }, "drift"), null, "string is not an array");
assert.equal(moduleList({ drift: {} }, "drift"), null, "object is not an array");
assert.equal(moduleList({ drift: 42 }, "drift"), null);
assert.equal(moduleList({ drift: null }, "drift"), null);
assert.equal(moduleList({ drift: [1, 2] }, "drift"), null, "non-object elements");
assert.equal(moduleList({ drift: [null] }, "drift"), null);
assert.equal(moduleList({ drift: [["nested"]] }, "drift"), null, "array element is not a record");
assert.equal(moduleList(null, "drift"), null);
assert.equal(moduleList([], "drift"), null);
assert.equal(moduleList("payload", "drift"), null);
assert.equal(moduleList({ upgrade: [] }, "drift"), null, "wrong key present, required key missing");
assert.deepEqual(moduleList({ upgrade: [] }, "upgrade"), []);

// Baseline payload: { baseline: null } is valid-empty ("no baseline
// active"); anything missing/mistyped must fail validation so the
// section shows an error instead.
assert.deepEqual(parseDriftBaseline({ baseline: null }), { ok: true, baseline: null });
const goodBaseline = parseDriftBaseline({
  baseline: {
    id: "b1", revision: 2, created_at: "2026-12-31T00:00:00Z",
    deployments: [{ namespace: "default", name: "web", replicas: 3 }],
  },
});
assert.equal(goodBaseline.ok, true);
assert.equal(goodBaseline.baseline.revision, 2);
assert.equal(goodBaseline.baseline.deployments.length, 1);
assert.equal(parseDriftBaseline({}).ok, false, "missing baseline field");
assert.equal(parseDriftBaseline(null).ok, false);
assert.equal(parseDriftBaseline({ baseline: "none" }).ok, false);
assert.equal(parseDriftBaseline({ baseline: 42 }).ok, false);
assert.equal(parseDriftBaseline({ baseline: { id: "b1", revision: 2, created_at: "t" } }).ok, false, "missing deployments");
assert.equal(parseDriftBaseline({ baseline: { id: "b1", revision: 2, created_at: "t", deployments: {} } }).ok, false);
assert.equal(parseDriftBaseline({ baseline: { id: "b1", revision: "2", created_at: "t", deployments: [] } }).ok, false, "revision must be a number");
assert.equal(parseDriftBaseline({ baseline: { id: 7, revision: 2, created_at: "t", deployments: [] } }).ok, false);
assert.equal(parseDriftBaseline({ baseline: { id: "b1", revision: 2, created_at: "t", deployments: [{ namespace: "default", name: "web" }] } }).ok, false, "deployment missing replicas");
assert.equal(parseDriftBaseline({ baseline: { id: "b1", revision: 2, created_at: "t", deployments: [{ namespace: "default", name: "web", replicas: "3" }] } }).ok, false);

console.log("Dashboard module response-validation tests: PASS");

// --- per-record module validation (PR #58 final hardening) ---
// Guards mirror the Go list contracts (modules.go): non-pointer
// fields are always that JSON type, pointer fields are value-or-null,
// RawMessage fields are present with arbitrary JSON or null.
const without = (obj, key) => { const copy = { ...obj }; delete copy[key]; return copy; };

const driftFinding = {
  id: "d1", resource_kind: "Deployment", resource_namespace: "default",
  resource_name: "web", severity: "warning", message: "replicas differ",
  finding_key: "Deployment/default/web/replicas", baseline_revision: 3,
  expected: { replicas: 2 }, observed: { replicas: 1 },
  status: "open", detected_at: "2026-12-31T09:00:00Z", last_seen_at: "2026-12-31T10:00:00Z",
  reopen_count: 0, remediated_at: null,
};
assert.equal(isDriftFinding(driftFinding), true, "contract-shaped drift finding passes");
assert.equal(isDriftFinding({ ...driftFinding, resource_namespace: null }), true, "cluster-scoped finding: null namespace");
assert.equal(isDriftFinding({ ...driftFinding, expected: null, observed: null }), true, "RawMessage null is contract-valid");
assert.equal(isDriftFinding({ ...driftFinding, remediated_at: "2026-12-31T11:00:00Z" }), true);
assert.equal(isDriftFinding(null), false);
assert.equal(isDriftFinding({ ...driftFinding, id: 42 }), false);
assert.equal(isDriftFinding(without(driftFinding, "finding_key")), false, "missing finding_key");
assert.equal(isDriftFinding({ ...driftFinding, resource_namespace: 7 }), false);
assert.equal(isDriftFinding({ ...driftFinding, baseline_revision: "3" }), false);
assert.equal(isDriftFinding(without(driftFinding, "expected")), false, "missing expected (RawMessage key must be present)");
assert.equal(isDriftFinding({ ...driftFinding, detected_at: 123 }), false);
assert.equal(isDriftFinding({ ...driftFinding, reopen_count: "0" }), false);
assert.equal(isDriftFinding({ ...driftFinding, remediated_at: 5 }), false);
assert.equal(isDriftFinding({ ...driftFinding, status: null }), false);

const upgradeRecord = {
  id: "u1", current_version: "v1.34.0", target_version: "v1.35.0", status: "warning",
  blockers: [], findings: [{ code: "kubelet_skew" }], evidence: { kubelet_minor_versions: ["v1.34.0"] },
  dataset_version: "2026.1", evaluated_at: "2026-12-31T10:00:00Z",
  snapshot_collection_id: "col-1", snapshot_collected_at: "2026-12-31T09:59:00Z", stale: false,
};
assert.equal(isUpgradeAssessment(upgradeRecord), true, "contract-shaped upgrade assessment passes");
assert.equal(isUpgradeAssessment({ ...upgradeRecord, snapshot_collection_id: null, snapshot_collected_at: null, evidence: null }), true, "legacy/nullables pass");
assert.equal(isUpgradeAssessment({ ...upgradeRecord, current_version: "" }), true, "empty string version is contract-valid (legacy row)");
assert.equal(isUpgradeAssessment(without(upgradeRecord, "stale")), false, "stale is always serialized by the handler");
assert.equal(isUpgradeAssessment({ ...upgradeRecord, stale: "false" }), false);
assert.equal(isUpgradeAssessment({ ...upgradeRecord, evaluated_at: 42 }), false);
assert.equal(isUpgradeAssessment({ ...upgradeRecord, snapshot_collected_at: 42 }), false);
assert.equal(isUpgradeAssessment({ ...upgradeRecord, current_version: null }), false, "non-pointer string must not be null");
assert.equal(isUpgradeAssessment(without(upgradeRecord, "findings")), false, "missing findings RawMessage key");
assert.equal(isUpgradeAssessment(without(upgradeRecord, "dataset_version")), false);

const securityRecord = {
  id: "s1", check_id: "KSR-PRIV-001", category: "privilege", severity: "critical",
  title: "Privileged container", resource_kind: "Pod", resource_namespace: "default",
  resource_name: "web-0", details: { catalogue_version: "2027-01-02.1" },
  status: "open", detected_at: "2026-12-31T09:00:00Z", last_seen_at: "2026-12-31T10:00:00Z",
  resolved_at: null, reopen_count: 0,
};
assert.equal(isSecurityFinding(securityRecord), true, "contract-shaped security finding passes");
assert.equal(isSecurityFinding({ ...securityRecord, resolved_at: "2026-12-31T11:00:00Z" }), true);
assert.equal(isSecurityFinding(without(securityRecord, "title")), false);
assert.equal(isSecurityFinding(without(securityRecord, "details")), false, "missing details RawMessage key");
assert.equal(isSecurityFinding({ ...securityRecord, resolved_at: 5 }), false);
assert.equal(isSecurityFinding({ ...securityRecord, severity: null }), false);
assert.equal(isSecurityFinding(without(securityRecord, "check_id")), false, "Phase 7 check_id required");
assert.equal(isSecurityFinding({ ...securityRecord, reopen_count: "1" }), false, "reopen_count must be a number");
assert.equal(isSecurityFinding(without(securityRecord, "status")), false, "lifecycle status required");
assert.equal(isSecurityFinding({ ...securityRecord, last_seen_at: 42 }), false);
assert.equal(isSecurityFinding({ ...securityRecord, resource_name: null }), false);
// Legacy rows backfilled by migration 000013 keep empty identity fields.
assert.equal(isSecurityFinding({
  ...securityRecord, check_id: "", resource_kind: "", resource_namespace: "", resource_name: "",
}), true, "legacy backfilled finding passes");

// parseSecurityDetails extracts engine explanation/guidance/evidence
// defensively; legacy or malformed details degrade to nulls.
const parsedDetails = parseSecurityDetails({
  catalogue_version: "2027-01-02.1", explanation: "Privileged mode.", guidance: "Set privileged: false.",
  evidence: { container: "main", privileged: true, image: "nginx", capabilities_add: ["SYS_ADMIN", "ALL"], nested: { x: 1 } },
});
assert.equal(parsedDetails.catalogueVersion, "2027-01-02.1");
assert.equal(parsedDetails.explanation, "Privileged mode.");
assert.equal(parsedDetails.guidance, "Set privileged: false.");
assert.deepEqual(parsedDetails.evidence, [
  ["container", "main"], ["privileged", "true"], ["image", "nginx"], ["capabilities_add", "SYS_ADMIN, ALL"],
]);
assert.deepEqual(parseSecurityDetails({}), { catalogueVersion: null, explanation: null, guidance: null, evidence: [] });
assert.deepEqual(parseSecurityDetails("junk"), { catalogueVersion: null, explanation: null, guidance: null, evidence: [] });

const remediationRecord = {
  id: "r1", title: "Scale web", description: "Replicas drifted", priority: "high",
  status: "open", source_type: "drift_finding", source_id: "d1",
  created_at: "2026-12-31T09:00:00Z", resolved_at: null,
};
assert.equal(isRemediationItem(remediationRecord), true, "contract-shaped remediation item passes");
assert.equal(isRemediationItem({ ...remediationRecord, source_type: null, source_id: null }), true, "null source pointers pass");
assert.equal(isRemediationItem({ ...remediationRecord, description: null }), false, "description is a non-pointer Go string");
assert.equal(isRemediationItem(without(remediationRecord, "priority")), false);
assert.equal(isRemediationItem({ ...remediationRecord, created_at: 42 }), false);
assert.equal(isRemediationItem({ ...remediationRecord, source_id: 7 }), false);

// One malformed record invalidates the whole section list — never a
// partial list, never an empty list. Valid empty stays empty.
assert.equal(moduleList({ drift: [driftFinding, { id: "bad" }] }, "drift", isDriftFinding), null, "malformed sibling rejects the list");
assert.deepEqual(moduleList({ drift: [driftFinding] }, "drift", isDriftFinding), [driftFinding]);
assert.deepEqual(moduleList({ drift: [] }, "drift", isDriftFinding), [], "valid empty drift list stays empty");
assert.deepEqual(moduleList({ upgrade: [] }, "upgrade", isUpgradeAssessment), []);
assert.deepEqual(moduleList({ security: [] }, "security", isSecurityFinding), []);
assert.deepEqual(moduleList({ remediation: [] }, "remediation", isRemediationItem), []);
assert.equal(moduleList({ upgrade: [{ id: "u1" }] }, "upgrade", isUpgradeAssessment), null, "truncated upgrade record rejects");

// Baseline deployment optionals per DeploymentBaseline contract.
const baselineWith = (deployment) => parseDriftBaseline({ baseline: { id: "b1", revision: 1, created_at: "t", deployments: [deployment] } });
const baseDeployment = { namespace: "default", name: "web", replicas: 3 };
assert.equal(baselineWith(baseDeployment).ok, true, "minimal deployment passes");
assert.equal(baselineWith({ ...baseDeployment, severity: "warning" }).ok, true);
assert.equal(baselineWith({ ...baseDeployment, severity: 3 }).ok, false);
assert.equal(baselineWith({ ...baseDeployment, labels: { app: "web" } }).ok, true);
assert.equal(baselineWith({ ...baseDeployment, labels: null }).ok, true, "null labels (no omitempty) pass");
assert.equal(baselineWith({ ...baseDeployment, labels: { app: 1 } }).ok, false, "label values must be strings");
assert.equal(baselineWith({ ...baseDeployment, containers: null }).ok, true, "null containers pass");
assert.equal(baselineWith({ ...baseDeployment, containers: [{ name: "app", image: "nginx:1.27", env_names: ["MODE"] }] }).ok, true);
assert.equal(baselineWith({ ...baseDeployment, containers: [{ name: "app", image: "nginx:1.27", env_names: null }] }).ok, true);
assert.equal(baselineWith({ ...baseDeployment, containers: [{ name: "app" }] }).ok, false, "container missing image");
assert.equal(baselineWith({ ...baseDeployment, containers: [{ name: "app", image: "i", env_names: "MODE" }] }).ok, false);
assert.equal(baselineWith({ ...baseDeployment, containers: [{ name: "app", image: "i", env_names: [1] }] }).ok, false, "env_names entries must be strings");

console.log("Dashboard per-record module validation tests: PASS");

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
  { id: "r6", name: "invalid-body", kube_version: "v1.34.0", region: "x", status: "enrolling" },
];
const regressionResults = {
  r1: { kind: "snapshot", health: { cluster_id: "r1", name: "with-snapshot", status: "healthy", collected_at: "2026-12-31T10:00:00Z", has_snapshot: true, stale: false, schema_version: 1, collector_version: "0.2.0", summary: {} } },
  r2: { kind: "no-snapshot", health: { cluster_id: "r2", name: "never-collected", status: "unknown", collected_at: null, has_snapshot: false, stale: false, schema_version: null, collector_version: null, summary: {} } },
  r3: { kind: "http-error", httpStatus: 503, message: "Cluster health is unavailable right now. Your sign-in is still valid; reload to try again." },
  r4: { kind: "network-error", message: "Could not reach the API to load cluster health. Your sign-in is still valid; reload to try again." },
  r5: { kind: "http-error", httpStatus: 401, message: "Your session is missing or has expired, so cluster health could not be loaded. Sign in again." },
  r6: { kind: "invalid-response", message: "The API returned an invalid health response (missing or mistyped fields), so this cluster's health is unavailable. Reload to try again." },
};
const regression = summarizeOverview(regressionClusters, regressionResults);
assert.equal(regression.total, 6);
assert.equal(regression.healthy, 1);
assert.equal(regression.awaitingCollector, 1, "only the successful no-snapshot response awaits collection");
assert.equal(regression.unavailable, 4, "HTTP, network and invalid-response failures are unavailable, not awaiting");
assert.equal(regression.unknown, 1, "the never-collected cluster is unknown");
assert.equal(regression.degraded, 0, "registered degraded status must not leak through a failed health load");
assert.equal(regression.unreachable, 0);
assert.equal(effectiveStatus(regressionClusters[2], regressionResults.r3), "unavailable");
assert.equal(effectiveStatus(regressionClusters[3], regressionResults.r4), "unavailable");
assert.equal(effectiveStatus(regressionClusters[4], regressionResults.r5), "unavailable");
assert.equal(effectiveStatus(regressionClusters[5], regressionResults.r6), "unavailable", "invalid response is unavailable, never unknown/awaiting");

console.log("Dashboard metrics derivation tests: PASS");
console.log("Dashboard unavailable-health regression tests: PASS");

// --- Phase 8: reports & remediation guards/loaders -------------------
const phase8Cluster = "11111111-1111-4111-8111-111111111111";

const validSummary = {
  id: "rpt-1", title: "Weekly", generated_at: "2026-12-31T12:00:00Z",
  generated_by_user_id: "u1", content_version: "1.0",
  source_collected_at: "2026-12-31T11:58:00Z", source_stale: false,
  health_status: "healthy", drift_open: 1, security_open: 2, upgrade_status: "blocked",
};
assert.equal(isReportSummary(validSummary), true, "valid report summary rejected");
assert.equal(isReportSummary({ ...validSummary, drift_open: "1" }), false, "string drift_open accepted");
assert.equal(isReportSummary({ ...validSummary, source_stale: "false" }), false, "string source_stale accepted");
const { source_collected_at: _drop, ...summaryNoSource } = validSummary;
assert.equal(isReportSummary(summaryNoSource), false, "missing source_collected_at accepted (API always sends it)");

const validContent = {
  content_version: "1.0", generated_at: "2026-12-31T12:00:00Z",
  provider_id: "p1", customer_id: "c1", cluster_id: phase8Cluster,
  health: { availability: "available", stale: true, status: "degraded" },
  drift: { availability: "available", total: 1, open: 1, findings: [] },
  upgrade: { availability: "unavailable", note: "No upgrade readiness assessment has been recorded for this cluster." },
  security: { availability: "unavailable", total: 0, open: 0, findings: [], note: "no metadata" },
  limitations: ["Point-in-time snapshot."],
};
assert.equal(isReportContent(validContent), true, "valid report content rejected");
assert.equal(isReportContent({ ...validContent, health: { availability: "pass", stale: false } }), false,
  "invented 'pass' availability accepted");
assert.equal(isReportContent({ ...validContent, limitations: "none" }), false, "non-array limitations accepted");

const validSchedule = {
  id: "s1", provider_id: "p1", customer_id: "c1", cluster_id: phase8Cluster,
  interval_hours: 168, enabled: true, next_run_at: "2027-01-07T12:00:00Z",
  created_by_user_id: "u1", last_report_id: null, created_at: "2026-12-31T12:00:00Z",
};
assert.equal(isReportSchedule(validSchedule), true, "valid schedule rejected");
assert.equal(isReportSchedule({ ...validSchedule, interval_hours: "168" }), false, "string interval accepted");

const validItem = {
  id: "i1", provider_id: "p1", customer_id: "c1", cluster_id: phase8Cluster,
  title: "Rotate cert", description: "expiring", priority: "high", status: "blocked",
  source_type: "security_finding", source_id: "f1",
  created_by_user_id: "u1", assignee_user_id: null, due_at: "2027-01-02T00:00:00Z",
  created_at: "2026-12-31T12:00:00Z", resolved_at: null, event_count: 3,
};
assert.equal(isRemediationItemView(validItem), true, "valid remediation item rejected");
assert.equal(isRemediationItemView({ ...validItem, status: "doing" }), false, "unknown status accepted");
const { event_count: _dropCount, ...itemNoCount } = validItem;
assert.equal(isRemediationItemView(itemNoCount), false, "missing event_count accepted");
// omitempty pointer fields may be absent entirely.
const { assignee_user_id: _a, due_at: _d, resolved_at: _r, ...itemSparse } = validItem;
assert.equal(isRemediationItemView(itemSparse), true, "absent omitempty pointers rejected");

const validEvent = {
  id: "e1", event_type: "status_changed", actor_user_id: "u1",
  from_status: "open", to_status: "acknowledged",
  from_assignee_user_id: null, to_assignee_user_id: null,
  note: "", created_at: "2026-12-31T12:05:00Z",
};
assert.equal(isRemediationEvent(validEvent), true, "valid event rejected");
assert.equal(isRemediationEvent({ ...validEvent, note: 42 }), false, "numeric note accepted");
assert.equal(isAssignee({ id: "u1", email: "a@b.example", display_name: "A", role: "provider_admin" }), true);
assert.equal(isAssignee({ id: "u1", email: "a@b.example", display_name: "A" }), false, "missing role accepted");

assert.equal(canWritePhase8("provider_admin"), true);
assert.equal(canWritePhase8("provider_operator"), true);
assert.equal(canWritePhase8("customer_viewer"), false);
assert.equal(canWritePhase8(null), false);
assert.equal(canWritePhase8("superadmin"), false);

assert.equal(remediationQuery({}), "");
assert.match(remediationQuery({ status: "open", overdue: true }), /status=open/);
assert.match(remediationQuery({ status: "open", overdue: true }), /overdue=true/);
assert.match(remediationQuery({ assigneeUserId: "unassigned" }), /assignee_user_id=unassigned/);

// Loader validation branches are covered by the guard assertions
// above (moduleList + per-item guards reject malformed lists).

const transitionBody = async (path, init) => {
  assert.equal(init.method, "POST");
  const body = JSON.parse(init.body);
  assert.equal(body.to_status, "acknowledged");
  assert.equal(body.idempotency_key, "key-1");
  assert.match(path, /\/remediation\/i1\/transition$/);
  return {
    ok: true, status: 200,
    json: async () => ({ ...validItem, status: "acknowledged" }),
  };
};
const transitionResult = await transitionRemediationItem(phase8Cluster, "i1", "acknowledged", "key-1", transitionBody);
assert.equal(transitionResult.ok, true, "valid transition response rejected");

const generateResult = await generateReport(phase8Cluster, { title: "W" }, async () => ({
  ok: true, status: 201,
  json: async () => ({
    ...validSummary, provider_id: "p1", customer_id: "c1", cluster_id: phase8Cluster,
    content: validContent,
  }),
}));
assert.equal(generateResult.ok, true, "valid generate response rejected");

console.log("Phase 8 dashboard guard/mutation tests: PASS");
