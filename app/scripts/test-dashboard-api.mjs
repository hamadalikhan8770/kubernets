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
