// Dashboard data-loading helpers.
//
// Identity (/api/v1/me), cluster list (/api/v1/clusters), per-cluster
// health, and per-cluster module sections (drift/upgrade/security/
// remediation/baseline) are loaded and classified independently: a
// failure of one request must never erase another request's
// successfully loaded data, and a 401/403/5xx from one endpoint must
// not be reported as if it came from another. Messages are safe to
// display: they never include tokens, upstream bodies, or internal
// details.

import type { HealthResult, HealthView } from "./dashboard-metrics";

export type DashboardContext = "identity" | "clusters" | "health" | "module";

export type DashboardLoadResult<T> =
  | { status: "ok"; data: T }
  | { status: "error"; httpStatus: number | null; message: string };

const ERROR_SUBJECT: Record<DashboardContext, string> = {
  identity: "session",
  clusters: "clusters",
  health: "health",
  module: "this section",
};

const UNREADABLE_SUBJECT: Record<DashboardContext, string> = {
  identity: "your session",
  clusters: "clusters",
  health: "cluster health",
  module: "this section",
};

export function describeDashboardError(
  context: DashboardContext,
  httpStatus: number | null,
): string {
  const subject = ERROR_SUBJECT[context];
  switch (httpStatus) {
    case 401:
      if (context === "identity") return "Your session is missing or has expired. Sign in again.";
      if (context === "clusters") return "Your session is missing or has expired, so clusters could not be loaded. Sign in again.";
      if (context === "health") return "Your session is missing or has expired, so cluster health could not be loaded. Sign in again.";
      return "Your session is missing or has expired, so this section could not be loaded. Sign in again.";
    case 403:
      if (context === "identity") return "You are signed in, but this account is not authorized for this tenant (missing membership or role).";
      if (context === "clusters") return "Your account is not authorized to view clusters for this tenant.";
      if (context === "health") return "Your account is not authorized to view this cluster's health.";
      return "Your account is not authorized to view this section for this tenant.";
    case 503:
      if (context === "identity") return "The API is unavailable right now (its database or identity backend may still be starting). Reload in a moment.";
      if (context === "clusters") return "The clusters service is unavailable right now. Your sign-in is still valid; reload to try again.";
      if (context === "health") return "Cluster health is unavailable right now. Your sign-in is still valid; reload to try again.";
      return "This section is unavailable right now. Your sign-in is still valid; reload to try again.";
    case 500:
      return `The API returned a server error while loading ${subject}. Reload to try again.`;
    case null:
      if (context === "identity") return "Could not reach the API to verify your session. Check that the local stack is running, then reload.";
      if (context === "clusters") return "Could not reach the API to load clusters. Your sign-in is still valid; reload to try again.";
      if (context === "health") return "Could not reach the API to load cluster health. Your sign-in is still valid; reload to try again.";
      return "Could not reach the API to load this section. Your sign-in is still valid; reload to try again.";
    default:
      return `The API request for ${subject} failed (HTTP ${httpStatus}).`;
  }
}

export async function loadDashboardJson<T>(
  path: string,
  context: DashboardContext,
  fetcher: typeof fetch = fetch,
): Promise<DashboardLoadResult<T>> {
  let response: Response;
  try {
    response = await fetcher(path, { cache: "no-store" });
  } catch {
    return { status: "error", httpStatus: null, message: describeDashboardError(context, null) };
  }
  if (!response.ok) {
    return {
      status: "error",
      httpStatus: response.status,
      message: describeDashboardError(context, response.status),
    };
  }
  try {
    return { status: "ok", data: (await response.json()) as T };
  } catch {
    return {
      status: "error",
      httpStatus: response.status,
      message: `The API returned an unreadable response while loading ${UNREADABLE_SUBJECT[context]}.`,
    };
  }
}

// Load one cluster's health view through the BFF and classify the
// outcome explicitly. Never throws and never collapses an HTTP error
// or network failure into "no snapshot": those are errors the UI
// must surface as unavailable health data, distinct from a cluster
// that has simply never been collected.
export async function fetchClusterHealth(
  clusterId: string,
  fetcher: typeof fetch = fetch,
): Promise<HealthResult> {
  const result = await loadDashboardJson<HealthView>(
    `/api/backend/api/v1/clusters/${encodeURIComponent(clusterId)}/health`,
    "health",
    fetcher,
  );
  if (result.status === "error") {
    return result.httpStatus === null
      ? { kind: "network-error", message: result.message }
      : { kind: "http-error", httpStatus: result.httpStatus, message: result.message };
  }
  return result.data.has_snapshot
    ? { kind: "snapshot", health: result.data }
    : { kind: "no-snapshot", health: result.data };
}
