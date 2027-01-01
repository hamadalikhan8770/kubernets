// Dashboard data-loading helpers.
//
// Identity (/api/v1/me) and cluster (/api/v1/clusters) requests are
// loaded and classified independently: a cluster-list failure must
// never erase a successfully verified identity, and a 401/403/5xx
// from one endpoint must not be reported as if it came from the
// other. Messages are safe to display: they never include tokens,
// upstream bodies, or internal details.

export type DashboardContext = "identity" | "clusters";

export type DashboardLoadResult<T> =
  | { status: "ok"; data: T }
  | { status: "error"; httpStatus: number | null; message: string };

export function describeDashboardError(
  context: DashboardContext,
  httpStatus: number | null,
): string {
  const subject = context === "identity" ? "session" : "clusters";
  switch (httpStatus) {
    case 401:
      return context === "identity"
        ? "Your session is missing or has expired. Sign in again."
        : "Your session is missing or has expired, so clusters could not be loaded. Sign in again.";
    case 403:
      return context === "identity"
        ? "You are signed in, but this account is not authorized for this tenant (missing membership or role)."
        : "Your account is not authorized to view clusters for this tenant.";
    case 503:
      return context === "identity"
        ? "The API is unavailable right now (its database or identity backend may still be starting). Reload in a moment."
        : "The clusters service is unavailable right now. Your sign-in is still valid; reload to try again.";
    case 500:
      return `The API returned a server error while loading ${subject}. Reload to try again.`;
    case null:
      return context === "identity"
        ? "Could not reach the API to verify your session. Check that the local stack is running, then reload."
        : "Could not reach the API to load clusters. Your sign-in is still valid; reload to try again.";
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
      message: `The API returned an unreadable response while loading ${context === "identity" ? "your session" : "clusters"}.`,
    };
  }
}
