import { cookies } from "next/headers";
import { NextResponse } from "next/server";

const clusterIDPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const moduleNames = new Set(["health", "drift", "drift-baselines", "upgrade", "security", "remediation", "reports", "report-schedules"]);
const remediationActions = new Set(["transition", "assign", "comments", "due"]);
// Only these query parameters are ever forwarded upstream. Anything
// else the browser sends is dropped, never proxied.
const forwardedQueryParams = ["limit", "status", "priority", "assignee_user_id", "overdue", "due_before", "format"];

function clusterPath(parts: string[]): parts is [string, string, "clusters", string, ...string[]] {
  return parts[0] === "api" && parts[1] === "v1" && parts[2] === "clusters" && clusterIDPattern.test(parts[3] ?? "");
}

function allowedApiPath(parts: string[], method: "GET" | "POST" | "DELETE"): string | null {
  if (method === "GET" && parts.length === 3 && parts[0] === "api" && parts[1] === "v1" && parts[2] === "me") {
    return "/api/v1/me";
  }
  if (parts.length === 3 && parts[0] === "api" && parts[1] === "v1" && parts[2] === "clusters") {
    return "/api/v1/clusters";
  }
  if (!clusterPath(parts)) return null;
  const clusterID = parts[3];

  // Collector credential lifecycle (provider_admin only at the API):
  // creation is POST-only and revocation is DELETE-only. Neither is
  // reachable via GET, and IDs must be UUIDs — no arbitrary proxying.
  if (method === "POST" && parts.length === 5 && parts[4] === "collector-credentials") {
    return `/api/v1/clusters/${clusterID}/collector-credentials`;
  }
  if (method === "DELETE" && parts.length === 6 && parts[4] === "collector-credentials" && clusterIDPattern.test(parts[5])) {
    return `/api/v1/clusters/${clusterID}/collector-credentials/${parts[5]}`;
  }

  // Phase 8 reports: list + detail + export are GET; generation is
  // POST-only (write-any at the API). Report IDs must be UUIDs.
  if (parts.length === 6 && parts[4] === "reports" && clusterIDPattern.test(parts[5])) {
    return method === "GET" ? `/api/v1/clusters/${clusterID}/reports/${parts[5]}` : null;
  }
  if (parts.length === 7 && parts[4] === "reports" && clusterIDPattern.test(parts[5]) && parts[6] === "export") {
    return method === "GET" ? `/api/v1/clusters/${clusterID}/reports/${parts[5]}/export` : null;
  }
  if (parts.length === 7 && parts[4] === "report-schedules" && clusterIDPattern.test(parts[5]) && parts[6] === "disable") {
    return method === "POST" ? `/api/v1/clusters/${clusterID}/report-schedules/${parts[5]}/disable` : null;
  }

  // Phase 8 remediation: detail + assignees are GET; create and the
  // four item actions are POST-only (write-any at the API).
  if (parts.length === 6 && parts[4] === "remediation") {
    if (parts[5] === "assignees") {
      return method === "GET" ? `/api/v1/clusters/${clusterID}/remediation/assignees` : null;
    }
    return method === "GET" && clusterIDPattern.test(parts[5])
      ? `/api/v1/clusters/${clusterID}/remediation/${parts[5]}`
      : null;
  }
  if (parts.length === 7 && parts[4] === "remediation" && clusterIDPattern.test(parts[5]) && remediationActions.has(parts[6])) {
    return method === "POST" ? `/api/v1/clusters/${clusterID}/remediation/${parts[5]}/${parts[6]}` : null;
  }

  if (parts.length === 5 && moduleNames.has(parts[4])) {
    if (method === "GET") return `/api/v1/clusters/${clusterID}/${parts[4]}`;
    // POST creations: drift baselines and Phase 8 creates
    // (reports, schedules, remediation items). Read-only modules
    // (health/drift/upgrade/security) stay GET-only.
    if (method === "POST" && ["drift-baselines", "reports", "report-schedules", "remediation"].includes(parts[4])) {
      return `/api/v1/clusters/${clusterID}/${parts[4]}`;
    }
    return null;
  }
  if (method === "POST" && parts.length === 6 && parts[4] === "upgrade" && parts[5] === "evaluations") {
    return `/api/v1/clusters/${clusterID}/upgrade/evaluations`;
  }
  return null;
}

export async function GET(
  request: Request,
  context: { params: Promise<{ path: string[] }> },
): Promise<Response> {
  const { path } = await context.params;
  return proxy(request, path, "GET");
}

export async function POST(
  request: Request,
  context: { params: Promise<{ path: string[] }> },
): Promise<Response> {
  const { path } = await context.params;
  if (allowedApiPath(path, "POST") === null) {
    return NextResponse.json({ error: "not_found" }, { status: 404 });
  }
  return proxy(request, path, "POST");
}

export async function DELETE(
  request: Request,
  context: { params: Promise<{ path: string[] }> },
): Promise<Response> {
  const { path } = await context.params;
  const isCredentialRevocation =
    path.length === 6 && path[2] === "clusters" && clusterIDPattern.test(path[3]) &&
    path[4] === "collector-credentials" && clusterIDPattern.test(path[5]);
  if (!isCredentialRevocation) {
    return NextResponse.json({ error: "not_found" }, { status: 404 });
  }
  return proxy(request, path, "DELETE");
}

async function proxy(request: Request, parts: string[], method: "GET" | "POST" | "DELETE"): Promise<Response> {
  const apiPath = allowedApiPath(parts, method);
  if (!apiPath) return NextResponse.json({ error: "not_found" }, { status: 404 });

  const token = (await cookies()).get("ksr_access_token")?.value;
  if (!token) return NextResponse.json({ error: "unauthorized" }, { status: 401 });

  const apiBase = process.env.API_BASE_URL || "http://localhost:8080";
  let apiUrl: URL;
  try {
    const apiBaseUrl = new URL(apiBase);
    if (!["http:", "https:"].includes(apiBaseUrl.protocol)) throw new Error("invalid protocol");
    if (process.env.NODE_ENV === "production" && apiBaseUrl.protocol !== "https:") {
      throw new Error("production API_BASE_URL must use HTTPS");
    }
    if (apiBaseUrl.username || apiBaseUrl.password || apiBaseUrl.search || apiBaseUrl.hash) {
      throw new Error("API_BASE_URL must not contain credentials or query components");
    }
    apiUrl = new URL(apiPath, apiBaseUrl);
    // Forward only allowlisted query parameters (remediation
    // filters, report limit, export format). All other browser
    // query input is dropped.
    const incoming = new URL(request.url).searchParams;
    for (const key of forwardedQueryParams) {
      const value = incoming.get(key);
      if (value !== null && value !== "") apiUrl.searchParams.set(key, value);
    }
  } catch {
    return NextResponse.json({ error: "service_unavailable" }, { status: 503 });
  }

  let body: ArrayBuffer | undefined;
  if (method === "POST") {
    const boundedBody = await readBoundedBody(request, 1 << 20);
    if (boundedBody === null) return NextResponse.json({ error: "request_too_large" }, { status: 413 });
    body = boundedBody;
  }

  let upstream: Response;
  try {
    upstream = await fetch(apiUrl, {
      method,
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: "application/json",
        ...(method === "POST" ? { "Content-Type": request.headers.get("Content-Type") || "" } : {}),
      },
      ...(body === undefined ? {} : { body }),
      cache: "no-store",
      signal: AbortSignal.timeout(10000),
    });
  } catch {
    return NextResponse.json({ error: "service_unavailable" }, { status: 503 });
  }

  const headers: Record<string, string> = {
    "Content-Type": upstream.headers.get("Content-Type") || "application/json",
    "Cache-Control": "no-store",
  };
  // Export downloads carry an attachment filename; forward it so
  // the browser saves the export with the intended name.
  const disposition = upstream.headers.get("Content-Disposition");
  if (disposition) headers["Content-Disposition"] = disposition;
  return new Response(upstream.body, {
    status: upstream.status,
    headers,
  });
}

async function readBoundedBody(request: Request, limit: number): Promise<ArrayBuffer | null> {
  if (!request.body) return new ArrayBuffer(0);
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > limit) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const buffer = new ArrayBuffer(size);
  const body = new Uint8Array(buffer);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return buffer;
}
