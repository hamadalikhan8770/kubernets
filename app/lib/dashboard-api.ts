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

// --- Runtime response validation -----------------------------------
// API JSON is untrusted input until checked. These guards run on the
// parsed body before any field is treated as health/module data, so
// a 200 with an empty or malformed body can never masquerade as a
// genuine "no snapshot" or "empty findings" result.

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNullableString(value: unknown): boolean {
  return value === null || typeof value === "string";
}

function isNullableFiniteNumber(value: unknown): boolean {
  return value === null || (typeof value === "number" && Number.isFinite(value));
}

function isFiniteNumber(value: unknown): boolean {
  return typeof value === "number" && Number.isFinite(value);
}

function isStringRecord(value: unknown): boolean {
  return isRecord(value) && Object.values(value).every((entry) => typeof entry === "string");
}

// Nested inventory guards, mirroring the collector snapshot contract
// (services/collector/contract/snapshot.go): when a snapshot exists
// the summary always carries nodes/pods/deployments/events arrays
// (the collector initializes them non-nil) whose entries have the
// field types checked here. Optional collector fields are
// omitempty, so they may be absent but never mistyped.
function isSnapshotNode(value: unknown): boolean {
  return isRecord(value) &&
    typeof value.name === "string" &&
    typeof value.ready === "boolean" &&
    (value.kubelet_version === undefined || typeof value.kubelet_version === "string");
}

function isSnapshotPodContainerSecurity(value: unknown): boolean {
  if (!isRecord(value)) return false;
  if (typeof value.name !== "string" || typeof value.image !== "string") return false;
  if (typeof value.has_readiness_probe !== "boolean" ||
      typeof value.has_liveness_probe !== "boolean" ||
      typeof value.has_startup_probe !== "boolean" ||
      typeof value.has_requests !== "boolean" ||
      typeof value.has_limits !== "boolean") return false;
  const optionalBooleans = ["privileged", "run_as_non_root", "allow_privilege_escalation", "read_only_root_filesystem"];
  for (const key of optionalBooleans) {
    if (value[key] !== undefined && typeof value[key] !== "boolean") return false;
  }
  const optionalNumbers = ["run_as_user", "run_as_group"];
  for (const key of optionalNumbers) {
    if (value[key] !== undefined && !isFiniteNumber(value[key])) return false;
  }
  if (value.capabilities_add !== undefined &&
      !(Array.isArray(value.capabilities_add) && value.capabilities_add.every((capability) => typeof capability === "string"))) return false;
  return true;
}

function isSnapshotPodSecurity(value: unknown): boolean {
  if (!isRecord(value)) return false;
  if (typeof value.host_network !== "boolean" ||
      typeof value.host_pid !== "boolean" ||
      typeof value.host_ipc !== "boolean") return false;
  if (value.automount_sa_token !== undefined && typeof value.automount_sa_token !== "boolean") return false;
  if (value.run_as_non_root !== undefined && typeof value.run_as_non_root !== "boolean") return false;
  if (value.run_as_user !== undefined && !isFiniteNumber(value.run_as_user)) return false;
  if (value.run_as_group !== undefined && !isFiniteNumber(value.run_as_group)) return false;
  return Array.isArray(value.containers) && value.containers.every(isSnapshotPodContainerSecurity);
}

function isSnapshotPod(value: unknown): boolean {
  return isRecord(value) &&
    typeof value.namespace === "string" &&
    typeof value.name === "string" &&
    typeof value.phase === "string" &&
    typeof value.ready === "boolean" &&
    (value.reason === undefined || typeof value.reason === "string") &&
    (value.service_account === undefined || typeof value.service_account === "string") &&
    (value.security === undefined || isSnapshotPodSecurity(value.security));
}

function isSnapshotDeployment(value: unknown): boolean {
  if (!isRecord(value)) return false;
  if (typeof value.namespace !== "string" || typeof value.name !== "string") return false;
  if (!isFiniteNumber(value.desired) || !isFiniteNumber(value.ready) ||
      !isFiniteNumber(value.available) || !isFiniteNumber(value.updated)) return false;
  if (value.labels !== undefined && !isStringRecord(value.labels)) return false;
  if (value.containers !== undefined) {
    if (!Array.isArray(value.containers)) return false;
    for (const container of value.containers) {
      if (!isRecord(container) || typeof container.name !== "string" || typeof container.image !== "string") return false;
      if (container.env_names !== undefined &&
          !(Array.isArray(container.env_names) && container.env_names.every((name) => typeof name === "string"))) return false;
    }
  }
  return true;
}

function isSnapshotEvent(value: unknown): boolean {
  return isRecord(value) &&
    typeof value.namespace === "string" &&
    typeof value.name === "string" &&
    typeof value.reason === "string" &&
    typeof value.type === "string" &&
    typeof value.message === "string" &&
    isFiniteNumber(value.count);
}

function isValidInventory(summary: Record<string, unknown>): boolean {
  if (summary.server_version !== undefined && typeof summary.server_version !== "string") return false;
  if (summary.security_metadata !== undefined && typeof summary.security_metadata !== "boolean") return false;
  if (!Array.isArray(summary.nodes) || !summary.nodes.every(isSnapshotNode)) return false;
  if (!Array.isArray(summary.pods) || !summary.pods.every(isSnapshotPod)) return false;
  if (!Array.isArray(summary.deployments) || !summary.deployments.every(isSnapshotDeployment)) return false;
  if (!Array.isArray(summary.events) || !summary.events.every(isSnapshotEvent)) return false;
  return true;
}

// Structural validation of a health response body, mirroring the Go
// health handler contract (services/api/internal/health): every
// field is always serialized, so each must be present with the
// right type — in particular has_snapshot must be a real boolean
// ({}, a missing field, or "false"/1 are INVALID, never
// "no snapshot"), updated_at is always a timestamp string, and a
// present snapshot must carry a contract-valid nested inventory.
export function isHealthView(value: unknown): value is HealthView {
  if (!isRecord(value)) return false;
  if (typeof value.cluster_id !== "string") return false;
  if (typeof value.name !== "string") return false;
  if (typeof value.status !== "string") return false;
  if (typeof value.updated_at !== "string") return false;
  if (typeof value.has_snapshot !== "boolean") return false;
  if (typeof value.stale !== "boolean") return false;
  if (!isNullableString(value.collected_at)) return false;
  if (!isNullableFiniteNumber(value.schema_version)) return false;
  if (!isNullableString(value.collector_version)) return false;
  if (!isRecord(value.summary)) return false;
  if (value.has_snapshot && !isValidInventory(value.summary)) return false;
  return true;
}

const INVALID_HEALTH_MESSAGE =
  "The API returned an invalid health response (missing or mistyped fields), so this cluster's health is unavailable. Reload to try again.";

// Extract a required list field from a module payload (drift /
// upgrade / security / remediation). Returns null when the payload
// is not an object, the field is missing or not an array, or any
// element fails the item guard — callers must show a section error
// for null, never an empty or partial list. A genuine empty array
// returns []. Without a guard, elements must at least be objects.
export function moduleList<T>(
  payload: unknown,
  key: string,
  isValidItem?: (item: unknown) => boolean,
): T[] | null {
  if (!isRecord(payload)) return null;
  const value = payload[key];
  if (!Array.isArray(value)) return null;
  for (const item of value) {
    if (isValidItem ? !isValidItem(item) : !isRecord(item)) return null;
  }
  return value as T[];
}

function isNullableStringField(value: Record<string, unknown>, key: string): boolean {
  return key in value && isNullableString(value[key]);
}

// Per-record guards mirroring the Go list contracts in
// services/api/internal/modules/modules.go. Non-pointer string/int/
// bool fields are always serialized as that type; pointer fields
// (*string/*time) serialize as the value or null; json.RawMessage
// fields (expected/observed/blockers/findings/evidence/details)
// serialize as arbitrary JSON or null, so only their presence is
// part of the contract — the UI renders those defensively.
export function isDriftFinding(value: unknown): boolean {
  if (!isRecord(value)) return false;
  return typeof value.id === "string" &&
    typeof value.resource_kind === "string" &&
    isNullableStringField(value, "resource_namespace") &&
    typeof value.resource_name === "string" &&
    typeof value.severity === "string" &&
    typeof value.message === "string" &&
    typeof value.finding_key === "string" &&
    isFiniteNumber(value.baseline_revision) &&
    "expected" in value && "observed" in value &&
    typeof value.status === "string" &&
    typeof value.detected_at === "string" &&
    typeof value.last_seen_at === "string" &&
    isFiniteNumber(value.reopen_count) &&
    isNullableStringField(value, "remediated_at");
}

export function isUpgradeAssessment(value: unknown): boolean {
  if (!isRecord(value)) return false;
  return typeof value.id === "string" &&
    typeof value.current_version === "string" &&
    typeof value.target_version === "string" &&
    typeof value.status === "string" &&
    "blockers" in value && "findings" in value && "evidence" in value &&
    typeof value.dataset_version === "string" &&
    typeof value.evaluated_at === "string" &&
    isNullableStringField(value, "snapshot_collection_id") &&
    isNullableStringField(value, "snapshot_collected_at") &&
    typeof value.stale === "boolean";
}

export function isSecurityFinding(value: unknown): boolean {
  if (!isRecord(value)) return false;
  return typeof value.id === "string" &&
    typeof value.check_id === "string" &&
    typeof value.category === "string" &&
    typeof value.severity === "string" &&
    typeof value.title === "string" &&
    typeof value.resource_kind === "string" &&
    typeof value.resource_namespace === "string" &&
    typeof value.resource_name === "string" &&
    "details" in value &&
    typeof value.status === "string" &&
    typeof value.detected_at === "string" &&
    typeof value.last_seen_at === "string" &&
    isFiniteNumber(value.reopen_count) &&
    isNullableStringField(value, "resolved_at");
}

// Security finding details are a json.RawMessage on the API.
// Engine-produced findings carry explanation/guidance plus an
// evidence record; legacy rows may carry anything (often {}).
// Parse defensively: non-conforming shapes yield nulls rather
// than a failed list, because the finding itself is valid.
export interface SecurityFindingDetails {
  catalogueVersion: string | null;
  explanation: string | null;
  guidance: string | null;
  evidence: Array<[string, string]>;
}

function evidenceText(value: unknown): string | null {
  if (typeof value === "string") return value;
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  if (typeof value === "boolean") return value ? "true" : "false";
  if (Array.isArray(value) && value.every((entry) => typeof entry === "string")) {
    return (value as string[]).join(", ");
  }
  return null;
}

export function parseSecurityDetails(details: unknown): SecurityFindingDetails {
  const empty: SecurityFindingDetails = { catalogueVersion: null, explanation: null, guidance: null, evidence: [] };
  if (!isRecord(details)) return empty;
  const evidence: Array<[string, string]> = [];
  if (isRecord(details.evidence)) {
    for (const [key, value] of Object.entries(details.evidence)) {
      const text = evidenceText(value);
      if (text !== null) evidence.push([key, text]);
    }
  }
  return {
    catalogueVersion: typeof details.catalogue_version === "string" ? details.catalogue_version : null,
    explanation: typeof details.explanation === "string" ? details.explanation : null,
    guidance: typeof details.guidance === "string" ? details.guidance : null,
    evidence,
  };
}

export function isRemediationItem(value: unknown): boolean {
  if (!isRecord(value)) return false;
  return typeof value.id === "string" &&
    typeof value.title === "string" &&
    typeof value.description === "string" &&
    typeof value.priority === "string" &&
    typeof value.status === "string" &&
    isNullableStringField(value, "source_type") &&
    isNullableStringField(value, "source_id") &&
    typeof value.created_at === "string" &&
    isNullableStringField(value, "resolved_at");
}

// Minimal structural shape of a drift baseline the UI depends on.
export type DriftBaselineView = {
  id: string;
  revision: number;
  created_at: string;
  deployments: { namespace: string; name: string; replicas: number }[];
};

export type BaselineParseResult =
  | { ok: true; baseline: DriftBaselineView | null }
  | { ok: false };

// Validate a drift-baselines payload: { baseline: null } is a valid
// "no baseline"; anything missing or mistyped is { ok: false } so
// the section can show an error instead of "no baseline active".
export function parseDriftBaseline(payload: unknown): BaselineParseResult {
  if (!isRecord(payload) || !("baseline" in payload)) return { ok: false };
  const baseline = payload.baseline;
  if (baseline === null) return { ok: true, baseline: null };
  if (!isRecord(baseline)) return { ok: false };
  if (typeof baseline.id !== "string") return { ok: false };
  if (typeof baseline.created_at !== "string") return { ok: false };
  if (typeof baseline.revision !== "number" || !Number.isFinite(baseline.revision)) return { ok: false };
  if (!Array.isArray(baseline.deployments)) return { ok: false };
  for (const deployment of baseline.deployments) {
    if (
      !isRecord(deployment) ||
      typeof deployment.namespace !== "string" ||
      typeof deployment.name !== "string" ||
      typeof deployment.replicas !== "number" ||
      !Number.isFinite(deployment.replicas)
    ) {
      return { ok: false };
    }
    // DeploymentBaseline optional fields (drift engine contract):
    // severity is omitempty string; containers/labels/env_names have
    // no omitempty, so a stored baseline may carry them as null.
    if (deployment.severity !== undefined && typeof deployment.severity !== "string") return { ok: false };
    if (deployment.labels !== undefined && deployment.labels !== null && !isStringRecord(deployment.labels)) return { ok: false };
    if (deployment.containers !== undefined && deployment.containers !== null) {
      if (!Array.isArray(deployment.containers)) return { ok: false };
      for (const container of deployment.containers) {
        if (!isRecord(container) || typeof container.name !== "string" || typeof container.image !== "string") return { ok: false };
        if (container.env_names !== undefined && container.env_names !== null &&
            !(Array.isArray(container.env_names) && container.env_names.every((name) => typeof name === "string"))) return { ok: false };
      }
    }
  }
  return { ok: true, baseline: baseline as unknown as DriftBaselineView };
}

// Load one cluster's health view through the BFF and classify the
// outcome explicitly. Never throws and never collapses an HTTP error,
// network failure, or invalid 200 body into "no snapshot": those are
// errors the UI must surface as unavailable health data, distinct
// from a cluster that has simply never been collected.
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
  if (!isHealthView(result.data)) {
    return { kind: "invalid-response", message: INVALID_HEALTH_MESSAGE };
  }
  return result.data.has_snapshot
    ? { kind: "snapshot", health: result.data }
    : { kind: "no-snapshot", health: result.data };
}
