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

// --- Phase 8: reports & remediation (Module 5) ----------------------
//
// Shapes mirror services/api/internal/reports and
// services/api/internal/remediation. Pointer fields (*string/*time)
// serialize as the value or null (omitempty in Go drops empty
// pointers entirely, so guards accept absent-or-null). Content
// sections carry an explicit availability enum; the UI must never
// render "unavailable" as a pass.

export type ReportSectionAvailability = "available" | "no_data" | "unavailable";

export interface ReportHealthSection {
  availability: ReportSectionAvailability;
  as_of?: string | null;
  status?: string;
  collector_version?: string;
  schema_version?: string;
  stale: boolean;
  summary?: Record<string, unknown> | null;
  note?: string;
  security_capability?: string;
}

export interface ReportContentView {
  content_version: string;
  generated_at: string;
  provider_id: string;
  customer_id: string;
  cluster_id: string;
  health: ReportHealthSection;
  drift: { availability: ReportSectionAvailability; total: number; open: number; findings: unknown[]; note?: string };
  upgrade: { availability: ReportSectionAvailability; as_of?: string | null; status?: string; current_version?: string; target_version?: string; blockers?: unknown; findings?: unknown; evidence?: unknown; dataset_version?: string; snapshot_collected_at?: string | null; note?: string };
  security: { availability: ReportSectionAvailability; total: number; open: number; findings: unknown[]; note?: string };
  limitations: string[];
}

export interface ReportSummaryView {
  id: string;
  title: string;
  generated_at: string;
  generated_by_user_id?: string | null;
  content_version: string;
  source_collected_at?: string | null;
  source_stale: boolean;
  health_status: string;
  drift_open: number;
  security_open: number;
  upgrade_status: string;
}

export interface ReportView extends Omit<ReportSummaryView, "health_status" | "drift_open" | "security_open" | "upgrade_status"> {
  provider_id: string;
  customer_id: string;
  cluster_id: string;
  idempotency_key?: string | null;
  content: ReportContentView;
}

export interface ReportScheduleView {
  id: string;
  provider_id: string;
  customer_id: string;
  cluster_id: string;
  interval_hours: number;
  enabled: boolean;
  next_run_at: string;
  created_by_user_id?: string | null;
  last_report_id?: string | null;
  created_at: string;
}

export type RemediationStatus =
  | "open" | "acknowledged" | "in_progress" | "blocked" | "resolved" | "dismissed";

export interface RemediationItemView {
  id: string;
  provider_id: string;
  customer_id: string;
  cluster_id: string;
  title: string;
  description: string;
  priority: string;
  status: RemediationStatus;
  source_type?: string | null;
  source_id?: string | null;
  created_by_user_id?: string | null;
  assignee_user_id?: string | null;
  due_at?: string | null;
  created_at: string;
  resolved_at?: string | null;
  event_count: number;
}

export interface RemediationEventView {
  id: string;
  event_type: string;
  actor_user_id?: string | null;
  from_status?: string | null;
  to_status?: string | null;
  from_assignee_user_id?: string | null;
  to_assignee_user_id?: string | null;
  note: string;
  created_at: string;
}

export interface AssigneeView {
  id: string;
  email: string;
  display_name: string;
  role: string;
}

const REMEDIATION_STATUSES = new Set(["open", "acknowledged", "in_progress", "blocked", "resolved", "dismissed"]);

function optionalNullableString(value: Record<string, unknown>, key: string): boolean {
  return !(key in value) || isNullableString(value[key]);
}

export function isReportSummary(value: unknown): boolean {
  if (!isRecord(value)) return false;
  return typeof value.id === "string" &&
    typeof value.title === "string" &&
    typeof value.generated_at === "string" &&
    optionalNullableString(value, "generated_by_user_id") &&
    typeof value.content_version === "string" &&
    isNullableStringField(value, "source_collected_at") &&
    typeof value.source_stale === "boolean" &&
    typeof value.health_status === "string" &&
    isFiniteNumber(value.drift_open) &&
    isFiniteNumber(value.security_open) &&
    typeof value.upgrade_status === "string";
}

export function isReportSchedule(value: unknown): boolean {
  if (!isRecord(value)) return false;
  return typeof value.id === "string" &&
    typeof value.provider_id === "string" &&
    typeof value.customer_id === "string" &&
    typeof value.cluster_id === "string" &&
    isFiniteNumber(value.interval_hours) &&
    typeof value.enabled === "boolean" &&
    typeof value.next_run_at === "string" &&
    optionalNullableString(value, "created_by_user_id") &&
    optionalNullableString(value, "last_report_id") &&
    typeof value.created_at === "string";
}

export function isRemediationItemView(value: unknown): boolean {
  if (!isRecord(value)) return false;
  return typeof value.id === "string" &&
    typeof value.provider_id === "string" &&
    typeof value.customer_id === "string" &&
    typeof value.cluster_id === "string" &&
    typeof value.title === "string" &&
    typeof value.description === "string" &&
    typeof value.priority === "string" &&
    typeof value.status === "string" && REMEDIATION_STATUSES.has(value.status) &&
    optionalNullableString(value, "source_type") &&
    optionalNullableString(value, "source_id") &&
    optionalNullableString(value, "created_by_user_id") &&
    optionalNullableString(value, "assignee_user_id") &&
    optionalNullableString(value, "due_at") &&
    typeof value.created_at === "string" &&
    optionalNullableString(value, "resolved_at") &&
    isFiniteNumber(value.event_count);
}

export function isRemediationEvent(value: unknown): boolean {
  if (!isRecord(value)) return false;
  return typeof value.id === "string" &&
    typeof value.event_type === "string" &&
    optionalNullableString(value, "actor_user_id") &&
    optionalNullableString(value, "from_status") &&
    optionalNullableString(value, "to_status") &&
    optionalNullableString(value, "from_assignee_user_id") &&
    optionalNullableString(value, "to_assignee_user_id") &&
    typeof value.note === "string" &&
    typeof value.created_at === "string";
}

export function isAssignee(value: unknown): boolean {
  if (!isRecord(value)) return false;
  return typeof value.id === "string" &&
    typeof value.email === "string" &&
    typeof value.display_name === "string" &&
    typeof value.role === "string";
}

function isAvailability(value: unknown): boolean {
  return value === "available" || value === "no_data" || value === "unavailable";
}

export function isReportContent(value: unknown): boolean {
  if (!isRecord(value)) return false;
  if (typeof value.content_version !== "string" || typeof value.generated_at !== "string") return false;
  if (!isRecord(value.health) || !isAvailability(value.health.availability)) return false;
  if (typeof value.health.stale !== "boolean") return false;
  if (!isRecord(value.drift) || !isAvailability(value.drift.availability)) return false;
  if (!isFiniteNumber(value.drift.total) || !isFiniteNumber(value.drift.open)) return false;
  if (!Array.isArray(value.drift.findings)) return false;
  if (!isRecord(value.upgrade) || !isAvailability(value.upgrade.availability)) return false;
  if (!isRecord(value.security) || !isAvailability(value.security.availability)) return false;
  if (!isFiniteNumber(value.security.total) || !isFiniteNumber(value.security.open)) return false;
  if (!Array.isArray(value.security.findings)) return false;
  if (!Array.isArray(value.limitations) || !value.limitations.every((entry) => typeof entry === "string")) return false;
  return true;
}

// --- loaders (guarded; a malformed 200 becomes an error, never data) ---

function backendPath(clusterId: string, suffix: string): string {
  return `/api/backend/api/v1/clusters/${encodeURIComponent(clusterId)}${suffix}`;
}

export async function fetchReports(clusterId: string): Promise<DashboardLoadResult<ReportSummaryView[]>> {
  const result = await loadDashboardJson<unknown>(backendPath(clusterId, "/reports"), "module");
  if (result.status === "error") return result;
  const reports = moduleList<ReportSummaryView>(result.data, "reports", isReportSummary);
  if (reports === null) {
    return { status: "error", httpStatus: 200, message: "The API returned an unreadable reports response." };
  }
  return { status: "ok", data: reports };
}

export async function fetchReport(clusterId: string, reportId: string): Promise<DashboardLoadResult<ReportView>> {
  const result = await loadDashboardJson<unknown>(backendPath(clusterId, `/reports/${encodeURIComponent(reportId)}`), "module");
  if (result.status === "error") return result;
  const data = result.data;
  if (!isRecord(data) || !isReportContent(data.content) ||
      typeof data.id !== "string" || typeof data.provider_id !== "string" ||
      typeof data.customer_id !== "string" || typeof data.cluster_id !== "string" ||
      typeof data.title !== "string" || typeof data.generated_at !== "string" ||
      typeof data.content_version !== "string") {
    return { status: "error", httpStatus: 200, message: "The API returned an unreadable report response." };
  }
  return { status: "ok", data: data as unknown as ReportView };
}

export async function fetchReportSchedules(clusterId: string): Promise<DashboardLoadResult<ReportScheduleView[]>> {
  const result = await loadDashboardJson<unknown>(backendPath(clusterId, "/report-schedules"), "module");
  if (result.status === "error") return result;
  const schedules = moduleList<ReportScheduleView>(result.data, "schedules", isReportSchedule);
  if (schedules === null) {
    return { status: "error", httpStatus: 200, message: "The API returned an unreadable schedules response." };
  }
  return { status: "ok", data: schedules };
}

export interface RemediationFilters {
  status?: string;
  priority?: string;
  assigneeUserId?: string; // uuid or "unassigned"
  overdue?: boolean;
}

export function remediationQuery(filters: RemediationFilters): string {
  const params = new URLSearchParams();
  if (filters.status) params.set("status", filters.status);
  if (filters.priority) params.set("priority", filters.priority);
  if (filters.assigneeUserId) params.set("assignee_user_id", filters.assigneeUserId);
  if (filters.overdue) params.set("overdue", "true");
  const query = params.toString();
  return query ? `?${query}` : "";
}

export async function fetchRemediationItems(
  clusterId: string,
  filters: RemediationFilters = {},
): Promise<DashboardLoadResult<RemediationItemView[]>> {
  const result = await loadDashboardJson<unknown>(
    backendPath(clusterId, `/remediation${remediationQuery(filters)}`), "module");
  if (result.status === "error") return result;
  const items = moduleList<RemediationItemView>(result.data, "items", isRemediationItemView);
  if (items === null) {
    return { status: "error", httpStatus: 200, message: "The API returned an unreadable remediation response." };
  }
  return { status: "ok", data: items };
}

export async function fetchRemediationDetail(
  clusterId: string,
  itemId: string,
): Promise<DashboardLoadResult<{ item: RemediationItemView; events: RemediationEventView[] }>> {
  const result = await loadDashboardJson<unknown>(
    backendPath(clusterId, `/remediation/${encodeURIComponent(itemId)}`), "module");
  if (result.status === "error") return result;
  if (!isRecord(result.data) || !isRemediationItemView(result.data.item) ||
      !Array.isArray(result.data.events) || !result.data.events.every(isRemediationEvent)) {
    return { status: "error", httpStatus: 200, message: "The API returned an unreadable remediation detail response." };
  }
  return { status: "ok", data: result.data as unknown as { item: RemediationItemView; events: RemediationEventView[] } };
}

export async function fetchAssignees(clusterId: string): Promise<DashboardLoadResult<AssigneeView[]>> {
  const result = await loadDashboardJson<unknown>(backendPath(clusterId, "/remediation/assignees"), "module");
  if (result.status === "error") return result;
  const assignees = moduleList<AssigneeView>(result.data, "assignees", isAssignee);
  if (assignees === null) {
    return { status: "error", httpStatus: 200, message: "The API returned an unreadable assignees response." };
  }
  return { status: "ok", data: assignees };
}

// --- mutations -------------------------------------------------------

export type MutationResult<T> =
  | { ok: true; data: T }
  | { ok: false; httpStatus: number | null; message: string };

async function postJson<T>(
  clusterId: string,
  suffix: string,
  body: unknown,
  validate: (value: unknown) => boolean,
  failureMessage: string,
  fetcher: typeof fetch = fetch,
): Promise<MutationResult<T>> {
  let response: Response;
  try {
    response = await fetcher(backendPath(clusterId, suffix), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
  } catch {
    return { ok: false, httpStatus: null, message: "Could not reach the API. Your sign-in is still valid; reload to try again." };
  }
  if (!response.ok) {
    return { ok: false, httpStatus: response.status, message: describeDashboardError("module", response.status) };
  }
  let data: unknown;
  try {
    data = await response.json();
  } catch {
    return { ok: false, httpStatus: response.status, message: failureMessage };
  }
  if (!validate(data)) {
    return { ok: false, httpStatus: response.status, message: failureMessage };
  }
  return { ok: true, data: data as T };
}

export function generateReport(
  clusterId: string,
  input: { title?: string; idempotency_key?: string },
  fetcher: typeof fetch = fetch,
): Promise<MutationResult<ReportView>> {
  const body: Record<string, unknown> = {};
  if (input.title !== undefined) body.title = input.title;
  if (input.idempotency_key !== undefined) body.idempotency_key = input.idempotency_key;
  return postJson<ReportView>(clusterId, "/reports", body,
    (value) => isRecord(value) && typeof value.id === "string" && isReportContent(value.content),
    "The API returned an unreadable report response.", fetcher);
}

export function createReportSchedule(
  clusterId: string,
  input: { interval_hours: number; next_run_at?: string },
): Promise<MutationResult<ReportScheduleView>> {
  return postJson<ReportScheduleView>(clusterId, "/report-schedules", input, isReportSchedule,
    "The API returned an unreadable schedule response.");
}

export function disableReportSchedule(
  clusterId: string,
  scheduleId: string,
): Promise<MutationResult<ReportScheduleView>> {
  return postJson<ReportScheduleView>(clusterId, `/report-schedules/${encodeURIComponent(scheduleId)}/disable`, {},
    isReportSchedule, "The API returned an unreadable schedule response.");
}

export interface CreateRemediationInput {
  title: string;
  description: string;
  priority: string;
  source_type?: string;
  source_id?: string;
  assignee_user_id?: string;
  due_at?: string;
}

export function createRemediationItem(
  clusterId: string,
  input: CreateRemediationInput,
): Promise<MutationResult<RemediationItemView>> {
  return postJson<RemediationItemView>(clusterId, "/remediation", input, isRemediationItemView,
    "The API returned an unreadable remediation response.");
}

export function transitionRemediationItem(
  clusterId: string,
  itemId: string,
  toStatus: string,
  idempotencyKey?: string,
  fetcher: typeof fetch = fetch,
): Promise<MutationResult<RemediationItemView>> {
  const body: Record<string, unknown> = { to_status: toStatus };
  if (idempotencyKey) body.idempotency_key = idempotencyKey;
  return postJson<RemediationItemView>(clusterId,
    `/remediation/${encodeURIComponent(itemId)}/transition`, body, isRemediationItemView,
    "The API returned an unreadable remediation response.", fetcher);
}

export function assignRemediationItem(
  clusterId: string,
  itemId: string,
  assigneeUserId: string | null,
): Promise<MutationResult<RemediationItemView>> {
  return postJson<RemediationItemView>(clusterId,
    `/remediation/${encodeURIComponent(itemId)}/assign`,
    { assignee_user_id: assigneeUserId }, isRemediationItemView,
    "The API returned an unreadable remediation response.");
}

export function setRemediationDue(
  clusterId: string,
  itemId: string,
  dueAt: string | null,
): Promise<MutationResult<RemediationItemView>> {
  return postJson<RemediationItemView>(clusterId,
    `/remediation/${encodeURIComponent(itemId)}/due`,
    { due_at: dueAt }, isRemediationItemView,
    "The API returned an unreadable remediation response.");
}

export function commentRemediationItem(
  clusterId: string,
  itemId: string,
  body: string,
): Promise<MutationResult<RemediationEventView>> {
  return postJson<RemediationEventView>(clusterId,
    `/remediation/${encodeURIComponent(itemId)}/comments`,
    { body }, isRemediationEvent,
    "The API returned an unreadable comment response.");
}

// Client-side mirror of the server lifecycle map, used only to
// offer legal next actions. The server is authoritative.
export const REMEDIATION_TRANSITIONS: Record<RemediationStatus, RemediationStatus[]> = {
  open: ["acknowledged", "in_progress", "dismissed"],
  acknowledged: ["in_progress", "blocked", "dismissed"],
  in_progress: ["blocked", "resolved"],
  blocked: ["in_progress", "dismissed"],
  resolved: ["open"],
  dismissed: [],
};

export function canWritePhase8(role: string | null | undefined): boolean {
  return role === "provider_admin" || role === "provider_operator";
}
