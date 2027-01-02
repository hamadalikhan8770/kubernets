// Pure derivations for the dashboard overview and cluster screens.
//
// Every value displayed by the UI is derived here from actual API
// responses (cluster list + per-cluster health). Nothing is invented:
// a cluster without a snapshot is "unknown" (never healthy), a missing
// Kubernetes version stays missing, and warnings come only from real
// Warning events inside the latest collected snapshot. The module is
// deliberately free of fetch/DOM code so it can be unit-tested with
// the dashboard regression script.

export type ClusterListItem = {
  id: string;
  name: string;
  kube_version: string | null;
  region: string | null;
  status: string;
  customer_id?: string | null;
};

export type HealthView = {
  cluster_id: string;
  name: string;
  status: string;
  updated_at?: string;
  collected_at: string | null;
  has_snapshot: boolean;
  stale: boolean;
  schema_version: number | null;
  collector_version: string | null;
  summary: Record<string, unknown>;
};

export type EffectiveStatus = "healthy" | "degraded" | "unknown" | "unreachable";

export type SnapshotNode = { name: string; ready: boolean; kubelet_version?: string };
export type SnapshotPod = {
  namespace: string;
  name: string;
  phase: string;
  ready: boolean;
  reason?: string;
};
export type SnapshotDeployment = {
  namespace: string;
  name: string;
  desired: number;
  ready: number;
  available: number;
  updated: number;
};
export type SnapshotEvent = {
  namespace: string;
  name: string;
  reason: string;
  type: string;
  count: number;
  message: string;
};

export type SnapshotInventory = {
  serverVersion: string | null;
  nodes: SnapshotNode[];
  pods: SnapshotPod[];
  deployments: SnapshotDeployment[];
  events: SnapshotEvent[];
};

export type WarningItem = {
  clusterId: string;
  clusterName: string;
  namespace: string;
  name: string;
  reason: string;
  message: string;
  count: number;
};

export type OverviewSummary = {
  total: number;
  healthy: number;
  degraded: number;
  unknown: number;
  unreachable: number;
  awaitingCollector: number;
  latestCollectedAt: string | null;
  versions: { version: string; count: number }[];
  warnings: WarningItem[];
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asString(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function asNumber(value: unknown): number {
  return typeof value === "number" && Number.isFinite(value) ? value : 0;
}

// Effective display status for one cluster. Snapshot-derived health
// wins when a snapshot exists; otherwise the registered cluster
// status is mapped conservatively (active-but-never-collected is
// "unknown", never "healthy").
export function effectiveStatus(
  cluster: ClusterListItem,
  health: HealthView | null | undefined,
): EffectiveStatus {
  if (health && health.has_snapshot) {
    switch (health.status) {
      case "healthy":
      case "degraded":
      case "unreachable":
        return health.status;
      default:
        return "unknown";
    }
  }
  switch (cluster.status) {
    case "degraded":
      return "degraded";
    case "unreachable":
      return "unreachable";
    default:
      return "unknown";
  }
}

export function snapshotInventory(summary: Record<string, unknown> | null | undefined): SnapshotInventory {
  const empty: SnapshotInventory = { serverVersion: null, nodes: [], pods: [], deployments: [], events: [] };
  if (!isRecord(summary)) return empty;

  const nodes: SnapshotNode[] = [];
  if (Array.isArray(summary.nodes)) {
    for (const entry of summary.nodes) {
      if (!isRecord(entry) || typeof entry.name !== "string") continue;
      nodes.push({
        name: entry.name,
        ready: entry.ready === true,
        ...(typeof entry.kubelet_version === "string" && entry.kubelet_version
          ? { kubelet_version: entry.kubelet_version }
          : {}),
      });
    }
  }

  const pods: SnapshotPod[] = [];
  if (Array.isArray(summary.pods)) {
    for (const entry of summary.pods) {
      if (!isRecord(entry) || typeof entry.namespace !== "string" || typeof entry.name !== "string") continue;
      pods.push({
        namespace: entry.namespace,
        name: entry.name,
        phase: asString(entry.phase),
        ready: entry.ready === true,
        ...(typeof entry.reason === "string" && entry.reason ? { reason: entry.reason } : {}),
      });
    }
  }

  const deployments: SnapshotDeployment[] = [];
  if (Array.isArray(summary.deployments)) {
    for (const entry of summary.deployments) {
      if (!isRecord(entry) || typeof entry.namespace !== "string" || typeof entry.name !== "string") continue;
      deployments.push({
        namespace: entry.namespace,
        name: entry.name,
        desired: asNumber(entry.desired),
        ready: asNumber(entry.ready),
        available: asNumber(entry.available),
        updated: asNumber(entry.updated),
      });
    }
  }

  const events: SnapshotEvent[] = [];
  if (Array.isArray(summary.events)) {
    for (const entry of summary.events) {
      if (!isRecord(entry) || typeof entry.namespace !== "string" || typeof entry.name !== "string") continue;
      events.push({
        namespace: entry.namespace,
        name: entry.name,
        reason: asString(entry.reason),
        type: asString(entry.type),
        count: asNumber(entry.count),
        message: asString(entry.message),
      });
    }
  }

  return {
    serverVersion: typeof summary.server_version === "string" && summary.server_version ? summary.server_version : null,
    nodes,
    pods,
    deployments,
    events,
  };
}

export function warningEventsFromHealth(health: HealthView, clusterName: string): WarningItem[] {
  if (!health.has_snapshot) return [];
  return snapshotInventory(health.summary)
    .events.filter((event) => event.type.toLowerCase() === "warning")
    .map((event) => ({
      clusterId: health.cluster_id,
      clusterName,
      namespace: event.namespace,
      name: event.name,
      reason: event.reason,
      message: event.message,
      count: event.count,
    }));
}

export function summarizeOverview(
  clusters: ClusterListItem[],
  healthById: Record<string, HealthView | null>,
): OverviewSummary {
  const summary: OverviewSummary = {
    total: clusters.length,
    healthy: 0,
    degraded: 0,
    unknown: 0,
    unreachable: 0,
    awaitingCollector: 0,
    latestCollectedAt: null,
    versions: [],
    warnings: [],
  };
  const versionCounts = new Map<string, number>();

  for (const cluster of clusters) {
    const health = healthById[cluster.id] ?? null;
    const status = effectiveStatus(cluster, health);
    if (status === "healthy") summary.healthy += 1;
    else if (status === "degraded") summary.degraded += 1;
    else if (status === "unreachable") summary.unreachable += 1;
    else summary.unknown += 1;

    if (!health || !health.has_snapshot) summary.awaitingCollector += 1;

    if (health?.has_snapshot && health.collected_at) {
      if (!summary.latestCollectedAt || health.collected_at > summary.latestCollectedAt) {
        summary.latestCollectedAt = health.collected_at;
      }
      summary.warnings.push(...warningEventsFromHealth(health, cluster.name));
    }

    const version = cluster.kube_version?.trim();
    if (version) versionCounts.set(version, (versionCounts.get(version) ?? 0) + 1);
  }

  summary.versions = [...versionCounts.entries()]
    .map(([version, count]) => ({ version, count }))
    .sort((a, b) => b.count - a.count || a.version.localeCompare(b.version));

  return summary;
}
