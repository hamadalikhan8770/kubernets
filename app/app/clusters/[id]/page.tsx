"use client";

import Link from "next/link";
import { useEffect, useState, type ReactNode } from "react";
import AppShell from "@/components/AppShell";
import { ErrorAlert, SeverityBadge, StaleBadge, StatusBadge, formatDateTime } from "@/components/ui";
import {
  fetchClusterHealth,
  isDriftFinding,
  isRemediationItem,
  isSecurityFinding,
  isUpgradeAssessment,
  loadDashboardJson,
  moduleList,
  parseDriftBaseline,
  parseSecurityDetails,
} from "@/lib/dashboard-api";
import { snapshotInventory, type EffectiveStatus } from "@/lib/dashboard-metrics";

type Health = {
  cluster_id: string;
  name: string;
  status: string;
  updated_at: string;
  collected_at: string | null;
  has_snapshot: boolean;
  stale: boolean;
  schema_version: number | null;
  collector_version: string | null;
  summary: Record<string, unknown>;
};

type DriftFinding = {
  id: string;
  resource_kind: string;
  resource_namespace: string | null;
  resource_name: string;
  severity: string;
  message: string;
  finding_key?: string;
  baseline_revision?: number;
  expected?: unknown;
  observed?: unknown;
  status: string;
  detected_at: string;
  last_seen_at: string;
  reopen_count: number;
  remediated_at: string | null;
};

type SecurityFinding = {
  id: string;
  check_id: string;
  category: string;
  severity: string;
  title: string;
  resource_kind: string;
  resource_namespace: string;
  resource_name: string;
  details: unknown;
  status: string;
  detected_at: string;
  last_seen_at: string;
  resolved_at: string | null;
  reopen_count: number;
};

type RemediationItem = {
  id: string;
  title: string;
  description: string;
  priority: string;
  status: string;
  created_at: string;
  resolved_at: string | null;
};

type DriftBaseline = {
  id: string;
  revision: number;
  created_at: string;
  deployments: {
    namespace: string;
    name: string;
    replicas: number;
    severity: string;
    containers?: { name: string; image: string; env_names?: string[] | null }[] | null;
    labels?: Record<string, string> | null;
  }[];
};

type UpgradeFinding =
  | string
  | { code?: string; severity?: string; title?: string; detail?: string };

type UpgradeAssessment = {
  id: string;
  current_version?: string;
  target_version?: string;
  status: string;
  findings?: UpgradeFinding[];
  blockers?: unknown;
  evidence?: {
    current_status?: string;
    target_status?: string;
    kubelet_minor_versions?: string[];
    unverified_prerequisites?: string[];
    limitations?: string[];
  };
  dataset_version?: string;
  evaluated_at: string;
  snapshot_collected_at?: string | null;
  stale?: boolean;
};

type TabKey = "overview" | "drift" | "upgrade" | "security" | "remediation";

// Independently loaded sections. Each has its own loading and error
// state so one failing request never hides another section's data.
type ModuleKey = "health" | "drift" | "upgrade" | "security" | "remediation" | "baseline";

const SECTION_LABELS: Record<"drift" | "upgrade" | "security" | "remediation", string> = {
  drift: "Drift findings",
  upgrade: "Upgrade assessments",
  security: "Security findings",
  remediation: "Remediation items",
};

const TABS: { key: TabKey; label: string }[] = [
  { key: "overview", label: "Overview" },
  { key: "drift", label: "Configuration drift" },
  { key: "upgrade", label: "Upgrade readiness" },
  { key: "security", label: "Security" },
  { key: "remediation", label: "Remediation" },
];

function upgradeFindingText(finding: UpgradeFinding): string {
  if (typeof finding === "string") return finding;
  const severity = finding.severity ? `${finding.severity} — ` : "";
  const title = finding.title || finding.code || "Finding";
  return `${severity}${title}${finding.detail ? `: ${finding.detail}` : ""}`;
}

function isSnapshotDeployment(
  value: unknown,
): value is { namespace: string; name: string; desired: number; containers?: unknown; labels?: unknown } {
  if (typeof value !== "object" || value === null) return false;
  const item = value as Record<string, unknown>;
  return typeof item.namespace === "string" &&
    typeof item.name === "string" &&
    typeof item.desired === "number" &&
    Number.isInteger(item.desired) &&
    item.desired >= 0;
}

// The snapshot carries only non-sensitive configuration metadata
// (container images, env var NAMES, labels). Malformed optional
// sections are left unmanaged (omitted) instead of failing the
// whole baseline seed; the API still validates strictly.
function snapshotContainers(value: unknown): { name: string; image: string; env_names?: string[] }[] | undefined {
  if (!Array.isArray(value)) return undefined;
  const containers: { name: string; image: string; env_names?: string[] }[] = [];
  for (const entry of value) {
    if (typeof entry !== "object" || entry === null) return undefined;
    const container = entry as Record<string, unknown>;
    if (typeof container.name !== "string" || typeof container.image !== "string") return undefined;
    const envNames = Array.isArray(container.env_names)
      ? container.env_names.filter((item): item is string => typeof item === "string")
      : undefined;
    containers.push({
      name: container.name,
      image: container.image,
      ...(envNames ? { env_names: envNames } : {}),
    });
  }
  return containers;
}

function snapshotLabels(value: unknown): Record<string, string> | undefined {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return undefined;
  const labels: Record<string, string> = {};
  for (const [key, labelValue] of Object.entries(value)) {
    if (typeof labelValue !== "string") return undefined;
    labels[key] = labelValue;
  }
  return labels;
}

function fieldDiffRows(expected: unknown, observed: unknown): { field: string; expected: string; observed: string; differs: boolean }[] {
  const asObject = (value: unknown): Record<string, unknown> =>
    typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
  const exp = asObject(expected);
  const obs = asObject(observed);
  const fields = [...new Set([...Object.keys(exp), ...Object.keys(obs)])].sort();
  const render = (value: unknown): string => (value === undefined ? "—" : typeof value === "string" ? value : JSON.stringify(value));
  return fields.map((field) => ({
    field,
    expected: render(exp[field]),
    observed: render(obs[field]),
    differs: render(exp[field]) !== render(obs[field]),
  }));
}

function upgradeStatusBadge(status: string): ReactNode {
  const normalized = status.toLowerCase();
  const tone =
    normalized === "ready" ? "badge-green" :
    normalized === "warning" ? "badge-amber" :
    normalized === "blocked" ? "badge-red" :
    "badge-gray";
  const label =
    normalized === "ready" ? "Ready" :
    normalized === "warning" ? "Warning" :
    normalized === "blocked" ? "Blocked" :
    "Unknown";
  return <span className={`badge ${tone}`}>{label}</span>;
}

export default function ClusterHealthPage({ params }: { params: Promise<{ id: string }> }) {
  const [id, setId] = useState("");
  const [health, setHealth] = useState<Health | null>(null);
  const [moduleErrors, setModuleErrors] = useState<Partial<Record<ModuleKey, string>>>({});
  const [moduleLoading, setModuleLoading] = useState<Partial<Record<ModuleKey, boolean>>>({
    health: true,
    drift: true,
    upgrade: true,
    security: true,
    remediation: true,
    baseline: true,
  });
  const [driftFindings, setDriftFindings] = useState<DriftFinding[]>([]);
  const [securityFindings, setSecurityFindings] = useState<SecurityFinding[]>([]);
  const [remediationItems, setRemediationItems] = useState<RemediationItem[]>([]);
  const [baseline, setBaseline] = useState<DriftBaseline | null>(null);
  const [isProviderAdmin, setIsProviderAdmin] = useState(false);
  const [savingBaseline, setSavingBaseline] = useState(false);
  const [baselineError, setBaselineError] = useState("");
  const [upgradeAssessments, setUpgradeAssessments] = useState<UpgradeAssessment[]>([]);
  const [evaluatingUpgrade, setEvaluatingUpgrade] = useState(false);
  const [upgradeError, setUpgradeError] = useState("");
  const [targetVersion, setTargetVersion] = useState("");
  const [tab, setTab] = useState<TabKey>("overview");

  useEffect(() => {
    void params.then((value) => setId(value.id));
    const requested = new URLSearchParams(window.location.search).get("tab");
    if (requested === "drift" || requested === "upgrade" || requested === "security" || requested === "remediation") {
      setTab(requested);
    }
  }, [params]);

  useEffect(() => {
    if (!id) return;
    let cancelled = false;
    const base = `/api/backend/api/v1/clusters/${encodeURIComponent(id)}`;

    const markLoading = (key: ModuleKey, loading: boolean) => {
      if (!cancelled) setModuleLoading((prev) => ({ ...prev, [key]: loading }));
    };
    const markError = (key: ModuleKey, message: string) => {
      if (cancelled) return;
      setModuleErrors((prev) => ({ ...prev, [key]: message }));
      setModuleLoading((prev) => ({ ...prev, [key]: false }));
    };

    // Each section loads independently: a failure in one marks only
    // that section's error state and never discards other sections'
    // data (the previous Promise.all + throw did exactly that).
    async function loadHealth() {
      markLoading("health", true);
      const result = await fetchClusterHealth(id);
      if (cancelled) return;
      if (result.kind === "snapshot" || result.kind === "no-snapshot") {
        setHealth(result.health as unknown as Health);
        markLoading("health", false);
        return;
      }
      // http-error / network-error / invalid-response: section error,
      // never an empty-looking "no snapshot" state.
      markError("health", result.message);
    }

    async function loadList<T>(
      key: "drift" | "upgrade" | "security" | "remediation",
      apply: (items: T[]) => void,
      isValidItem: (item: unknown) => boolean,
    ) {
      markLoading(key, true);
      const result = await loadDashboardJson<unknown>(`${base}/${key}`, "module");
      if (cancelled) return;
      if (result.status === "error") {
        markError(key, result.message);
        return;
      }
      // Runtime-validate the payload: a missing/mistyped list field
      // is a section error, never a silently empty findings list. A
      // genuine empty array still validates and renders as empty.
      const items = moduleList<T>(result.data, key, isValidItem);
      if (items === null) {
        markError(key, `${SECTION_LABELS[key]} could not be loaded: the API returned an incomplete or malformed response.`);
        return;
      }
      apply(items);
      markLoading(key, false);
    }

    async function loadBaseline() {
      markLoading("baseline", true);
      const result = await loadDashboardJson<unknown>(`${base}/drift-baselines`, "module");
      if (cancelled) return;
      if (result.status === "error") {
        markError("baseline", result.message);
        return;
      }
      // Validate before trusting: a missing/mistyped baseline field
      // is a section error, not "no baseline is active". A genuine
      // { baseline: null } still parses as no baseline.
      const parsed = parseDriftBaseline(result.data);
      if (!parsed.ok) {
        markError("baseline", "Drift baseline could not be loaded: the API returned an incomplete or malformed response.");
        return;
      }
      setBaseline(parsed.baseline as unknown as DriftBaseline | null);
      markLoading("baseline", false);
    }

    async function loadIdentityRole() {
      const result = await loadDashboardJson<{ role?: string }>("/api/backend/api/v1/me", "identity");
      if (cancelled) return;
      setIsProviderAdmin(result.status === "ok" && result.data.role === "provider_admin");
    }

    void loadHealth();
    void loadList<DriftFinding>("drift", setDriftFindings, isDriftFinding);
    void loadList<UpgradeAssessment>("upgrade", setUpgradeAssessments, isUpgradeAssessment);
    void loadList<SecurityFinding>("security", setSecurityFindings, isSecurityFinding);
    void loadList<RemediationItem>("remediation", setRemediationItems, isRemediationItem);
    void loadBaseline();
    void loadIdentityRole();
    return () => { cancelled = true; };
  }, [id]);

  async function saveBaselineFromSnapshot() {
    if (!health?.has_snapshot || !Array.isArray(health.summary.deployments)) {
      setBaselineError("A collector snapshot with Deployment inventory is required.");
      return;
    }
    const observed = health.summary.deployments;
    if (!observed.every(isSnapshotDeployment)) {
      setBaselineError("The collector snapshot contains invalid Deployment data.");
      return;
    }
    setSavingBaseline(true);
    setBaselineError("");
    try {
      const response = await fetch(`/api/backend/api/v1/clusters/${encodeURIComponent(id)}/drift-baselines`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          deployments: observed.map((deployment) => {
            const baselineDeployment: Record<string, unknown> = {
              namespace: deployment.namespace,
              name: deployment.name,
              replicas: deployment.desired,
            };
            const containers = snapshotContainers(deployment.containers);
            if (containers) baselineDeployment.containers = containers;
            const labels = snapshotLabels(deployment.labels);
            if (labels) baselineDeployment.labels = labels;
            return baselineDeployment;
          }),
        }),
      });
      const payload = (await response.json()) as { baseline?: DriftBaseline; error?: string };
      if (!response.ok || !payload.baseline) {
        throw new Error(payload.error || "Unable to save the configuration baseline.");
      }
      setBaseline(payload.baseline);
    } catch (cause: unknown) {
      setBaselineError(cause instanceof Error ? cause.message : "Unable to save the configuration baseline.");
    } finally {
      setSavingBaseline(false);
    }
  }

  async function evaluateUpgrade() {
    setEvaluatingUpgrade(true);
    setUpgradeError("");
    try {
      const trimmedTarget = targetVersion.trim();
      const response = await fetch(`/api/backend/api/v1/clusters/${encodeURIComponent(id)}/upgrade/evaluations`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(trimmedTarget ? { target_version: trimmedTarget } : {}),
      });
      const payload = (await response.json()) as { assessment?: UpgradeAssessment; error?: string };
      if (!response.ok || !payload.assessment) {
        throw new Error(
          payload.error === "server_version_unavailable"
            ? "The latest collector snapshot has no API server version; upgrade readiness cannot be assessed yet."
            : payload.error === "no_snapshot"
              ? "No collector snapshot has been received for this cluster yet."
              : payload.error === "invalid_target_version"
                ? "That target version is not a valid Kubernetes minor version."
                : "Unable to evaluate upgrade readiness.",
        );
      }
      const listResponse = await fetch(`/api/backend/api/v1/clusters/${encodeURIComponent(id)}/upgrade`, {
        cache: "no-store",
      });
      if (listResponse.ok) {
        const listPayload = (await listResponse.json()) as { upgrade?: UpgradeAssessment[] };
        setUpgradeAssessments(listPayload.upgrade || []);
      } else {
        setUpgradeAssessments((current) => [payload.assessment as UpgradeAssessment, ...current]);
      }
    } catch (cause: unknown) {
      setUpgradeError(cause instanceof Error ? cause.message : "Unable to evaluate upgrade readiness.");
    } finally {
      setEvaluatingUpgrade(false);
    }
  }

  const inventory = health?.has_snapshot ? snapshotInventory(health.summary) : null;
  const securityCapable = health?.has_snapshot === true && health.summary.security_metadata === true;
  const latestUpgrade = upgradeAssessments[0] || null;
  const effective: EffectiveStatus = health?.has_snapshot
    ? (health.status as EffectiveStatus)
    : "unknown";

  return (
    <AppShell
      title={health?.name || "Cluster detail"}
      subtitle={<>Cluster workspace · <Link href="/clusters">All clusters</Link></>}
    >
      <div className="tabs" role="tablist" aria-label="Cluster sections">
        {TABS.map((item) => (
          <button
            key={item.key}
            type="button"
            role="tab"
            id={`tab-${item.key}`}
            aria-selected={tab === item.key}
            aria-controls={`panel-${item.key}`}
            className="tab"
            onClick={() => setTab(item.key)}
          >
            {item.label}
            {item.key === "remediation" ? " · planned" : ""}
          </button>
        ))}
      </div>


      {tab === "overview" ? (
        <div role="tabpanel" id="panel-overview" aria-labelledby="tab-overview">
          {moduleLoading.health ? (
            <div aria-busy="true" aria-label="Loading health"><div className="skeleton" style={{ height: 180 }} /></div>
          ) : moduleErrors.health ? (
            <section className="card"><ErrorAlert message={moduleErrors.health} /></section>
          ) : health ? (
          <>
          <section className="card" aria-label="Health status">
            <h2>Health status</h2>
            <dl className="kv">
              <dt>Status</dt>
              <dd><StatusBadge status={effective} /> {health.stale ? <StaleBadge /> : null}</dd>
              <dt>Last collected</dt>
              <dd>{health.has_snapshot ? formatDateTime(health.collected_at || health.updated_at) : "No snapshot received yet"}</dd>
              <dt>Record updated</dt>
              <dd>{formatDateTime(health.updated_at)}</dd>
              <dt>API server version</dt>
              <dd className="mono">{inventory?.serverVersion || "—"}</dd>
            </dl>
            {!health.has_snapshot ? (
              <div className="alert alert-warn" style={{ marginTop: "1rem" }}>
                <p>No collector snapshot has been received for this cluster yet, so health is reported as <strong>unknown</strong>. Install the read-only collector with a valid collector credential to start collection.</p>
              </div>
            ) : null}
          </section>

          <section className="card" aria-label="Collector status">
            <h2>Collector status</h2>
            <dl className="kv">
              <dt>Collector version</dt>
              <dd className="mono">{health.collector_version || "—"}</dd>
              <dt>Snapshot schema</dt>
              <dd>{health.schema_version ?? "—"}</dd>
              <dt>Freshness</dt>
              <dd>{!health.has_snapshot ? "No data" : health.stale ? "Stale (older than 15 minutes or superseded)" : "Fresh"}</dd>
              {inventory ? (
                <>
                  <dt>Collected inventory</dt>
                  <dd>{inventory.nodes.length} nodes · {inventory.pods.length} pods · {inventory.deployments.length} deployments · {inventory.events.length} events</dd>
                </>
              ) : null}
            </dl>
            <p className="muted small">The collector reads only nodes, namespaces, pods, deployments, events, and the API server version. Secrets and ConfigMaps are never collected.</p>
          </section>

          {inventory && health.has_snapshot ? (
            <>
              <section className="card" aria-label="Nodes">
                <h2>Nodes</h2>
                {inventory.nodes.length === 0 ? <p className="muted">No nodes in the latest snapshot.</p> : (
                  <div className="table-wrap"><table className="data">
                    <thead><tr><th scope="col">Node</th><th scope="col">Ready</th><th scope="col">Kubelet version</th></tr></thead>
                    <tbody>
                      {inventory.nodes.map((node) => (
                        <tr key={node.name}>
                          <td className="mono">{node.name}</td>
                          <td>{node.ready ? <span className="badge badge-green">Ready</span> : <span className="badge badge-red">Not ready</span>}</td>
                          <td className="mono">{node.kubelet_version || "—"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table></div>
                )}
              </section>

              <section className="card" aria-label="Pods">
                <h2>Pods</h2>
                {inventory.pods.length === 0 ? <p className="muted">No pods in the latest snapshot.</p> : (
                  <div className="table-wrap"><table className="data">
                    <thead><tr><th scope="col">Pod</th><th scope="col">Phase</th><th scope="col">Ready</th><th scope="col">Reason</th></tr></thead>
                    <tbody>
                      {inventory.pods.map((pod) => (
                        <tr key={`${pod.namespace}/${pod.name}`}>
                          <td className="mono">{pod.namespace}/{pod.name}</td>
                          <td>{pod.phase || "—"}</td>
                          <td>{pod.ready ? <span className="badge badge-green">Ready</span> : <span className="badge badge-gray">Not ready</span>}</td>
                          <td>{pod.reason || "—"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table></div>
                )}
              </section>

              <section className="card" aria-label="Deployments">
                <h2>Deployments</h2>
                {inventory.deployments.length === 0 ? <p className="muted">No deployments in the latest snapshot.</p> : (
                  <div className="table-wrap"><table className="data">
                    <thead><tr><th scope="col">Deployment</th><th scope="col">Desired</th><th scope="col">Ready</th><th scope="col">Available</th><th scope="col">Updated</th></tr></thead>
                    <tbody>
                      {inventory.deployments.map((deployment) => (
                        <tr key={`${deployment.namespace}/${deployment.name}`}>
                          <td className="mono">{deployment.namespace}/{deployment.name}</td>
                          <td>{deployment.desired}</td>
                          <td>{deployment.ready}</td>
                          <td>{deployment.available}{deployment.available < deployment.desired ? <span className="badge badge-amber" style={{ marginLeft: "0.45rem" }}>Below desired</span> : null}</td>
                          <td>{deployment.updated}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table></div>
                )}
              </section>

              <section className="card" aria-label="Kubernetes events">
                <h2>Kubernetes events</h2>
                {inventory.events.length === 0 ? <p className="muted">No events in the latest snapshot.</p> : (
                  <div className="table-wrap"><table className="data">
                    <thead><tr><th scope="col">Type</th><th scope="col">Object</th><th scope="col">Reason</th><th scope="col">Count</th><th scope="col">Message</th></tr></thead>
                    <tbody>
                      {inventory.events.map((event, index) => (
                        <tr key={`${event.namespace}/${event.name}-${event.reason}-${index}`}>
                          <td>{event.type.toLowerCase() === "warning" ? <span className="badge badge-amber">Warning</span> : <span className="badge badge-gray">{event.type || "—"}</span>}</td>
                          <td className="mono">{event.namespace}/{event.name}</td>
                          <td>{event.reason || "—"}</td>
                          <td>{event.count}</td>
                          <td>{event.message || "—"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table></div>
                )}
              </section>
            </>
          ) : null}
          </>
          ) : null}
        </div>
      ) : null}

      {tab === "drift" ? (
        <div role="tabpanel" id="panel-drift" aria-labelledby="tab-drift">
          <section className="card" aria-label="Configuration baseline">
            <h2>Configuration baseline</h2>
            {moduleLoading.baseline ? (
              <div aria-busy="true" aria-label="Loading baseline"><div className="skeleton skeleton-line" style={{ width: "60%" }} /></div>
            ) : moduleErrors.baseline ? (
              <ErrorAlert message={moduleErrors.baseline} />
            ) : baseline ? (
              <>
                <p className="muted">
                  Baseline revision {baseline.revision} · {baseline.deployments.length} Deployment targets · created {formatDateTime(baseline.created_at)}
                </p>
                <div className="table-wrap"><table className="data">
                  <thead><tr><th scope="col">Deployment</th><th scope="col">Replicas</th><th scope="col">Containers</th><th scope="col">Labels</th></tr></thead>
                  <tbody>
                    {baseline.deployments.map((deployment) => (
                      <tr key={`${deployment.namespace}/${deployment.name}`}>
                        <td className="mono">{deployment.namespace}/{deployment.name}</td>
                        <td>{deployment.replicas}</td>
                        <td>{deployment.containers?.length ? `${deployment.containers.length} (${deployment.containers.map((c) => c.image).join(", ")})` : "—"}</td>
                        <td>{deployment.labels ? Object.keys(deployment.labels).length : "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table></div>
              </>
            ) : (
              <p className="muted">No configuration baseline is active for this cluster.</p>
            )}
            {isProviderAdmin ? (
              <>
                <p className="muted small" style={{ marginTop: "0.8rem" }}>Saving a baseline appends a new revision from the latest snapshot; drift findings are recalculated on the next collector snapshot.</p>
                <button className="btn secondary" type="button" onClick={() => void saveBaselineFromSnapshot()} disabled={savingBaseline || !health?.has_snapshot}>
                  {savingBaseline ? "Saving baseline…" : "Set baseline from latest snapshot"}
                </button>
              </>
            ) : (
              <p className="muted small">Only provider administrators can save a baseline.</p>
            )}
            {isProviderAdmin && moduleErrors.health ? (
              <p className="muted small" style={{ marginTop: "0.5rem" }}>Health data could not be loaded, so a baseline cannot be seeded from a snapshot right now.</p>
            ) : null}
            {baselineError ? <div style={{ marginTop: "0.8rem" }}><ErrorAlert message={baselineError} /></div> : null}
          </section>

          <section className="card" aria-label="Drift findings">
            <h2>Drift findings</h2>
            {moduleLoading.drift ? (
              <div aria-busy="true" aria-label="Loading drift findings"><div className="skeleton" style={{ height: 120 }} /></div>
            ) : moduleErrors.drift ? (
              <ErrorAlert message={moduleErrors.drift} />
            ) : driftFindings.length === 0 ? (
              <p className="muted">No drift findings are recorded. Findings are produced when a snapshot is compared with the active baseline.</p>
            ) : (
              <div className="table-wrap"><table className="data">
                <thead><tr><th scope="col">Resource</th><th scope="col">Severity</th><th scope="col">Status</th><th scope="col">Detected</th><th scope="col">Last seen</th><th scope="col">Evidence</th></tr></thead>
                <tbody>
                  {driftFindings.map((finding) => {
                    const rows = fieldDiffRows(finding.expected, finding.observed);
                    return (
                      <tr key={finding.id}>
                        <td>
                          <div className="mono">{finding.resource_kind} {finding.resource_namespace ? `${finding.resource_namespace}/` : ""}{finding.resource_name}</div>
                          <div className="muted small">{finding.message}</div>
                        </td>
                        <td><SeverityBadge severity={finding.severity} /></td>
                        <td>
                          {finding.status === "open"
                            ? <span className="badge badge-amber">Open</span>
                            : <span className="badge badge-green">{finding.status}</span>}
                          {finding.reopen_count > 0 ? <div className="muted small">reopened ×{finding.reopen_count}</div> : null}
                          {finding.remediated_at ? <div className="muted small">remediated {formatDateTime(finding.remediated_at)}</div> : null}
                        </td>
                        <td>{formatDateTime(finding.detected_at)}</td>
                        <td>{formatDateTime(finding.last_seen_at)}</td>
                        <td>
                          {rows.length === 0 ? <span className="muted">—</span> : (
                            <details>
                              <summary>Expected vs observed</summary>
                              <table className="data" style={{ marginTop: "0.5rem" }}>
                                <thead><tr><th scope="col">Field</th><th scope="col">Expected (baseline)</th><th scope="col">Observed (latest)</th></tr></thead>
                                <tbody>
                                  {rows.map((row) => (
                                    <tr key={row.field} className={row.differs ? "diff-compared" : undefined}>
                                      <td className="mono">{row.field}</td>
                                      <td className="mono">{row.expected}</td>
                                      <td className="mono">{row.observed}</td>
                                    </tr>
                                  ))}
                                </tbody>
                              </table>
                            </details>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table></div>
            )}
          </section>
        </div>
      ) : null}

      {tab === "upgrade" ? (
        <div role="tabpanel" id="panel-upgrade" aria-labelledby="tab-upgrade">
          {moduleLoading.upgrade ? (
            <div aria-busy="true" aria-label="Loading upgrade assessments"><div className="skeleton" style={{ height: 160 }} /></div>
          ) : moduleErrors.upgrade ? (
            <section className="card"><ErrorAlert message={moduleErrors.upgrade} /></section>
          ) : latestUpgrade ? (
            <section className="card" aria-label="Latest upgrade assessment">
              <h2>Latest assessment {upgradeStatusBadge(latestUpgrade.status)}{latestUpgrade.stale ? <> <StaleBadge /></> : null}</h2>
              <dl className="kv">
                <dt>Upgrade path</dt>
                <dd className="mono">{latestUpgrade.current_version || "unknown current"} → {latestUpgrade.target_version || "no candidate"}</dd>
                <dt>Evaluated</dt>
                <dd>{formatDateTime(latestUpgrade.evaluated_at)}{latestUpgrade.snapshot_collected_at ? ` · from snapshot ${formatDateTime(latestUpgrade.snapshot_collected_at)}` : ""}</dd>
                <dt>Kubelet versions</dt>
                <dd className="mono">{latestUpgrade.evidence?.kubelet_minor_versions?.length ? latestUpgrade.evidence.kubelet_minor_versions.join(", ") : "—"}</dd>
                <dt>Dataset</dt>
                <dd className="mono">{latestUpgrade.dataset_version || "legacy"}</dd>
              </dl>
              {(() => {
                const findings: UpgradeFinding[] = Array.isArray(latestUpgrade.findings)
                  ? latestUpgrade.findings
                  : Array.isArray(latestUpgrade.blockers)
                    ? (latestUpgrade.blockers as UpgradeFinding[])
                    : [];
                return findings.length ? (
                  <>
                    <h3>Findings</h3>
                    <ul className="list-plain">
                      {findings.map((finding, index) => <li key={index}>{upgradeFindingText(finding)}</li>)}
                    </ul>
                  </>
                ) : (
                  <p className="muted" style={{ marginTop: "0.8rem" }}>No blocker or warning findings in the collected version evidence.</p>
                );
              })()}
              {latestUpgrade.evidence?.unverified_prerequisites?.length ? (
                <div className="alert alert-warn" style={{ marginTop: "1rem" }}>
                  <p><strong>Not verified from collected evidence:</strong> {latestUpgrade.evidence.unverified_prerequisites.join(" ")}</p>
                  <p className="small">Upgrade readiness is never reported as safe while required evidence is unavailable.</p>
                </div>
              ) : null}
              {latestUpgrade.stale ? (
                <div className="alert alert-warn"><p>This assessment is stale: a newer snapshot exists, or the latest snapshot is outside the freshness window. Re-evaluate before acting.</p></div>
              ) : null}
            </section>
          ) : (
            <section className="card">
              <h2>Upgrade readiness</h2>
              <p className="muted">No upgrade readiness assessment is recorded yet. Assessments are created from collector snapshots that report the API server version.</p>
            </section>
          )}

          {isProviderAdmin ? (
            <section className="card" aria-label="Manual evaluation">
              <h2>Evaluate upgrade readiness</h2>
              <div className="toolbar" style={{ marginBottom: 0 }}>
                <div className="field">
                  <label htmlFor="target-version">Target version (optional)</label>
                  <input
                    id="target-version"
                    className="input mono"
                    placeholder="v1.35.0 — empty = next minor"
                    value={targetVersion}
                    onChange={(event) => setTargetVersion(event.target.value)}
                  />
                </div>
                <button className="btn" type="button" onClick={() => void evaluateUpgrade()} disabled={evaluatingUpgrade || !health?.has_snapshot}>
                  {evaluatingUpgrade ? "Evaluating…" : "Evaluate now"}
                </button>
              </div>
              {moduleErrors.health ? (
                <p className="muted small" style={{ marginTop: "0.6rem" }}>Health data could not be loaded, so evaluation is unavailable until a snapshot is reachable.</p>
              ) : null}
              {upgradeError ? <div style={{ marginTop: "0.8rem" }}><ErrorAlert message={upgradeError} /></div> : null}
            </section>
          ) : (
            <p className="muted small">Only provider administrators can run a manual evaluation.</p>
          )}

          {upgradeAssessments.length > 1 ? (
            <section className="card" aria-label="Assessment history">
              <h2>Assessment history</h2>
              <div className="table-wrap"><table className="data">
                <thead><tr><th scope="col">Evaluated</th><th scope="col">Path</th><th scope="col">Status</th><th scope="col">Snapshot</th><th scope="col">Stale</th></tr></thead>
                <tbody>
                  {upgradeAssessments.map((item) => (
                    <tr key={item.id}>
                      <td>{formatDateTime(item.evaluated_at)}</td>
                      <td className="mono">{item.current_version || "?"} → {item.target_version || "—"}</td>
                      <td>{upgradeStatusBadge(item.status)}</td>
                      <td>{formatDateTime(item.snapshot_collected_at || null)}</td>
                      <td>{item.stale ? <StaleBadge /> : "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table></div>
            </section>
          ) : null}
        </div>
      ) : null}

      {tab === "security" ? (
        <div role="tabpanel" id="panel-security" aria-labelledby="tab-security">
          <div className="alert alert-info" role="note">
            <p><strong>Security &amp; reliability engine.</strong> Findings are evaluated deterministically from collector-reported pod metadata (catalogue 2027-01-02.1): privilege, host namespaces, capabilities, identity constraints, image pinning, probes and resources. Secrets and env values are never collected. An empty list is not a security pass.</p>
          </div>
          <section className="card" aria-label="Security findings">
            <h2>Security findings</h2>
            {moduleLoading.security ? (
              <div aria-busy="true" aria-label="Loading security findings"><div className="skeleton" style={{ height: 120 }} /></div>
            ) : moduleErrors.security ? (
              <ErrorAlert message={moduleErrors.security} />
            ) : securityFindings.length === 0 ? (
              !health?.has_snapshot ? (
                <p className="muted">No collector snapshot has been received for this cluster yet, so no security evaluation has run.</p>
              ) : !securityCapable ? (
                <p className="muted">The latest collector snapshot does not include pod security metadata, so no security evaluation has run. Absence of findings is not a result — upgrade the collector to enable these checks.</p>
              ) : (
                <p className="muted">No findings in the latest evaluation (catalogue 2027-01-02.1). This is not a security pass: the catalogue covers pod securityContext, probes, resources and image pinning only.</p>
              )
            ) : (
              <>
                {health?.stale ? (
                  <p className="muted">Latest snapshot is stale (collected {formatDateTime(health.collected_at || health.updated_at)}); findings reflect that evaluation.</p>
                ) : null}
                <div className="table-wrap"><table className="data">
                  <thead><tr><th scope="col">Finding</th><th scope="col">Category</th><th scope="col">Severity</th><th scope="col">Affected resource</th><th scope="col">Status</th><th scope="col">Detected</th><th scope="col">Last seen</th></tr></thead>
                  <tbody>
                    {securityFindings.map((finding) => {
                      const details = parseSecurityDetails(finding.details);
                      const container = details.evidence.find(([key]) => key === "container")?.[1];
                      return (
                        <tr key={finding.id}>
                          <td>
                            <div>{finding.title}</div>
                            {finding.check_id ? <div className="muted small">{finding.check_id}{details.catalogueVersion ? ` · catalogue ${details.catalogueVersion}` : ""}</div> : null}
                            {details.explanation ? <div className="muted small">{details.explanation}</div> : null}
                            {details.evidence.length > 0 ? (
                              <div className="muted small">
                                {details.evidence.map(([key, value]) => `${key}: ${value}`).join(" · ")}
                              </div>
                            ) : null}
                            {details.guidance ? <div className="muted small"><strong>Guidance:</strong> {details.guidance}</div> : null}
                          </td>
                          <td>{finding.category}</td>
                          <td><SeverityBadge severity={finding.severity} /></td>
                          <td>
                            {finding.resource_kind ? `${finding.resource_kind} ` : ""}
                            {finding.resource_namespace ? `${finding.resource_namespace}/` : ""}{finding.resource_name}
                            {container ? <div className="muted small">container {container}</div> : null}
                          </td>
                          <td>{finding.status}{finding.reopen_count > 0 ? <div className="muted small">reopened {finding.reopen_count}×</div> : null}</td>
                          <td>{formatDateTime(finding.detected_at)}</td>
                          <td>{formatDateTime(finding.last_seen_at)}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table></div>
              </>
            )}
          </section>
        </div>
      ) : null}

      {tab === "remediation" ? (
        <div role="tabpanel" id="panel-remediation" aria-labelledby="tab-remediation">
          <div className="alert alert-info" role="note">
            <p><strong>Planned engine (Phase 8).</strong> Customer reports and remediation tracking are not yet implemented as an automated workflow. This view shows only remediation items already stored for this cluster.</p>
          </div>
          <section className="card" aria-label="Stored remediation items">
            <h2>Stored remediation items</h2>
            {moduleLoading.remediation ? (
              <div aria-busy="true" aria-label="Loading remediation items"><div className="skeleton" style={{ height: 120 }} /></div>
            ) : moduleErrors.remediation ? (
              <ErrorAlert message={moduleErrors.remediation} />
            ) : remediationItems.length === 0 ? (
              <p className="muted">No remediation items are stored for this cluster.</p>
            ) : (
              <div className="table-wrap"><table className="data">
                <thead><tr><th scope="col">Title</th><th scope="col">Priority</th><th scope="col">Status</th><th scope="col">Created</th><th scope="col">Resolved</th></tr></thead>
                <tbody>
                  {remediationItems.map((item) => (
                    <tr key={item.id}>
                      <td>
                        <div>{item.title}</div>
                        {item.description ? <div className="muted small">{item.description}</div> : null}
                      </td>
                      <td><SeverityBadge severity={item.priority} /></td>
                      <td>{item.status}</td>
                      <td>{formatDateTime(item.created_at)}</td>
                      <td>{formatDateTime(item.resolved_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table></div>
            )}
          </section>
        </div>
      ) : null}
    </AppShell>
  );
}
