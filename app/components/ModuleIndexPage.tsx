"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import AppShell from "@/components/AppShell";
import { EmptyState, ErrorAlert, SeverityBadge, formatDateTime } from "@/components/ui";
import { isSecurityFinding, loadDashboardJson, parseSecurityDetails } from "@/lib/dashboard-api";
import type { ClusterListItem } from "@/lib/dashboard-metrics";

// Shared index screen for the per-cluster modules. The API exposes
// drift/upgrade/security/remediation per cluster only, so the user
// picks a cluster and sees that module's real stored data, with a
// deep link into the cluster workspace tab. Nothing is aggregated
// beyond what the selected cluster's endpoint actually returns.

export type ModuleKey = "drift" | "upgrade" | "security" | "remediation";

type DriftFinding = {
  id: string;
  resource_kind: string;
  resource_namespace: string | null;
  resource_name: string;
  severity: string;
  message: string;
  status: string;
  detected_at: string;
  last_seen_at: string;
};

type UpgradeAssessment = {
  id: string;
  current_version?: string;
  target_version?: string;
  status: string;
  evaluated_at: string;
  stale?: boolean;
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

const COPY: Record<ModuleKey, { title: string; subtitle: string; planned?: string }> = {
  drift: {
    title: "Configuration drift",
    subtitle: "Findings from comparing collected Deployments with the active baseline, per cluster",
  },
  upgrade: {
    title: "Upgrade readiness",
    subtitle: "Kubernetes upgrade assessments from collected version evidence, per cluster",
  },
  security: {
    title: "Security & reliability",
    subtitle: "Findings from the versioned pod security/reliability catalogue, evaluated from collector-reported metadata",
  },
  remediation: {
    title: "Reports & remediation",
    subtitle: "Stored remediation items per cluster",
    planned: "Planned engine (Phase 8): customer reports and remediation tracking are not yet implemented as an automated workflow. This page shows only items already stored.",
  },
};

export default function ModuleIndexPage({ module }: { module: ModuleKey }) {
  const copy = COPY[module];
  const [clusters, setClusters] = useState<ClusterListItem[]>([]);
  const [selectedId, setSelectedId] = useState("");
  const [drift, setDrift] = useState<DriftFinding[]>([]);
  const [upgrade, setUpgrade] = useState<UpgradeAssessment[]>([]);
  const [security, setSecurity] = useState<SecurityFinding[]>([]);
  const [remediation, setRemediation] = useState<RemediationItem[]>([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [moduleLoading, setModuleLoading] = useState(false);

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      const result = await loadDashboardJson<{ clusters: ClusterListItem[] }>(
        "/api/backend/api/v1/clusters",
        "clusters",
      );
      if (cancelled) return;
      if (result.status !== "ok") {
        setError(result.message);
        setLoading(false);
        return;
      }
      const list = result.data.clusters ?? [];
      setClusters(list);
      setSelectedId(list[0]?.id || "");
      setLoading(false);
    })();
    return () => { cancelled = true; };
  }, []);

  useEffect(() => {
    if (!selectedId) return;
    let cancelled = false;
    setModuleLoading(true);
    setError("");
    void (async () => {
      try {
        const response = await fetch(`/api/backend/api/v1/clusters/${encodeURIComponent(selectedId)}/${module}`, {
          cache: "no-store",
        });
        if (!response.ok) throw new Error(`${copy.title} data is unavailable for the selected cluster.`);
        const payload = (await response.json()) as Record<string, unknown>;
        if (cancelled) return;
        if (module === "drift") setDrift((payload.drift as DriftFinding[]) || []);
        if (module === "upgrade") setUpgrade((payload.upgrade as UpgradeAssessment[]) || []);
        if (module === "security") {
          const list = payload.security;
          if (!Array.isArray(list) || !list.every(isSecurityFinding)) {
            throw new Error("Security data returned an unexpected response shape.");
          }
          setSecurity(list as SecurityFinding[]);
        }
        if (module === "remediation") setRemediation((payload.remediation as RemediationItem[]) || []);
      } catch (cause) {
        if (!cancelled) setError(cause instanceof Error ? cause.message : `${copy.title} data is unavailable.`);
      } finally {
        if (!cancelled) setModuleLoading(false);
      }
    })();
    return () => { cancelled = true; };
  }, [selectedId, module, copy.title]);

  const selected = clusters.find((cluster) => cluster.id === selectedId) || null;
  const openDrift = drift.filter((finding) => finding.status === "open").length;

  return (
    <AppShell title={copy.title} subtitle={copy.subtitle}>
      {copy.planned ? (
        <div className="alert alert-info" role="note"><p><strong>Planned.</strong> {copy.planned}</p></div>
      ) : null}

      {loading ? (
        <div aria-busy="true" aria-label="Loading clusters"><div className="skeleton" style={{ height: 200 }} /></div>
      ) : error && clusters.length === 0 ? (
        <ErrorAlert message={error} />
      ) : clusters.length === 0 ? (
        <EmptyState title="No clusters yet">
          <p>{copy.title} data is per cluster. No clusters are visible to this tenant yet.</p>
        </EmptyState>
      ) : (
        <>
          <section className="card" aria-label="Cluster selection">
            <div className="field" style={{ maxWidth: 420 }}>
              <label htmlFor="module-cluster-picker">Cluster</label>
              <select
                id="module-cluster-picker"
                className="select"
                value={selectedId}
                onChange={(event) => setSelectedId(event.target.value)}
              >
                {clusters.map((cluster) => (
                  <option key={cluster.id} value={cluster.id}>{cluster.name}</option>
                ))}
              </select>
            </div>
            {selected ? (
              <p className="muted small" style={{ marginTop: "0.7rem" }}>
                {selected.name}
                {selected.kube_version ? <> · Kubernetes <span className="mono">{selected.kube_version}</span></> : null}
                {selected.region ? <> · {selected.region}</> : null}
                {" · "}
                <Link href={`/clusters/${selected.id}?tab=${module}`}>Open in cluster workspace</Link>
              </p>
            ) : null}
          </section>

          {error ? <ErrorAlert message={error} /> : null}
          {moduleLoading ? (
            <div aria-busy="true" aria-label="Loading module data"><div className="skeleton" style={{ height: 180 }} /></div>
          ) : module === "drift" ? (
            <section className="card" aria-label="Drift findings">
              <h2>Findings {drift.length ? <span className="muted small">({openDrift} open of {drift.length} recorded)</span> : null}</h2>
              {drift.length === 0 ? (
                <p className="muted">No drift findings are recorded for this cluster. Findings appear after a baseline exists and a newer snapshot is compared.</p>
              ) : (
                <div className="table-wrap"><table className="data">
                  <thead><tr><th scope="col">Resource</th><th scope="col">Severity</th><th scope="col">Status</th><th scope="col">Last seen</th></tr></thead>
                  <tbody>
                    {drift.slice(0, 20).map((finding) => (
                      <tr key={finding.id}>
                        <td>
                          <div className="mono">{finding.resource_kind} {finding.resource_namespace ? `${finding.resource_namespace}/` : ""}{finding.resource_name}</div>
                          <div className="muted small">{finding.message}</div>
                        </td>
                        <td><SeverityBadge severity={finding.severity} /></td>
                        <td>{finding.status === "open" ? <span className="badge badge-amber">Open</span> : <span className="badge badge-green">{finding.status}</span>}</td>
                        <td>{formatDateTime(finding.last_seen_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table></div>
              )}
            </section>
          ) : module === "upgrade" ? (
            <section className="card" aria-label="Upgrade assessments">
              <h2>Assessments</h2>
              {upgrade.length === 0 ? (
                <p className="muted">No upgrade assessment is recorded for this cluster yet. Assessments are created automatically from snapshots that report the API server version, or manually by a provider administrator.</p>
              ) : (
                <div className="table-wrap"><table className="data">
                  <thead><tr><th scope="col">Path</th><th scope="col">Status</th><th scope="col">Evaluated</th><th scope="col">Stale</th></tr></thead>
                  <tbody>
                    {upgrade.slice(0, 10).map((item) => (
                      <tr key={item.id}>
                        <td className="mono">{item.current_version || "?"} → {item.target_version || "—"}</td>
                        <td>{item.status}</td>
                        <td>{formatDateTime(item.evaluated_at)}</td>
                        <td>{item.stale ? <span className="badge badge-amber">Stale</span> : "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table></div>
              )}
            </section>
          ) : module === "security" ? (
            <section className="card" aria-label="Security findings">
              <h2>Findings</h2>
              {security.length === 0 ? (
                <p className="muted">No security findings are stored for this cluster. If this cluster&apos;s collector does not report pod security metadata, no evaluation has run yet — an empty list is not a security pass.</p>
              ) : (
                <div className="table-wrap"><table className="data">
                  <thead><tr><th scope="col">Finding</th><th scope="col">Category</th><th scope="col">Severity</th><th scope="col">Affected resource</th><th scope="col">Status</th><th scope="col">Detected</th><th scope="col">Last seen</th></tr></thead>
                  <tbody>
                    {security.map((finding) => {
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
              )}
            </section>
          ) : (
            <section className="card" aria-label="Remediation items">
              <h2>Stored items</h2>
              {remediation.length === 0 ? (
                <p className="muted">No remediation items are stored for this cluster.</p>
              ) : (
                <div className="table-wrap"><table className="data">
                  <thead><tr><th scope="col">Title</th><th scope="col">Priority</th><th scope="col">Status</th><th scope="col">Created</th><th scope="col">Resolved</th></tr></thead>
                  <tbody>
                    {remediation.map((item) => (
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
          )}
        </>
      )}
    </AppShell>
  );
}
