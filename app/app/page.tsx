"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import AppShell from "@/components/AppShell";
import { EmptyState, ErrorAlert, StatusBadge, StaleBadge, formatDateTime } from "@/components/ui";
import { fetchClusterHealth, loadDashboardJson } from "@/lib/dashboard-api";
import {
  effectiveStatus,
  summarizeOverview,
  type ClusterListItem,
  type HealthResult,
} from "@/lib/dashboard-metrics";

export default function Home() {
  const [clusters, setClusters] = useState<ClusterListItem[]>([]);
  const [resultsById, setResultsById] = useState<Record<string, HealthResult | null>>({});
  const [clustersError, setClustersError] = useState("");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      const result = await loadDashboardJson<{ clusters: ClusterListItem[] }>(
        "/api/backend/api/v1/clusters",
        "clusters",
      );
      if (cancelled) return;
      if (result.status !== "ok") {
        setClustersError(result.message);
        setLoading(false);
        return;
      }
      const list = result.data.clusters ?? [];
      setClusters(list);
      // fetchClusterHealth never throws: each cluster's outcome
      // (snapshot / no-snapshot / HTTP error / network failure) is
      // classified independently and kept distinct.
      const entries = await Promise.all(
        list.map(async (cluster) => [cluster.id, await fetchClusterHealth(cluster.id)] as const),
      );
      if (cancelled) return;
      setResultsById(Object.fromEntries(entries));
      setLoading(false);
    })();
    return () => { cancelled = true; };
  }, []);

  const summary = summarizeOverview(clusters, resultsById);
  const maxVersionCount = summary.versions.reduce((max, v) => Math.max(max, v.count), 0);
  const collectedAt = (clusterId: string): string => {
    const result = resultsById[clusterId];
    return result?.kind === "snapshot" ? result.health.collected_at || "" : "";
  };
  const inventory = [...clusters].sort((a, b) => {
    const aTime = collectedAt(a.id);
    const bTime = collectedAt(b.id);
    return bTime.localeCompare(aTime) || a.name.localeCompare(b.name);
  });

  return (
    <AppShell title="Dashboard overview" subtitle="Tenant-scoped health across your registered clusters">
      {loading ? (
        <div aria-busy="true" aria-label="Loading dashboard">
          <div className="metric-grid">
            {[0, 1, 2, 3].map((i) => <div key={i} className="skeleton" style={{ height: 96 }} />)}
          </div>
          <div className="skeleton" style={{ height: 260 }} />
        </div>
      ) : clustersError ? (
        <ErrorAlert message={clustersError} />
      ) : clusters.length === 0 ? (
        <EmptyState
          title="No clusters yet"
          action={<Link className="btn" href="/clusters">View clusters</Link>}
        >
          <p>
            No Kubernetes clusters are registered for this tenant yet. When a cluster is
            provisioned for an account in this provider and its read-only collector is
            installed with a collector credential, health snapshots will appear here
            automatically.
          </p>
          <p className="small">
            Dashboard-based registration is planned; today clusters are provisioned by
            provider administrators and collectors are credentialed per cluster.
          </p>
        </EmptyState>
      ) : (
        <>
          {summary.unavailable > 0 ? (
            <div className="alert alert-warn" role="alert">
              <p>
                Health could not be retrieved for {summary.unavailable} cluster{summary.unavailable === 1 ? "" : "s"}.
                Those clusters are shown as <strong>unavailable</strong> below — this is a data-loading
                failure (API or network), not a cluster state, and they are not counted as awaiting
                first collection.
              </p>
            </div>
          ) : null}
          <div className="metric-grid">
            <section className="metric-card" aria-label="Total registered clusters">
              <div className="metric-label">Registered clusters</div>
              <div className="metric-value">{summary.total}</div>
              <div className="metric-sub">{summary.awaitingCollector} awaiting first collection</div>
            </section>
            <section className="metric-card" aria-label="Healthy clusters">
              <div className="metric-label">Healthy</div>
              <div className="metric-value">{summary.healthy}</div>
              <div className="metric-sub">Latest snapshot reports ready</div>
            </section>
            <section className="metric-card" aria-label="Degraded clusters">
              <div className="metric-label">Degraded</div>
              <div className="metric-value">{summary.degraded}</div>
              <div className="metric-sub">Needs attention in latest evidence</div>
            </section>
            <section className="metric-card" aria-label="Unknown or unavailable clusters">
              <div className="metric-label">Unknown / unavailable</div>
              <div className="metric-value">{summary.unknown + summary.unreachable + summary.unavailable}</div>
              <div className="metric-sub">
                {summary.unknown} unknown · {summary.unreachable} unreachable · {summary.unavailable} health unavailable
              </div>
            </section>
            <section className="metric-card" aria-label="Latest collection">
              <div className="metric-label">Latest collection</div>
              <div className="metric-value" style={{ fontSize: "1.05rem", paddingTop: "0.45rem" }}>
                {summary.latestCollectedAt ? formatDateTime(summary.latestCollectedAt) : "No snapshots yet"}
              </div>
              <div className="metric-sub">Most recent collector snapshot in this tenant</div>
            </section>
          </div>

          <div className="grid-2">
            <section className="card" aria-label="Kubernetes versions">
              <h2>Kubernetes versions</h2>
              {summary.versions.length === 0 ? (
                <p className="muted">Versions are reported by each cluster record; none are set yet.</p>
              ) : (
                summary.versions.map(({ version, count }) => (
                  <div className="bar-row" key={version}>
                    <span className="mono">{version}</span>
                    <span className="bar-track" aria-hidden="true">
                      <span className="bar-fill" style={{ width: `${Math.round((count / maxVersionCount) * 100)}%` }} />
                    </span>
                    <span className="muted">{count} cluster{count === 1 ? "" : "s"}</span>
                  </div>
                ))
              )}
            </section>

            <section className="card" aria-label="Warnings from latest snapshots">
              <h2>Warnings in latest snapshots</h2>
              {summary.warnings.length === 0 ? (
                <p className="muted">No Warning events in the latest collected snapshots.</p>
              ) : (
                <ul className="list-plain">
                  {summary.warnings.slice(0, 8).map((warning, index) => (
                    <li key={`${warning.clusterId}-${index}`}>
                      <div>
                        <Link href={`/clusters/${warning.clusterId}`}>{warning.clusterName}</Link>
                        {" · "}
                        <span className="mono">{warning.namespace}/{warning.name}</span>
                      </div>
                      <div className="small">
                        <span className="badge badge-amber">{warning.reason || "Warning"}</span>{" "}
                        {warning.count > 1 ? <span className="muted">×{warning.count} · </span> : null}
                        <span className="muted">{warning.message}</span>
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          </div>

          <section className="card" aria-label="Cluster inventory">
            <h2>Cluster inventory</h2>
            <div className="table-wrap">
              <table className="data">
                <thead>
                  <tr>
                    <th scope="col">Cluster</th>
                    <th scope="col">Status</th>
                    <th scope="col">Kubernetes</th>
                    <th scope="col">Region</th>
                    <th scope="col">Last collected</th>
                  </tr>
                </thead>
                <tbody>
                  {inventory.map((cluster) => {
                    const result = resultsById[cluster.id] ?? null;
                    return (
                      <tr key={cluster.id}>
                        <td><Link href={`/clusters/${cluster.id}`}>{cluster.name}</Link></td>
                        <td>
                          <StatusBadge status={effectiveStatus(cluster, result)} />
                          {result?.kind === "snapshot" && result.health.stale ? <> <StaleBadge /></> : null}
                        </td>
                        <td className="mono">{cluster.kube_version || "—"}</td>
                        <td>{cluster.region || "—"}</td>
                        <td>
                          {result?.kind === "snapshot" ? formatDateTime(result.health.collected_at)
                            : result?.kind === "no-snapshot" ? <span className="muted">No snapshot yet</span>
                            : result ? <span className="error-text" title={result.message}>Unable to load health</span>
                            : <span className="muted">—</span>}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </AppShell>
  );
}
