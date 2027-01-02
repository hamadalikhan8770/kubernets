"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import AppShell from "@/components/AppShell";
import { EmptyState, ErrorAlert, StaleBadge, StatusBadge, formatDateTime } from "@/components/ui";
import { fetchClusterHealth, loadDashboardJson } from "@/lib/dashboard-api";
import {
  effectiveStatus,
  type ClusterListItem,
  type EffectiveStatus,
  type HealthResult,
} from "@/lib/dashboard-metrics";

const STATUS_FILTERS: { value: EffectiveStatus | "all"; label: string }[] = [
  { value: "all", label: "All statuses" },
  { value: "healthy", label: "Healthy" },
  { value: "degraded", label: "Degraded" },
  { value: "unknown", label: "Unknown" },
  { value: "unreachable", label: "Unreachable" },
  { value: "unavailable", label: "Health unavailable" },
];

export default function ClustersPage() {
  const [clusters, setClusters] = useState<ClusterListItem[]>([]);
  const [resultsById, setResultsById] = useState<Record<string, HealthResult | null>>({});
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState<EffectiveStatus | "all">("all");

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

  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return clusters.filter((cluster) => {
      if (statusFilter !== "all" && effectiveStatus(cluster, resultsById[cluster.id] ?? null) !== statusFilter) {
        return false;
      }
      if (!needle) return true;
      return [cluster.name, cluster.region || "", cluster.kube_version || ""]
        .some((field) => field.toLowerCase().includes(needle));
    });
  }, [clusters, resultsById, search, statusFilter]);

  return (
    <AppShell title="Clusters" subtitle="Registered clusters visible to your tenant">
      <div className="page-head">
        <div>
          <h1>Clusters</h1>
          <p>Search and filter the clusters your tenant can see. Status comes from the latest collector snapshot when one exists.</p>
        </div>
        <div className="head-actions">
          <span className="btn secondary" aria-disabled="true" title="Cluster registration API is planned; clusters are provisioned by provider administrators today">
            Register cluster — planned
          </span>
        </div>
      </div>

      <div className="alert alert-info" role="note">
        <p>
          <strong>Registration is planned.</strong> There is no cluster-registration API yet: provider
          administrators provision cluster records and issue a per-cluster collector credential, after
          which the read-only collector reports here automatically. This page never simulates a save.
        </p>
      </div>

      {loading ? (
        <div aria-busy="true" aria-label="Loading clusters">
          <div className="skeleton" style={{ height: 280 }} />
        </div>
      ) : error ? (
        <ErrorAlert message={error} />
      ) : clusters.length === 0 ? (
        <EmptyState title="No clusters are visible for this tenant">
          <p>
            When a cluster is provisioned for an account in this provider and a collector credential is
            issued for it, the cluster will appear here with its collected health.
          </p>
        </EmptyState>
      ) : (
        <>
          <div className="toolbar" role="search">
            <div className="field grow">
              <label htmlFor="cluster-search">Search clusters</label>
              <input
                id="cluster-search"
                className="input"
                type="search"
                placeholder="Name, region, or Kubernetes version…"
                value={search}
                onChange={(event) => setSearch(event.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="cluster-status">Status</label>
              <select
                id="cluster-status"
                className="select"
                value={statusFilter}
                onChange={(event) => setStatusFilter(event.target.value as EffectiveStatus | "all")}
              >
                {STATUS_FILTERS.map((option) => (
                  <option key={option.value} value={option.value}>{option.label}</option>
                ))}
              </select>
            </div>
          </div>

          {filtered.length === 0 ? (
            <section className="card empty-state">
              <h2>No clusters match your filters</h2>
              <p>Try a different search term or status.</p>
              <p>
                <button
                  type="button"
                  className="btn secondary"
                  onClick={() => { setSearch(""); setStatusFilter("all"); }}
                >
                  Clear filters
                </button>
              </p>
            </section>
          ) : (
            <section className="card" aria-label="Cluster inventory">
              <div className="table-wrap">
                <table className="data">
                  <thead>
                    <tr>
                      <th scope="col">Cluster</th>
                      <th scope="col">Status</th>
                      <th scope="col">Kubernetes</th>
                      <th scope="col">Region</th>
                      <th scope="col">Last collected</th>
                      <th scope="col">Collector</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filtered.map((cluster) => {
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
                          <td className="mono">
                            {result?.kind === "snapshot" ? result.health.collector_version || "—"
                              : result && result.kind !== "no-snapshot" ? <span className="error-text">Unable to load</span>
                              : "—"}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              <p className="muted small" style={{ marginTop: "0.7rem" }}>
                Showing {filtered.length} of {clusters.length} clusters. Status without a snapshot reflects the registered record, not collected health.
                Clusters marked unavailable could not load health data at all (API or network failure) — that is a data-loading problem, not a cluster state; reload to retry.
              </p>
            </section>
          )}
        </>
      )}
    </AppShell>
  );
}
