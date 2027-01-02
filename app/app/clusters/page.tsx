"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import AppShell from "@/components/AppShell";
import { EmptyState, ErrorAlert, StaleBadge, StatusBadge, formatDateTime } from "@/components/ui";
import { loadDashboardJson } from "@/lib/dashboard-api";
import {
  effectiveStatus,
  type ClusterListItem,
  type EffectiveStatus,
  type HealthView,
} from "@/lib/dashboard-metrics";

const STATUS_FILTERS: { value: EffectiveStatus | "all"; label: string }[] = [
  { value: "all", label: "All statuses" },
  { value: "healthy", label: "Healthy" },
  { value: "degraded", label: "Degraded" },
  { value: "unknown", label: "Unknown" },
  { value: "unreachable", label: "Unreachable" },
];

async function fetchHealth(clusterId: string): Promise<HealthView | null> {
  try {
    const response = await fetch(`/api/backend/api/v1/clusters/${encodeURIComponent(clusterId)}/health`, {
      cache: "no-store",
    });
    if (!response.ok) return null;
    return (await response.json()) as HealthView;
  } catch {
    return null;
  }
}

export default function ClustersPage() {
  const [clusters, setClusters] = useState<ClusterListItem[]>([]);
  const [healthById, setHealthById] = useState<Record<string, HealthView | null>>({});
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
      const entries = await Promise.all(
        list.map(async (cluster) => [cluster.id, await fetchHealth(cluster.id)] as const),
      );
      if (cancelled) return;
      setHealthById(Object.fromEntries(entries));
      setLoading(false);
    })();
    return () => { cancelled = true; };
  }, []);

  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return clusters.filter((cluster) => {
      if (statusFilter !== "all" && effectiveStatus(cluster, healthById[cluster.id] ?? null) !== statusFilter) {
        return false;
      }
      if (!needle) return true;
      return [cluster.name, cluster.region || "", cluster.kube_version || ""]
        .some((field) => field.toLowerCase().includes(needle));
    });
  }, [clusters, healthById, search, statusFilter]);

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
                      const health = healthById[cluster.id] ?? null;
                      return (
                        <tr key={cluster.id}>
                          <td><Link href={`/clusters/${cluster.id}`}>{cluster.name}</Link></td>
                          <td>
                            <StatusBadge status={effectiveStatus(cluster, health)} />
                            {health?.stale ? <> <StaleBadge /></> : null}
                          </td>
                          <td className="mono">{cluster.kube_version || "—"}</td>
                          <td>{cluster.region || "—"}</td>
                          <td>{health?.has_snapshot ? formatDateTime(health.collected_at) : <span className="muted">No snapshot yet</span>}</td>
                          <td className="mono">{health?.has_snapshot ? health.collector_version || "—" : "—"}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              <p className="muted small" style={{ marginTop: "0.7rem" }}>
                Showing {filtered.length} of {clusters.length} clusters. Status without a snapshot reflects the registered record, not collected health.
              </p>
            </section>
          )}
        </>
      )}
    </AppShell>
  );
}
