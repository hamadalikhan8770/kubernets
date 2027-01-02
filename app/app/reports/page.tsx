"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import AppShell from "@/components/AppShell";
import ReportsWorkspace from "@/components/ReportsWorkspace";
import { isClusterListItem, useClusterList, useSignedInRole } from "@/lib/phase8-hooks";

// Customer reports (Phase 8, Module 5): per-cluster immutable
// report history assembled from Modules 1-4, with HTML/CSV
// downloads and optional schedules. Tenant scope is enforced by
// the API; this page only ever asks for clusters visible to the
// signed-in tenant.

export default function ReportsPage() {
  const { clusters, error, loading } = useClusterList();
  const { canWrite } = useSignedInRole();
  const [selectedId, setSelectedId] = useState("");

  useEffect(() => {
    if (!selectedId && clusters && clusters.length > 0) {
      const firstValid = clusters.find(isClusterListItem);
      if (firstValid) setSelectedId(firstValid.id);
    }
  }, [clusters, selectedId]);

  return (
    <AppShell
      title="Customer reports"
      subtitle="Immutable point-in-time reports assembled from health, drift, upgrade and security data"
    >
      {loading ? (
        <div aria-busy="true" aria-label="Loading clusters"><div className="skeleton" style={{ height: 160 }} /></div>
      ) : error ? (
        <div className="alert alert-error" role="alert">{error}</div>
      ) : !clusters || clusters.length === 0 ? (
        <section className="card" aria-label="No clusters">
          <h2>No clusters yet</h2>
          <p className="muted">Reports are per cluster. No clusters are visible to this tenant yet.</p>
        </section>
      ) : (
        <>
          <section className="card" aria-label="Cluster selection">
            <div className="field" style={{ maxWidth: 420 }}>
              <label htmlFor="reports-cluster-picker">Cluster</label>
              <select
                id="reports-cluster-picker"
                className="select"
                value={selectedId}
                onChange={(event) => setSelectedId(event.target.value)}
              >
                {clusters.filter(isClusterListItem).map((cluster) => (
                  <option key={cluster.id} value={cluster.id}>{cluster.name}</option>
                ))}
              </select>
            </div>
            {selectedId ? (
              <p className="muted small" style={{ marginTop: "0.7rem" }}>
                <Link href={`/clusters/${selectedId}?tab=reports`}>Open in cluster workspace</Link>
              </p>
            ) : null}
          </section>

          {selectedId ? <ReportsWorkspace clusterId={selectedId} canWrite={canWrite} /> : null}
        </>
      )}
    </AppShell>
  );
}
