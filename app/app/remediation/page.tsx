"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import AppShell from "@/components/AppShell";
import RemediationWorkspace from "@/components/RemediationWorkspace";
import { isClusterListItem, useClusterList, useSignedInRole } from "@/lib/phase8-hooks";

// Remediation tracking (Phase 8, Module 5): create items from
// findings or manually, drive the lifecycle, assign owners, and
// keep a permanent history. Tracking only — nothing here
// modifies a cluster. Writes require provider admin or operator
// access at the API; customer viewers get the read-only view.

export default function RemediationPage() {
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
      title="Remediation tracking"
      subtitle="Tracked findings and manual tasks with lifecycle, assignment and full history"
    >
      {loading ? (
        <div aria-busy="true" aria-label="Loading clusters"><div className="skeleton" style={{ height: 160 }} /></div>
      ) : error ? (
        <div className="alert alert-error" role="alert">{error}</div>
      ) : !clusters || clusters.length === 0 ? (
        <section className="card" aria-label="No clusters">
          <h2>No clusters yet</h2>
          <p className="muted">Remediation items are per cluster. No clusters are visible to this tenant yet.</p>
        </section>
      ) : (
        <>
          <section className="card" aria-label="Cluster selection">
            <div className="field" style={{ maxWidth: 420 }}>
              <label htmlFor="remediation-cluster-picker">Cluster</label>
              <select
                id="remediation-cluster-picker"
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
                <Link href={`/clusters/${selectedId}?tab=remediation`}>Open in cluster workspace</Link>
              </p>
            ) : null}
          </section>

          {selectedId ? <RemediationWorkspace clusterId={selectedId} canWrite={canWrite} /> : null}
        </>
      )}
    </AppShell>
  );
}
