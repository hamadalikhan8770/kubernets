"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { loadDashboardJson } from "@/lib/dashboard-api";

type Identity = {
  subject: string;
  provider_id: string;
  customer_id: string | null;
  role: string;
};

type Cluster = {
  id: string;
  name: string;
  kube_version: string | null;
  region: string | null;
  status: string;
  customer_id: string | null;
  updated_at: string;
};

export default function Home() {
  const [identity, setIdentity] = useState<Identity | null>(null);
  const [clusters, setClusters] = useState<Cluster[]>([]);
  // Identity and cluster failures are tracked separately: a failed
  // cluster request must not erase a verified identity (or vice versa).
  const [identityError, setIdentityError] = useState("");
  const [clustersError, setClustersError] = useState("");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    void Promise.all([
      loadDashboardJson<Identity>("/api/backend/api/v1/me", "identity"),
      loadDashboardJson<{ clusters: Cluster[] }>("/api/backend/api/v1/clusters", "clusters"),
    ])
      .then(([me, clustersResult]) => {
        if (cancelled) return;
        if (me.status === "ok") {
          setIdentity(me.data);
        } else {
          setIdentityError(me.message);
        }
        if (clustersResult.status === "ok") {
          setClusters(clustersResult.data.clusters ?? []);
        } else {
          setClustersError(clustersResult.message);
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const logout = () => {
    void fetch("/api/auth/logout", { method: "POST" }).then(() => window.location.assign("/"));
  };

  if (loading) {
    return <main className="shell"><section className="panel">Loading…</section></main>;
  }

  if (!identity) {
    return (
      <main className="shell">
        <section className="topbar">
          <h1>KubeService Report</h1>
          {identityError ? (
            <button className="button secondary" type="button" onClick={logout}>Sign out</button>
          ) : null}
        </section>
        <section className="panel">
          <h2>Sign in</h2>
          <p>Authenticate with the configured OIDC provider to view tenant-scoped clusters.</p>
          {identityError ? <p className="error">{identityError}</p> : null}
          <Link className="button" href="/login">Continue to sign in</Link>
        </section>
      </main>
    );
  }

  return (
    <main className="shell">
      <section className="topbar">
        <h1>KubeService Report</h1>
        <button className="button secondary" type="button" onClick={logout}>Sign out</button>
      </section>

      <section className="panel">
        <p className="muted">Signed in as <strong>{identity.subject}</strong> · {identity.role}</p>
      </section>

      <section className="panel">
        <h2>Clusters</h2>
        {clustersError ? (
          <p className="error">{clustersError}</p>
        ) : clusters.length === 0 ? (
          <p className="muted">No clusters are visible for this tenant.</p>
        ) : (
          <table className="cluster-table">
            <thead>
              <tr><th>Name</th><th>Status</th><th>Region</th><th>Kubernetes</th></tr>
            </thead>
            <tbody>
              {clusters.map((cluster) => (
                <tr key={cluster.id}>
                  <td><Link href={`/clusters/${cluster.id}`}>{cluster.name}</Link></td>
                  <td>{cluster.status}</td>
                  <td>{cluster.region || "—"}</td>
                  <td>{cluster.kube_version || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </main>
  );
}
