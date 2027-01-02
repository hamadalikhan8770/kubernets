"use client";

// Shared hooks for the Phase 8 Reports & Remediation workspaces:
// the signed-in role (write capability mirrors the API's
// data.write/provider.administer rule) and the tenant-scoped
// cluster list used by the top-level module pages.

import { useEffect, useState } from "react";
import { canWritePhase8, loadDashboardJson } from "./dashboard-api";

export type ClusterListItem = {
  id: string;
  name: string;
  customer_id?: string;
  status?: string;
};

export function useSignedInRole(): { role: string | null; canWrite: boolean } {
  const [role, setRole] = useState<string | null>(null);
  useEffect(() => {
    let cancelled = false;
    void (async () => {
      const result = await loadDashboardJson<{ role?: string }>("/api/backend/api/v1/me", "identity");
      if (!cancelled && result.status === "ok" && typeof result.data.role === "string") {
        setRole(result.data.role);
      }
    })();
    return () => { cancelled = true; };
  }, []);
  return { role, canWrite: canWritePhase8(role) };
}

export function useClusterList(): {
  clusters: ClusterListItem[] | null;
  error: string;
  loading: boolean;
} {
  const [clusters, setClusters] = useState<ClusterListItem[] | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    let cancelled = false;
    void (async () => {
      const result = await loadDashboardJson<{ clusters?: ClusterListItem[] }>("/api/backend/api/v1/clusters", "clusters");
      if (cancelled) return;
      if (result.status !== "ok") {
        setError(result.message);
        setClusters([]);
        return;
      }
      setClusters(Array.isArray(result.data.clusters) ? result.data.clusters : []);
    })();
    return () => { cancelled = true; };
  }, []);
  return { clusters, error, loading: clusters === null };
}

// Guard a cluster-list payload entry before treating it as a
// selectable cluster (defense against malformed 200 bodies).
export function isClusterListItem(value: unknown): value is ClusterListItem {
  return (
    typeof value === "object" && value !== null && !Array.isArray(value) &&
    typeof (value as { id?: unknown }).id === "string" &&
    typeof (value as { name?: unknown }).name === "string"
  );
}
