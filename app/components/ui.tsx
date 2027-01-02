import type { ReactNode } from "react";
import type { EffectiveStatus } from "@/lib/dashboard-metrics";

export function formatDateTime(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
}

export function StatusBadge({ status }: { status: EffectiveStatus | string }) {
  const tone =
    status === "healthy" ? "badge-green" :
    status === "degraded" ? "badge-amber" :
    status === "unreachable" ? "badge-red" :
    status === "active" ? "badge-blue" :
    "badge-gray";
  const label =
    status === "healthy" ? "Healthy" :
    status === "degraded" ? "Degraded" :
    status === "unreachable" ? "Unreachable" :
    status === "active" ? "Active" :
    status === "enrolling" ? "Enrolling" :
    status === "archived" ? "Archived" :
    status === "unavailable" ? "Unavailable" :
    "Unknown";
  return <span className={`badge ${tone}`}><span className="dot" aria-hidden="true" />{label}</span>;
}

export function SeverityBadge({ severity }: { severity: string }) {
  const normalized = severity.toLowerCase();
  const tone =
    normalized === "critical" ? "badge-red" :
    normalized === "warning" || normalized === "high" ? "badge-amber" :
    normalized === "info" || normalized === "low" ? "badge-blue" :
    "badge-gray";
  return <span className={`badge ${tone}`}>{severity}</span>;
}

export function StaleBadge() {
  return <span className="badge badge-amber">Stale</span>;
}

export function ErrorAlert({ message }: { message: string }) {
  return (
    <div className="alert alert-error" role="alert">
      <p>{message}</p>
    </div>
  );
}

export function EmptyState({
  title,
  children,
  action,
}: {
  title: string;
  children?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <section className="card empty-state">
      <div className="empty-icon" aria-hidden="true">
        <svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <path d="M4 4h16v5H4zM4 10h16v5H4zM4 16h16v5H4z" />
        </svg>
      </div>
      <h2>{title}</h2>
      {children}
      {action ? <p>{action}</p> : null}
    </section>
  );
}

export function LoadingSkeleton({ lines = 3 }: { lines?: number }) {
  return (
    <div aria-busy="true" aria-label="Loading">
      {Array.from({ length: lines }, (_, i) => (
        <div key={i} className="skeleton skeleton-line" style={{ width: `${92 - i * 14}%` }} />
      ))}
    </div>
  );
}
