"use client";

import { useCallback, useEffect, useState } from "react";
import {
  createReportSchedule,
  disableReportSchedule,
  fetchReport,
  fetchReports,
  fetchReportSchedules,
  generateReport,
  type ReportContentView,
  type ReportScheduleView,
  type ReportSummaryView,
  type ReportView,
} from "@/lib/dashboard-api";

// Reports workspace (Phase 8, Module 5): deterministic
// point-in-time snapshots assembled from Modules 1-4. Every
// section renders its real availability — "unavailable" and
// "no_data" are shown honestly, never as a pass. Generation and
// schedule writes are offered only to write-capable roles
// (provider_admin / provider_operator); the API enforces the
// same rule regardless of what the UI shows.

function availabilityBadge(availability: string) {
  if (availability === "available") return <span className="badge badge-green">Available</span>;
  if (availability === "no_data") return <span className="badge badge-blue">No data</span>;
  return <span className="badge badge-red">Unavailable</span>;
}

function fmtDate(value?: string | null): string {
  if (!value) return "—";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleString();
}

function sectionFindingsTable(kind: "drift" | "security", findings: unknown[]) {
  if (findings.length === 0) return null;
  return (
    <div className="table-wrap">
      <table className="data">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Status</th>
            <th>Resource</th>
            <th>{kind === "drift" ? "Message" : "Title"}</th>
          </tr>
        </thead>
        <tbody>
          {findings.map((raw, index) => {
            const finding = raw as Record<string, unknown>;
            const ns = typeof finding.resource_namespace === "string" && finding.resource_namespace ? `${finding.resource_namespace}/` : "";
            const label = `${String(finding.resource_kind ?? "")} ${ns}${String(finding.resource_name ?? "")}`.trim();
            return (
              <tr key={String(finding.id ?? index)}>
                <td>{String(finding.severity ?? "—")}</td>
                <td>{String(finding.status ?? "—")}</td>
                <td>{label || "—"}</td>
                <td>{String((kind === "drift" ? finding.message : finding.title) ?? "—")}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function ReportDetail({ report }: { report: ReportView }) {
  const content: ReportContentView = report.content;
  const exportBase = `/api/backend/api/v1/clusters/${encodeURIComponent(report.cluster_id)}/reports/${encodeURIComponent(report.id)}/export`;
  return (
    <section className="card" aria-label="Report detail">
      <h2>{report.title || "Cluster report"}</h2>
      <p className="muted">
        Generated {fmtDate(report.generated_at)} · content v{report.content_version}
        {report.source_stale ? (
          <> · <span className="badge badge-amber">Source snapshot stale (&gt;15m)</span></>
        ) : null}
      </p>
      <p className="muted">
        <a className="btn secondary small" href={`${exportBase}?format=html`} download>
          Download HTML (print to PDF)
        </a>{" "}
        <a className="btn secondary small" href={`${exportBase}?format=csv`} download>
          Download CSV
        </a>
      </p>

      <h3>Cluster health {availabilityBadge(content.health.availability)}</h3>
      {content.health.availability === "available" ? (
        <dl className="kv">
          <dt>Status</dt><dd>{content.health.status ?? "—"}{content.health.stale ? " (stale)" : ""}</dd>
          <dt>Collected</dt><dd>{fmtDate(content.health.as_of)}</dd>
          <dt>Collector</dt><dd>{content.health.collector_version ?? "—"}</dd>
          <dt>Schema</dt><dd>{content.health.schema_version ?? "—"}</dd>
          <dt>Security metadata</dt><dd>{content.health.security_capability ?? "unknown"}</dd>
        </dl>
      ) : (
        <p className="muted">{content.health.note ?? "No collector health snapshot is available for this report."}</p>
      )}

      <h3>Configuration drift {availabilityBadge(content.drift.availability)}</h3>
      <p className="muted">{content.drift.open} open of {content.drift.total} findings</p>
      {content.drift.note ? <p className="muted">{content.drift.note}</p> : null}
      {sectionFindingsTable("drift", content.drift.findings)}

      <h3>Upgrade readiness {availabilityBadge(content.upgrade.availability)}</h3>
      {content.upgrade.availability === "available" ? (
        <dl className="kv">
          <dt>Status</dt><dd>{content.upgrade.status ?? "—"}</dd>
          <dt>Current → target</dt><dd>{content.upgrade.current_version ?? "—"} → {content.upgrade.target_version ?? "—"}</dd>
          <dt>Dataset</dt><dd>{content.upgrade.dataset_version ?? "—"}</dd>
          <dt>Evaluated</dt><dd>{fmtDate(content.upgrade.as_of)}</dd>
        </dl>
      ) : (
        <p className="muted">{content.upgrade.note ?? "No upgrade assessment is available for this report."}</p>
      )}

      <h3>Security &amp; reliability {availabilityBadge(content.security.availability)}</h3>
      <p className="muted">{content.security.open} open of {content.security.total} findings</p>
      {content.security.note ? <p className="muted">{content.security.note}</p> : null}
      {sectionFindingsTable("security", content.security.findings)}

      <h3>Limitations</h3>
      <ul>
        {content.limitations.map((limitation) => (
          <li key={limitation}>{limitation}</li>
        ))}
      </ul>
    </section>
  );
}

export default function ReportsWorkspace({
  clusterId,
  canWrite,
}: {
  clusterId: string;
  canWrite: boolean;
}) {
  const [reports, setReports] = useState<ReportSummaryView[]>([]);
  const [schedules, setSchedules] = useState<ReportScheduleView[]>([]);
  const [selectedId, setSelectedId] = useState("");
  const [selected, setSelected] = useState<ReportView | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [actionError, setActionError] = useState("");
  const [busy, setBusy] = useState(false);
  const [title, setTitle] = useState("");
  const [idempotencyKey, setIdempotencyKey] = useState("");
  const [intervalHours, setIntervalHours] = useState("168");

  const reload = useCallback(async () => {
    setLoading(true);
    const [listResult, scheduleResult] = await Promise.all([
      fetchReports(clusterId),
      fetchReportSchedules(clusterId),
    ]);
    if (listResult.status === "ok") {
      setReports(listResult.data);
      setError("");
      if (listResult.data.length > 0 && !listResult.data.some((report) => report.id === selectedId)) {
        setSelectedId(listResult.data[0].id);
      }
    } else {
      setError(listResult.message);
    }
    if (scheduleResult.status === "ok") setSchedules(scheduleResult.data);
    setLoading(false);
  }, [clusterId, selectedId]);

  useEffect(() => {
    setSelectedId("");
    setSelected(null);
    void reload();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [clusterId]);

  useEffect(() => {
    if (!selectedId) {
      setSelected(null);
      return;
    }
    let cancelled = false;
    void (async () => {
      const result = await fetchReport(clusterId, selectedId);
      if (cancelled) return;
      if (result.status === "ok") {
        setSelected(result.data);
      } else {
        setActionError(result.message);
      }
    })();
    return () => { cancelled = true; };
  }, [clusterId, selectedId]);

  async function generate() {
    setBusy(true);
    setActionError("");
    const result = await generateReport(clusterId, {
      title: title.trim() || undefined,
      idempotency_key: idempotencyKey.trim() || undefined,
    });
    setBusy(false);
    if (result.ok) {
      setSelectedId(result.data.id);
      setSelected(result.data);
      await reload();
    } else {
      setActionError(
        result.httpStatus === 403
          ? "Your role cannot generate reports. Report generation requires provider admin or operator access."
          : result.message,
      );
    }
  }

  async function createSchedule() {
    const hours = Number.parseInt(intervalHours, 10);
    if (!Number.isFinite(hours) || hours < 1 || hours > 8760) {
      setActionError("Interval must be between 1 and 8760 hours.");
      return;
    }
    setBusy(true);
    setActionError("");
    const result = await createReportSchedule(clusterId, { interval_hours: hours });
    setBusy(false);
    if (result.ok) {
      await reload();
    } else {
      setActionError(result.message);
    }
  }

  async function disableSchedule(scheduleId: string) {
    setBusy(true);
    setActionError("");
    const result = await disableReportSchedule(clusterId, scheduleId);
    setBusy(false);
    if (result.ok) {
      await reload();
    } else {
      setActionError(result.message);
    }
  }

  return (
    <>
      {error ? <div className="alert alert-error" role="alert">{error}</div> : null}
      {actionError ? <div className="alert alert-error" role="alert">{actionError}</div> : null}

      <section className="card" aria-label="Generate report">
        <h2>Generate report</h2>
        {canWrite ? (
          <>
            <p className="muted">
              Builds a point-in-time snapshot from stored health, drift, upgrade and security data.
              Reports are immutable: generating again creates a new revision.
            </p>
            <div className="field">
              <label htmlFor="report-title">Title (optional)</label>
              <input
                id="report-title"
                className="input"
                value={title}
                onChange={(event) => setTitle(event.target.value)}
                maxLength={200}
                placeholder="e.g. Weekly customer review"
              />
            </div>
            <div className="field">
              <label htmlFor="report-key">Idempotency key (optional)</label>
              <input
                id="report-key"
                className="input"
                value={idempotencyKey}
                onChange={(event) => setIdempotencyKey(event.target.value)}
                maxLength={128}
                placeholder="Replays with the same key return the existing report"
              />
            </div>
            <button type="button" className="btn" onClick={() => void generate()} disabled={busy}>
              {busy ? "Working…" : "Generate report"}
            </button>
          </>
        ) : (
          <p className="muted">
            Your role is read-only for reports: you can browse and download reports for your
            tenant, but generation requires provider admin or operator access.
          </p>
        )}
      </section>

      <section className="card" aria-label="Report history">
        <h2>Report history</h2>
        {loading ? (
          <div aria-busy="true"><div className="skeleton" style={{ height: 120 }} /></div>
        ) : reports.length === 0 ? (
          <p className="muted">No reports have been generated for this cluster yet.</p>
        ) : (
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th>Generated</th>
                  <th>Title</th>
                  <th>Health</th>
                  <th>Drift open</th>
                  <th>Security open</th>
                  <th>Upgrade</th>
                  <th>Source</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {reports.map((report) => (
                  <tr key={report.id}>
                    <td>{fmtDate(report.generated_at)}</td>
                    <td>{report.title || "—"}</td>
                    <td>{report.health_status || "—"}</td>
                    <td>{report.drift_open}</td>
                    <td>{report.security_open}</td>
                    <td>{report.upgrade_status || "—"}</td>
                    <td>
                      {report.source_stale ? (
                        <span className="badge badge-amber">Stale</span>
                      ) : (
                        <span className="badge badge-green">Fresh</span>
                      )}
                    </td>
                    <td>
                      <button
                        type="button"
                        className="btn secondary small"
                        onClick={() => setSelectedId(report.id)}
                        aria-pressed={selectedId === report.id}
                      >
                        View
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {selected ? <ReportDetail report={selected} /> : null}

      <section className="card" aria-label="Report schedules">
        <h2>Report schedules</h2>
        <p className="muted">
          Scheduled reports are generated automatically by the API scheduler when enabled on the
          server; each run stores an immutable report, exactly like a manual generation.
        </p>
        {canWrite ? (
          <div className="field">
            <label htmlFor="schedule-interval">Interval (hours)</label>
            <input
              id="schedule-interval"
              className="input"
              type="number"
              min={1}
              max={8760}
              value={intervalHours}
              onChange={(event) => setIntervalHours(event.target.value)}
            />
            <button type="button" className="btn secondary small" onClick={() => void createSchedule()} disabled={busy}>
              Create schedule
            </button>
          </div>
        ) : null}
        {schedules.length === 0 ? (
          <p className="muted">No schedules are configured for this cluster.</p>
        ) : (
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th>Interval</th>
                  <th>Next run</th>
                  <th>State</th>
                  <th>Last report</th>
                  {canWrite ? <th /> : null}
                </tr>
              </thead>
              <tbody>
                {schedules.map((schedule) => (
                  <tr key={schedule.id}>
                    <td>Every {schedule.interval_hours}h</td>
                    <td>{fmtDate(schedule.next_run_at)}</td>
                    <td>
                      {schedule.enabled ? (
                        <span className="badge badge-green">Enabled</span>
                      ) : (
                        <span className="badge badge-gray">Disabled</span>
                      )}
                    </td>
                    <td>{schedule.last_report_id ? `${schedule.last_report_id.slice(0, 8)}…` : "—"}</td>
                    {canWrite ? (
                      <td>
                        {schedule.enabled ? (
                          <button
                            type="button"
                            className="btn secondary small"
                            onClick={() => void disableSchedule(schedule.id)}
                            disabled={busy}
                          >
                            Disable
                          </button>
                        ) : null}
                      </td>
                    ) : null}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
