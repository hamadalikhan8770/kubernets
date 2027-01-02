"use client";

import { useCallback, useEffect, useState } from "react";
import {
  assignRemediationItem,
  commentRemediationItem,
  createRemediationItem,
  fetchAssignees,
  fetchRemediationDetail,
  fetchRemediationItems,
  setRemediationDue,
  transitionRemediationItem,
  REMEDIATION_TRANSITIONS,
  type AssigneeView,
  type RemediationEventView,
  type RemediationFilters,
  type RemediationItemView,
  type RemediationStatus,
} from "@/lib/dashboard-api";

// Remediation workspace (Phase 8, Module 5): tracking only.
// Items record workflow state and history; nothing here modifies
// Kubernetes resources. Legal transitions offered in the UI
// mirror the server lifecycle map — the API is authoritative
// and rejects anything else. Write controls render only for
// provider_admin / provider_operator; customer_viewer sees the
// read-only list and history.

const STATUSES: RemediationStatus[] = [
  "open", "acknowledged", "in_progress", "blocked", "resolved", "dismissed",
];
const PRIORITIES = ["low", "medium", "high", "critical"];
const SOURCE_TYPES = [
  ["manual", "Manual item"],
  ["security_finding", "Security finding"],
  ["drift_finding", "Drift finding"],
  ["upgrade_assessment", "Upgrade assessment"],
] as const;

function statusBadge(status: string) {
  switch (status) {
    case "open": return <span className="badge badge-amber">Open</span>;
    case "acknowledged": return <span className="badge badge-blue">Acknowledged</span>;
    case "in_progress": return <span className="badge badge-blue">In progress</span>;
    case "blocked": return <span className="badge badge-red">Blocked</span>;
    case "resolved": return <span className="badge badge-green">Resolved</span>;
    default: return <span className="badge badge-gray">{status}</span>;
  }
}

function priorityBadge(priority: string) {
  if (priority === "critical" || priority === "high") return <span className="badge badge-red">{priority}</span>;
  if (priority === "medium") return <span className="badge badge-amber">{priority}</span>;
  return <span className="badge badge-gray">{priority}</span>;
}

function fmtDate(value?: string | null): string {
  if (!value) return "—";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleString();
}

function isOverdue(item: RemediationItemView): boolean {
  if (!item.due_at) return false;
  if (item.status === "resolved" || item.status === "dismissed") return false;
  return new Date(item.due_at).getTime() < Date.now();
}

function eventLabel(event: RemediationEventView): string {
  switch (event.event_type) {
    case "created": return "Created";
    case "status_changed":
      return `Status ${event.from_status ?? "?"} → ${event.to_status ?? "?"}`;
    case "assigned":
      return event.to_assignee_user_id ? "Assigned" : "Assignment cleared";
    case "due_changed":
      return event.note ? `Due date set to ${fmtDate(event.note)}` : "Due date cleared";
    case "commented": return "Comment";
    default: return event.event_type;
  }
}

export default function RemediationWorkspace({
  clusterId,
  canWrite,
}: {
  clusterId: string;
  canWrite: boolean;
}) {
  const [items, setItems] = useState<RemediationItemView[]>([]);
  const [assignees, setAssignees] = useState<AssigneeView[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [actionError, setActionError] = useState("");
  const [busy, setBusy] = useState(false);

  const [statusFilter, setStatusFilter] = useState("");
  const [priorityFilter, setPriorityFilter] = useState("");
  const [assigneeFilter, setAssigneeFilter] = useState("");
  const [overdueOnly, setOverdueOnly] = useState(false);

  const [selectedId, setSelectedId] = useState("");
  const [detail, setDetail] = useState<{ item: RemediationItemView; events: RemediationEventView[] } | null>(null);

  // Create form state.
  const [newTitle, setNewTitle] = useState("");
  const [newDescription, setNewDescription] = useState("");
  const [newPriority, setNewPriority] = useState("medium");
  const [newSourceType, setNewSourceType] = useState<string>("manual");
  const [newSourceId, setNewSourceId] = useState("");
  const [newAssignee, setNewAssignee] = useState("");
  const [newDue, setNewDue] = useState("");
  const [commentBody, setCommentBody] = useState("");

  const filters: RemediationFilters = {
    status: statusFilter || undefined,
    priority: priorityFilter || undefined,
    assigneeUserId: canWrite && assigneeFilter ? assigneeFilter : undefined,
    overdue: overdueOnly || undefined,
  };
  const filterKey = JSON.stringify(filters);

  const reload = useCallback(async () => {
    setLoading(true);
    const parsed = JSON.parse(filterKey) as RemediationFilters;
    const result = await fetchRemediationItems(clusterId, parsed);
    if (result.status === "ok") {
      setItems(result.data);
      setError("");
    } else {
      setError(result.message);
    }
    setLoading(false);
  }, [clusterId, filterKey]);

  useEffect(() => {
    setSelectedId("");
    setDetail(null);
    void reload();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [clusterId, filterKey]);

  useEffect(() => {
    if (!canWrite) return;
    let cancelled = false;
    void (async () => {
      const result = await fetchAssignees(clusterId);
      if (!cancelled && result.status === "ok") setAssignees(result.data);
    })();
    return () => { cancelled = true; };
  }, [clusterId, canWrite]);

  const reloadDetail = useCallback(async (itemId: string) => {
    const result = await fetchRemediationDetail(clusterId, itemId);
    if (result.status === "ok") {
      setDetail(result.data);
    } else {
      setActionError(result.message);
    }
  }, [clusterId]);

  useEffect(() => {
    if (!selectedId) {
      setDetail(null);
      return;
    }
    void reloadDetail(selectedId);
  }, [selectedId, reloadDetail]);

  async function runAction(action: () => Promise<{ ok: boolean; message?: string }>, after?: () => Promise<void>) {
    setBusy(true);
    setActionError("");
    const result = await action();
    setBusy(false);
    if (!result.ok) {
      setActionError(result.message ?? "The action failed. Reload and try again.");
      return;
    }
    if (after) await after();
    await reload();
    if (selectedId) await reloadDetail(selectedId);
  }

  function mutationMessage(result: { ok: boolean; message?: string; httpStatus?: number | null }): { ok: boolean; message?: string } {
    if (result.ok) return { ok: true };
    if (result.httpStatus === 403) {
      return { ok: false, message: "Your role cannot make this change. Remediation writes require provider admin or operator access." };
    }
    if (result.httpStatus === 409) {
      return { ok: false, message: "That transition is not allowed from the current status. Reload to see the current state." };
    }
    return { ok: false, message: result.message };
  }

  async function createItem() {
    const input: Parameters<typeof createRemediationItem>[1] = {
      title: newTitle.trim(),
      description: newDescription.trim(),
      priority: newPriority,
    };
    if (newSourceType !== "manual") {
      input.source_type = newSourceType;
      input.source_id = newSourceId.trim();
    }
    if (newAssignee) input.assignee_user_id = newAssignee;
    if (newDue) input.due_at = new Date(newDue).toISOString();
    await runAction(async () => mutationMessage(await createRemediationItem(clusterId, input)), async () => {
      setNewTitle("");
      setNewDescription("");
      setNewSourceId("");
      setNewAssignee("");
      setNewDue("");
    });
  }

  async function transition(toStatus: RemediationStatus) {
    if (!selectedId) return;
    const key = typeof crypto !== "undefined" && "randomUUID" in crypto
      ? crypto.randomUUID()
      : `ui-${Date.now()}`;
    await runAction(async () =>
      mutationMessage(await transitionRemediationItem(clusterId, selectedId, toStatus, key)));
  }

  async function assignSelected(userId: string) {
    if (!selectedId) return;
    await runAction(async () =>
      mutationMessage(await assignRemediationItem(clusterId, selectedId, userId || null)));
  }

  async function setDueSelected(value: string) {
    if (!selectedId) return;
    await runAction(async () =>
      mutationMessage(await setRemediationDue(clusterId, selectedId, value ? new Date(value).toISOString() : null)));
  }

  async function commentSelected() {
    if (!selectedId || !commentBody.trim()) return;
    await runAction(async () =>
      mutationMessage(await commentRemediationItem(clusterId, selectedId, commentBody.trim())), async () => {
        setCommentBody("");
      });
  }

  const currentItem = detail?.item ?? items.find((item) => item.id === selectedId) ?? null;
  const nextStatuses = currentItem ? REMEDIATION_TRANSITIONS[currentItem.status] ?? [] : [];

  return (
    <>
      {error ? <div className="alert alert-error" role="alert">{error}</div> : null}
      {actionError ? <div className="alert alert-error" role="alert">{actionError}</div> : null}

      <section className="card" aria-label="Remediation filters">
        <h2>Remediation items</h2>
        <p className="muted">
          Workflow tracking only: recording work here never modifies the cluster itself.
          Every change keeps a permanent history.
        </p>
        <div className="field">
          <label htmlFor="rem-status">Status</label>
          <select id="rem-status" className="input" value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)}>
            <option value="">Any status</option>
            {STATUSES.map((status) => <option key={status} value={status}>{status.replace("_", " ")}</option>)}
          </select>
        </div>
        <div className="field">
          <label htmlFor="rem-priority">Priority</label>
          <select id="rem-priority" className="input" value={priorityFilter} onChange={(event) => setPriorityFilter(event.target.value)}>
            <option value="">Any priority</option>
            {PRIORITIES.map((priority) => <option key={priority} value={priority}>{priority}</option>)}
          </select>
        </div>
        {canWrite ? (
          <div className="field">
            <label htmlFor="rem-assignee">Assignee</label>
            <select id="rem-assignee" className="input" value={assigneeFilter} onChange={(event) => setAssigneeFilter(event.target.value)}>
              <option value="">Anyone</option>
              <option value="unassigned">Unassigned</option>
              {assignees.map((assignee) => (
                <option key={assignee.id} value={assignee.id}>{assignee.email}</option>
              ))}
            </select>
          </div>
        ) : null}
        <label>
          <input type="checkbox" checked={overdueOnly} onChange={(event) => setOverdueOnly(event.target.checked)} />{" "}
          Overdue only
        </label>
      </section>

      <section className="card" aria-label="Remediation list">
        {loading ? (
          <div aria-busy="true"><div className="skeleton" style={{ height: 120 }} /></div>
        ) : items.length === 0 ? (
          <p className="muted">No remediation items match these filters for this cluster.</p>
        ) : (
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th>Title</th>
                  <th>Priority</th>
                  <th>Status</th>
                  <th>Source</th>
                  <th>Assignee</th>
                  <th>Due</th>
                  <th>Created</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {items.map((item) => (
                  <tr key={item.id}>
                    <td>{item.title}</td>
                    <td>{priorityBadge(item.priority)}</td>
                    <td>{statusBadge(item.status)}</td>
                    <td>{item.source_type ?? "manual"}</td>
                    <td>{assigneeLabel(item.assignee_user_id, assignees)}</td>
                    <td>
                      {fmtDate(item.due_at)}
                      {isOverdue(item) ? <span className="badge badge-red" style={{ marginLeft: "0.4rem" }}>Overdue</span> : null}
                    </td>
                    <td>{fmtDate(item.created_at)}</td>
                    <td>
                      <button
                        type="button"
                        className="btn secondary small"
                        onClick={() => setSelectedId(item.id)}
                        aria-pressed={selectedId === item.id}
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

      {currentItem ? (
        <section className="card" aria-label="Remediation detail">
          <h2>{currentItem.title}</h2>
          <p>{currentItem.description || <span className="muted">No description.</span>}</p>
          <dl className="kv">
            <dt>Status</dt><dd>{statusBadge(currentItem.status)}</dd>
            <dt>Priority</dt><dd>{priorityBadge(currentItem.priority)}</dd>
            <dt>Source</dt><dd>{currentItem.source_type ?? "manual"}{currentItem.source_id ? ` · ${currentItem.source_id}` : ""}</dd>
            <dt>Created</dt><dd>{fmtDate(currentItem.created_at)}</dd>
            <dt>Resolved</dt><dd>{fmtDate(currentItem.resolved_at)}</dd>
            <dt>Assignee</dt><dd>{assigneeLabel(currentItem.assignee_user_id, assignees)}</dd>
            <dt>Due</dt><dd>{fmtDate(currentItem.due_at)}{isOverdue(currentItem) ? " (overdue)" : ""}</dd>
          </dl>

          {canWrite ? (
            <>
              <h3>Workflow actions</h3>
              {nextStatuses.length > 0 ? (
                <p>
                  {nextStatuses.map((status) => (
                    <button
                      key={status}
                      type="button"
                      className="btn secondary small"
                      style={{ marginRight: "0.4rem" }}
                      onClick={() => void transition(status)}
                      disabled={busy}
                    >
                      {status === "open" ? "Reopen" : `Mark ${status.replace("_", " ")}`}
                    </button>
                  ))}
                </p>
              ) : (
                <p className="muted">This item is dismissed and cannot move further.</p>
              )}
              <div className="field">
                <label htmlFor="rem-assign">Assign to</label>
                <select
                  id="rem-assign"
                  className="input"
                  value={currentItem.assignee_user_id ?? ""}
                  onChange={(event) => void assignSelected(event.target.value)}
                  disabled={busy}
                >
                  <option value="">Unassigned</option>
                  {assignees.map((assignee) => (
                    <option key={assignee.id} value={assignee.id}>{assignee.email} ({assignee.role})</option>
                  ))}
                </select>
              </div>
              <div className="field">
                <label htmlFor="rem-due">Due date</label>
                <input
                  id="rem-due"
                  className="input"
                  type="datetime-local"
                  defaultValue={currentItem.due_at ? toLocalInput(currentItem.due_at) : ""}
                  key={currentItem.due_at ?? "none"}
                  onChange={(event) => void setDueSelected(event.target.value)}
                  disabled={busy}
                />
              </div>
              <div className="field">
                <label htmlFor="rem-comment">Add comment</label>
                <textarea
                  id="rem-comment"
                  className="input"
                  value={commentBody}
                  onChange={(event) => setCommentBody(event.target.value)}
                  maxLength={4000}
                  rows={3}
                />
                <button
                  type="button"
                  className="btn secondary small"
                  onClick={() => void commentSelected()}
                  disabled={busy || !commentBody.trim()}
                >
                  Post comment
                </button>
              </div>
            </>
          ) : (
            <p className="muted">
              Your role is read-only for remediation: you can follow progress and history,
              but changes require provider admin or operator access.
            </p>
          )}

          <h3>History</h3>
          {detail && detail.events.length > 0 ? (
            <div className="table-wrap">
              <table className="data">
                <thead>
                  <tr><th>When</th><th>Event</th><th>Detail</th></tr>
                </thead>
                <tbody>
                  {detail.events.map((event) => (
                    <tr key={event.id}>
                      <td>{fmtDate(event.created_at)}</td>
                      <td>{eventLabel(event)}</td>
                      <td>
                        {event.event_type === "commented"
                          ? event.note
                          : event.event_type === "assigned"
                            ? `${assigneeLabel(event.from_assignee_user_id, assignees)} → ${assigneeLabel(event.to_assignee_user_id, assignees)}`
                            : "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="muted">History will appear here once the item detail loads.</p>
          )}
        </section>
      ) : null}

      {canWrite ? (
        <section className="card" aria-label="Create remediation item">
          <h2>New remediation item</h2>
          <div className="field">
            <label htmlFor="new-title">Title</label>
            <input id="new-title" className="input" value={newTitle} onChange={(event) => setNewTitle(event.target.value)} maxLength={300} />
          </div>
          <div className="field">
            <label htmlFor="new-desc">Description</label>
            <textarea id="new-desc" className="input" value={newDescription} onChange={(event) => setNewDescription(event.target.value)} maxLength={4000} rows={3} />
          </div>
          <div className="field">
            <label htmlFor="new-priority">Priority</label>
            <select id="new-priority" className="input" value={newPriority} onChange={(event) => setNewPriority(event.target.value)}>
              {PRIORITIES.map((priority) => <option key={priority} value={priority}>{priority}</option>)}
            </select>
          </div>
          <div className="field">
            <label htmlFor="new-source">Source</label>
            <select id="new-source" className="input" value={newSourceType} onChange={(event) => setNewSourceType(event.target.value)}>
              {SOURCE_TYPES.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </select>
          </div>
          {newSourceType !== "manual" ? (
            <div className="field">
              <label htmlFor="new-source-id">Finding ID (UUID from the finding)</label>
              <input id="new-source-id" className="input" value={newSourceId} onChange={(event) => setNewSourceId(event.target.value)} placeholder="00000000-0000-0000-0000-000000000000" />
            </div>
          ) : null}
          <div className="field">
            <label htmlFor="new-assignee">Assignee (optional)</label>
            <select id="new-assignee" className="input" value={newAssignee} onChange={(event) => setNewAssignee(event.target.value)}>
              <option value="">Unassigned</option>
              {assignees.map((assignee) => (
                <option key={assignee.id} value={assignee.id}>{assignee.email} ({assignee.role})</option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="new-due">Due date (optional)</label>
            <input id="new-due" className="input" type="datetime-local" value={newDue} onChange={(event) => setNewDue(event.target.value)} />
          </div>
          <button
            type="button"
            className="btn"
            onClick={() => void createItem()}
            disabled={busy || !newTitle.trim()}
          >
            {busy ? "Working…" : "Create item"}
          </button>
        </section>
      ) : null}
    </>
  );
}

function assigneeLabel(userId: string | null | undefined, assignees: AssigneeView[]): string {
  if (!userId) return "Unassigned";
  const found = assignees.find((assignee) => assignee.id === userId);
  return found ? found.email : `${userId.slice(0, 8)}…`;
}

function toLocalInput(iso: string): string {
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${parsed.getFullYear()}-${pad(parsed.getMonth() + 1)}-${pad(parsed.getDate())}T${pad(parsed.getHours())}:${pad(parsed.getMinutes())}`;
}
