// Package remediation implements Phase 8 Module 5 remediation
// tracking: create tasks from findings or manually, drive a
// documented lifecycle (open → acknowledged/in-progress →
// blocked/resolved, plus reopen and dismiss), assign owners,
// set due dates, comment, and preserve an append-only event
// history with audit attribution.
//
// Tracking only: this package never modifies Kubernetes
// resources, never runs kubectl, and never claims remediation
// happened on a cluster. Resolved states record workflow
// completion by a person, nothing more.
package remediation

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hamadalikhan8770/kubernets/services/api/internal/reports"
)

// Lifecycle states.
const (
	StatusOpen         = "open"
	StatusAcknowledged = "acknowledged"
	StatusInProgress   = "in_progress"
	StatusBlocked      = "blocked"
	StatusResolved     = "resolved"
	StatusDismissed    = "dismissed"
)

// allowedTransitions is the single server-enforced lifecycle
// map. dismissed is terminal. resolved → open reopens and
// clears resolved_at while retaining the full event history.
var allowedTransitions = map[string]map[string]bool{
	StatusOpen:         {StatusAcknowledged: true, StatusInProgress: true, StatusDismissed: true},
	StatusAcknowledged: {StatusInProgress: true, StatusBlocked: true, StatusDismissed: true},
	StatusInProgress:   {StatusBlocked: true, StatusResolved: true},
	StatusBlocked:      {StatusInProgress: true, StatusDismissed: true},
	StatusResolved:     {StatusOpen: true},
	StatusDismissed:    {},
}

// CanTransition reports whether from → to is a legal move.
func CanTransition(from, to string) bool {
	next, ok := allowedTransitions[from]
	return ok && next[to]
}

// ValidStatus reports whether a status is in the lifecycle set.
func ValidStatus(status string) bool {
	_, ok := allowedTransitions[status]
	return ok
}

// ValidPriority reports whether a priority is in the allowed set.
func ValidPriority(priority string) bool {
	switch priority {
	case "low", "medium", "high", "critical":
		return true
	}
	return false
}

// Source types for finding-linked items.
const (
	SourceManual            = "manual"
	SourceSecurityFinding   = "security_finding"
	SourceDriftFinding      = "drift_finding"
	SourceUpgradeAssessment = "upgrade_assessment"
)

// MaxCommentLength bounds comment bodies.
const MaxCommentLength = 4000

// MaxTitleLength bounds item titles.
const MaxTitleLength = 300

var (
	// ErrItemNotFound is returned when the item is outside the
	// caller's tenant scope.
	ErrItemNotFound = errors.New("remediation item not found")
	// ErrInvalidTransition rejects illegal lifecycle moves.
	ErrInvalidTransition = errors.New("invalid status transition")
	// ErrInvalidInput marks client validation failures.
	ErrInvalidInput = errors.New("invalid input")
	// ErrInvalidSource marks a finding reference that does not
	// exist in the same cluster+tenant.
	ErrInvalidSource = errors.New("invalid source reference")
	// ErrInvalidAssignee marks an assignee outside the provider.
	ErrInvalidAssignee = errors.New("invalid assignee")
)

// Item is one remediation_items row with lifecycle columns.
type Item struct {
	ID          string     `json:"id"`
	ProviderID  string     `json:"provider_id"`
	CustomerID  string     `json:"customer_id"`
	ClusterID   string     `json:"cluster_id"`
	Title       string     `json:"title"`
	Description string     `json:"description"`
	Priority    string     `json:"priority"`
	Status      string     `json:"status"`
	SourceType  *string    `json:"source_type,omitempty"`
	SourceID    *string    `json:"source_id,omitempty"`
	CreatedBy   *string    `json:"created_by_user_id,omitempty"`
	Assignee    *string    `json:"assignee_user_id,omitempty"`
	DueAt       *time.Time `json:"due_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	ResolvedAt  *time.Time `json:"resolved_at,omitempty"`
	EventCount  int        `json:"event_count"`
}

// Event is one append-only remediation_events row.
type Event struct {
	ID           string    `json:"id"`
	EventType    string    `json:"event_type"`
	ActorUserID  *string   `json:"actor_user_id,omitempty"`
	FromStatus   *string   `json:"from_status,omitempty"`
	ToStatus     *string   `json:"to_status,omitempty"`
	FromAssignee *string   `json:"from_assignee_user_id,omitempty"`
	ToAssignee   *string   `json:"to_assignee_user_id,omitempty"`
	Note         string    `json:"note"`
	CreatedAt    time.Time `json:"created_at"`
}

// Assignee is a provider user an item can be assigned to.
type Assignee struct {
	ID          string `json:"id"`
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	Role        string `json:"role"`
}

// CreateInput is validated creation input.
type CreateInput struct {
	Title       string
	Description string
	Priority    string
	SourceType  string
	SourceID    string
	AssigneeID  string
	DueAt       *time.Time
}

// ValidateCreate trims and bounds free-text fields.
func ValidateCreate(in *CreateInput) error {
	in.Title = strings.TrimSpace(in.Title)
	in.Description = strings.TrimSpace(in.Description)
	if in.Title == "" || len(in.Title) > MaxTitleLength {
		return fmt.Errorf("%w: title", ErrInvalidInput)
	}
	if len(in.Description) > 4000 {
		return fmt.Errorf("%w: description too long", ErrInvalidInput)
	}
	if !ValidPriority(in.Priority) {
		return fmt.Errorf("%w: priority", ErrInvalidInput)
	}
	if in.SourceType == "" {
		in.SourceType = SourceManual
	}
	switch in.SourceType {
	case SourceManual:
		if in.SourceID != "" {
			return fmt.Errorf("%w: manual items carry no source_id", ErrInvalidInput)
		}
	case SourceSecurityFinding, SourceDriftFinding, SourceUpgradeAssessment:
		if in.SourceID == "" {
			return fmt.Errorf("%w: source_id required", ErrInvalidInput)
		}
	default:
		return fmt.Errorf("%w: source_type", ErrInvalidInput)
	}
	return nil
}

// ValidateComment trims and bounds a comment body.
func ValidateComment(body string) (string, error) {
	body = strings.TrimSpace(body)
	if body == "" || len(body) > MaxCommentLength {
		return "", fmt.Errorf("%w: comment", ErrInvalidInput)
	}
	return body, nil
}

// LoadItem fetches one item inside tx (RLS-scoped).
func LoadItem(tx *sql.Tx, itemID string) (Item, error) {
	var item Item
	var sourceType, sourceID, createdBy, assignee sql.NullString
	var dueAtScanned, resolvedScanned sql.NullTime
	err := tx.QueryRow(
		`SELECT id::text, provider_id::text, customer_id::text, cluster_id::text,
		        title, description, priority, status,
		        source_type, source_id::text,
		        created_by_user_id::text, assignee_user_id::text, due_at,
		        created_at, resolved_at
		   FROM remediation_items WHERE id = $1`, itemID,
	).Scan(&item.ID, &item.ProviderID, &item.CustomerID, &item.ClusterID,
		&item.Title, &item.Description, &item.Priority, &item.Status,
		&sourceType, &sourceID, &createdBy, &assignee,
		&dueAtScanned, &item.CreatedAt, &resolvedScanned)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Item{}, ErrItemNotFound
		}
		return Item{}, fmt.Errorf("load remediation item: %w", err)
	}
	applyItemNulls(&item, sourceType, sourceID, createdBy, assignee, dueAtScanned, resolvedScanned)
	return item, nil
}

// applyItemNulls copies scanned nullable columns into the item's
// pointer fields. Scanning directly into **string/**time.Time is
// not portable across drivers, so handlers scan Null* locals
// (the established modules package pattern).
func applyItemNulls(item *Item, sourceType, sourceID, createdBy, assignee sql.NullString, dueAt, resolvedAt sql.NullTime) {
	if sourceType.Valid {
		item.SourceType = &sourceType.String
	}
	if sourceID.Valid {
		item.SourceID = &sourceID.String
	}
	if createdBy.Valid {
		item.CreatedBy = &createdBy.String
	}
	if assignee.Valid {
		item.Assignee = &assignee.String
	}
	if dueAt.Valid {
		item.DueAt = &dueAt.Time
	}
	if resolvedAt.Valid {
		item.ResolvedAt = &resolvedAt.Time
	}
}

func writeEvent(tx *sql.Tx, scope reports.Scope, itemID string, actor reports.Actor,
	eventType string, fromStatus, toStatus, fromAssignee, toAssignee *string, note string) error {
	var actorID any
	if actor.UserID != "" {
		actorID = actor.UserID
	}
	_, err := tx.Exec(
		`INSERT INTO remediation_events (provider_id, customer_id, cluster_id,
		                                 remediation_id, actor_user_id, event_type,
		                                 from_status, to_status,
		                                 from_assignee_id, to_assignee_id, note)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		scope.ProviderID, scope.CustomerID, scope.ClusterID, itemID, actorID,
		eventType, fromStatus, toStatus, fromAssignee, toAssignee, note)
	if err != nil {
		return fmt.Errorf("write remediation event: %w", err)
	}
	return nil
}

// Create inserts a manual or finding-linked item plus its
// created event and audit row inside tx.
//
// Source validation: non-manual source_id must exist in the
// SAME cluster (hence same tenant via RLS + explicit cluster
// predicate); otherwise ErrInvalidSource. Assignee must exist
// as a user of the same provider (query is RLS-scoped: a
// customer-scoped caller only sees its own tenant's users, so
// cross-tenant assignees are impossible to reference).
func Create(tx *sql.Tx, scope reports.Scope, actor reports.Actor, in CreateInput, now time.Time) (Item, error) {
	if in.SourceType != SourceManual && in.SourceType != "" {
		table := map[string]string{
			SourceSecurityFinding:   "security_findings",
			SourceDriftFinding:      "configuration_drift",
			SourceUpgradeAssessment: "upgrade_readiness",
		}[in.SourceType]
		var exists bool
		err := tx.QueryRow(
			fmt.Sprintf(`SELECT EXISTS (SELECT 1 FROM %s WHERE id = $1 AND cluster_id = $2)`, table),
			in.SourceID, scope.ClusterID).Scan(&exists)
		if err != nil {
			return Item{}, fmt.Errorf("validate source reference: %w", err)
		}
		if !exists {
			return Item{}, ErrInvalidSource
		}
	}
	if in.AssigneeID != "" {
		if err := validateAssignee(tx, scope, in.AssigneeID); err != nil {
			return Item{}, err
		}
	}

	var sourceType, sourceID, assignee any
	if in.SourceType != SourceManual {
		sourceType = in.SourceType
		sourceID = in.SourceID
	}
	if in.AssigneeID != "" {
		assignee = in.AssigneeID
	}
	var createdBy any
	if actor.UserID != "" {
		createdBy = actor.UserID
	}

	var item Item
	var sourceTypeScanned, sourceIDScanned, createdByScanned, assigneeScanned sql.NullString
	var insertDueScanned, insertResolvedScanned sql.NullTime
	err := tx.QueryRow(
		`INSERT INTO remediation_items (provider_id, customer_id, cluster_id,
		                                title, description, priority,
		                                source_type, source_id,
		                                created_by_user_id, assignee_user_id, due_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		 RETURNING id::text, provider_id::text, customer_id::text, cluster_id::text,
		           title, description, priority, status, source_type, source_id::text,
		           created_by_user_id::text, assignee_user_id::text, due_at,
		           created_at, resolved_at`,
		scope.ProviderID, scope.CustomerID, scope.ClusterID, in.Title,
		in.Description, in.Priority, sourceType, sourceID, createdBy, assignee, in.DueAt,
	).Scan(&item.ID, &item.ProviderID, &item.CustomerID, &item.ClusterID,
		&item.Title, &item.Description, &item.Priority, &item.Status,
		&sourceTypeScanned, &sourceIDScanned, &createdByScanned, &assigneeScanned,
		&insertDueScanned, &item.CreatedAt, &insertResolvedScanned)
	if err != nil {
		return Item{}, fmt.Errorf("create remediation item: %w", err)
	}
	applyItemNulls(&item, sourceTypeScanned, sourceIDScanned, createdByScanned, assigneeScanned, insertDueScanned, insertResolvedScanned)
	if err := writeEvent(tx, scope, item.ID, actor, "created",
		nil, &item.Status, nil, item.Assignee, ""); err != nil {
		return Item{}, err
	}
	if err := reports.WriteAudit(tx, scope, actor, "remediation.created",
		"remediation_item", item.ID, map[string]any{
			"cluster_id":  scope.ClusterID,
			"source_type": in.SourceType,
			"priority":    in.Priority,
		}); err != nil {
		return Item{}, err
	}
	item.EventCount = 1
	return item, nil
}

func validateAssignee(tx *sql.Tx, scope reports.Scope, userID string) error {
	var exists bool
	err := tx.QueryRow(
		`SELECT EXISTS (SELECT 1 FROM users
		                  WHERE id = $1 AND provider_id = $2)`,
		userID, scope.ProviderID).Scan(&exists)
	if err != nil {
		return fmt.Errorf("validate assignee: %w", err)
	}
	if !exists {
		return ErrInvalidAssignee
	}
	return nil
}

// TransitionResult reports the outcome of a transition attempt.
type TransitionResult struct {
	Item    Item
	Changed bool // false when the request was an idempotent replay
}

// Transition moves itemID to the requested status inside tx.
//
// Idempotency: a request with an idempotency_key matching the
// most recent status_changed event for this item and target
// status returns current state with Changed=false and writes
// nothing. A same-status request without a matching key is
// also a no-op success (Changed=false) — re-applying the
// current state is harmless and keeps retries safe. Any other
// illegal move returns ErrInvalidTransition.
func Transition(tx *sql.Tx, scope reports.Scope, actor reports.Actor, itemID, toStatus, idempotencyKey string, now time.Time) (TransitionResult, error) {
	item, err := LoadItem(tx, itemID)
	if err != nil {
		return TransitionResult{}, err
	}
	if item.ClusterID != scope.ClusterID {
		return TransitionResult{}, ErrItemNotFound
	}
	if !ValidStatus(toStatus) {
		return TransitionResult{}, fmt.Errorf("%w: unknown status", ErrInvalidInput)
	}
	if toStatus == item.Status {
		// Idempotent no-op (covers matching-key replays and
		// plain retries of the current state).
		return TransitionResult{Item: item, Changed: false}, nil
	}
	if idempotencyKey != "" {
		var lastTo sql.NullString
		err := tx.QueryRow(
			`SELECT to_status FROM remediation_events
			  WHERE remediation_id = $1 AND event_type = 'status_changed'
			  ORDER BY created_at DESC, id DESC LIMIT 1`, itemID).Scan(&lastTo)
		if err == nil && lastTo.Valid && lastTo.String == toStatus {
			return TransitionResult{Item: item, Changed: false}, nil
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return TransitionResult{}, fmt.Errorf("check transition replay: %w", err)
		}
	}
	if !CanTransition(item.Status, toStatus) {
		return TransitionResult{}, fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, item.Status, toStatus)
	}

	from := item.Status
	switch toStatus {
	case StatusResolved:
		_, err = tx.Exec(
			`UPDATE remediation_items SET status = $1, resolved_at = $2 WHERE id = $3`,
			toStatus, now, itemID)
	case StatusOpen: // reopen from resolved
		_, err = tx.Exec(
			`UPDATE remediation_items SET status = $1, resolved_at = NULL WHERE id = $2`,
			toStatus, itemID)
	default:
		_, err = tx.Exec(
			`UPDATE remediation_items SET status = $1 WHERE id = $2`,
			toStatus, itemID)
	}
	if err != nil {
		return TransitionResult{}, fmt.Errorf("apply transition: %w", err)
	}
	note := ""
	if idempotencyKey != "" {
		raw, _ := json.Marshal(map[string]string{"idempotency_key": idempotencyKey})
		note = string(raw)
	}
	if err := writeEvent(tx, scope, itemID, actor, "status_changed",
		&from, &toStatus, nil, nil, note); err != nil {
		return TransitionResult{}, err
	}
	if err := reports.WriteAudit(tx, scope, actor, "remediation.status_changed",
		"remediation_item", itemID, map[string]any{
			"cluster_id":  scope.ClusterID,
			"from_status": from,
			"to_status":   toStatus,
		}); err != nil {
		return TransitionResult{}, err
	}
	if toStatus == StatusResolved || toStatus == StatusOpen {
		if err := reports.EnqueueOutbox(tx, scope, "remediation.status_changed",
			"remediation_item", itemID,
			"remediation.status_changed:"+itemID+":"+toStatus+":"+now.UTC().Format(time.RFC3339),
			map[string]any{
				"remediation_id": itemID,
				"cluster_id":     scope.ClusterID,
				"from_status":    from,
				"to_status":      toStatus,
			}); err != nil {
			return TransitionResult{}, err
		}
	}
	updated, err := LoadItem(tx, itemID)
	if err != nil {
		return TransitionResult{}, err
	}
	return TransitionResult{Item: updated, Changed: true}, nil
}

// Assign sets (or clears, when userID is empty) the assignee.
// Clearing requires write access at the handler layer like any
// other mutation. Records an assigned event + audit row.
func Assign(tx *sql.Tx, scope reports.Scope, actor reports.Actor, itemID, userID string) (Item, error) {
	item, err := LoadItem(tx, itemID)
	if err != nil {
		return Item{}, err
	}
	if item.ClusterID != scope.ClusterID {
		return Item{}, ErrItemNotFound
	}
	if userID != "" {
		if err := validateAssignee(tx, scope, userID); err != nil {
			return Item{}, err
		}
	}
	var assignee any
	var toPtr *string
	if userID != "" {
		assignee = userID
		toPtr = &userID
	}
	if _, err := tx.Exec(
		`UPDATE remediation_items SET assignee_user_id = $1 WHERE id = $2`,
		assignee, itemID); err != nil {
		return Item{}, fmt.Errorf("assign remediation item: %w", err)
	}
	if err := writeEvent(tx, scope, itemID, actor, "assigned",
		nil, nil, item.Assignee, toPtr, ""); err != nil {
		return Item{}, err
	}
	if err := reports.WriteAudit(tx, scope, actor, "remediation.assigned",
		"remediation_item", itemID, map[string]any{
			"cluster_id":       scope.ClusterID,
			"from_assignee_id": item.Assignee,
			"to_assignee_id":   toPtr,
		}); err != nil {
		return Item{}, err
	}
	return LoadItem(tx, itemID)
}

// Comment appends a comment event + audit row inside tx.
// Comments on terminal (dismissed) items are rejected; comments
// on resolved items are allowed (post-resolution notes).
func Comment(tx *sql.Tx, scope reports.Scope, actor reports.Actor, itemID, body string) (Event, error) {
	item, err := LoadItem(tx, itemID)
	if err != nil {
		return Event{}, err
	}
	if item.ClusterID != scope.ClusterID {
		return Event{}, ErrItemNotFound
	}
	if item.Status == StatusDismissed {
		return Event{}, fmt.Errorf("%w: item is dismissed", ErrInvalidTransition)
	}
	if err := writeEvent(tx, scope, itemID, actor, "commented",
		nil, nil, nil, nil, body); err != nil {
		return Event{}, err
	}
	if err := reports.WriteAudit(tx, scope, actor, "remediation.commented",
		"remediation_item", itemID, map[string]any{
			"cluster_id":  scope.ClusterID,
			"body_length": len(body),
		}); err != nil {
		return Event{}, err
	}
	var ev Event
	ev.EventType = "commented"
	ev.Note = body
	if actor.UserID != "" {
		ev.ActorUserID = &actor.UserID
	}
	return ev, nil
}

// SetDue updates the due date (nil clears) with event + audit.
func SetDue(tx *sql.Tx, scope reports.Scope, actor reports.Actor, itemID string, due *time.Time) (Item, error) {
	item, err := LoadItem(tx, itemID)
	if err != nil {
		return Item{}, err
	}
	if item.ClusterID != scope.ClusterID {
		return Item{}, ErrItemNotFound
	}
	if _, err := tx.Exec(
		`UPDATE remediation_items SET due_at = $1 WHERE id = $2`, due, itemID); err != nil {
		return Item{}, fmt.Errorf("set due date: %w", err)
	}
	note := ""
	if due != nil {
		note = due.UTC().Format(time.RFC3339)
	}
	if err := writeEvent(tx, scope, itemID, actor, "due_changed",
		nil, nil, nil, nil, note); err != nil {
		return Item{}, err
	}
	if err := reports.WriteAudit(tx, scope, actor, "remediation.due_changed",
		"remediation_item", itemID, map[string]any{
			"cluster_id": scope.ClusterID,
			"due_at":     note,
		}); err != nil {
		return Item{}, err
	}
	return LoadItem(tx, itemID)
}

// LoadEvents returns the append-only history for an item.
func LoadEvents(tx *sql.Tx, itemID string) ([]Event, error) {
	rows, err := tx.Query(
		`SELECT id::text, event_type, actor_user_id::text, from_status,
		        to_status, from_assignee_id::text, to_assignee_id::text,
		        note, created_at
		   FROM remediation_events
		  WHERE remediation_id = $1
		  ORDER BY created_at ASC, id ASC`, itemID)
	if err != nil {
		return nil, fmt.Errorf("load remediation events: %w", err)
	}
	defer rows.Close()
	events := []Event{}
	for rows.Next() {
		var ev Event
		var actorID, fromStatus, toStatus, fromAssignee, toAssignee sql.NullString
		if err := rows.Scan(&ev.ID, &ev.EventType, &actorID,
			&fromStatus, &toStatus, &fromAssignee, &toAssignee,
			&ev.Note, &ev.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan remediation event: %w", err)
		}
		if actorID.Valid {
			ev.ActorUserID = &actorID.String
		}
		if fromStatus.Valid {
			ev.FromStatus = &fromStatus.String
		}
		if toStatus.Valid {
			ev.ToStatus = &toStatus.String
		}
		if fromAssignee.Valid {
			ev.FromAssignee = &fromAssignee.String
		}
		if toAssignee.Valid {
			ev.ToAssignee = &toAssignee.String
		}
		events = append(events, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("load remediation events: %w", err)
	}
	return events, nil
}
