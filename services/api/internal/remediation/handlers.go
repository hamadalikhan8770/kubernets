package remediation

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hamadalikhan8770/kubernets/services/api/internal/auth"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/reports"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/tenanttx"
	"github.com/hamadalikhan8770/kubernets/services/collector/contract"
)

const maxRemediationRequestBytes = 64 * 1024

// NowFunc is injectable for tests. Production uses time.Now.
var NowFunc = time.Now

func now() time.Time { return NowFunc() }

// ---- request bodies ----

type createRequest struct {
	Title       *string    `json:"title"`
	Description *string    `json:"description"`
	Priority    *string    `json:"priority"`
	SourceType  *string    `json:"source_type"`
	SourceID    *string    `json:"source_id"`
	AssigneeID  *string    `json:"assignee_user_id"`
	DueAt       *time.Time `json:"due_at"`
}

type transitionRequest struct {
	ToStatus       *string `json:"to_status"`
	IdempotencyKey *string `json:"idempotency_key"`
}

type assignRequest struct {
	AssigneeUserID *string `json:"assignee_user_id"`
}

type commentRequest struct {
	Body *string `json:"body"`
}

type dueRequest struct {
	DueAt *time.Time `json:"due_at"`
}

// CreateHandler creates a manual or finding-linked item
// (write-any).
func CreateHandler(db *sql.DB) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := auth.ClaimsFromContext(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if db == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable")
			return
		}
		clusterID := r.PathValue("id")
		if !contract.IsUUID(clusterID) {
			writeError(w, http.StatusBadRequest, "invalid_cluster_id")
			return
		}
		var req createRequest
		if !decodeStrict(w, r, &req) {
			return
		}
		if req.Title == nil || req.Description == nil || req.Priority == nil {
			writeError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		in := CreateInput{
			Title:       *req.Title,
			Description: *req.Description,
			Priority:    *req.Priority,
			DueAt:       req.DueAt,
		}
		if req.SourceType != nil {
			in.SourceType = strings.TrimSpace(*req.SourceType)
		}
		if req.SourceID != nil {
			in.SourceID = strings.TrimSpace(*req.SourceID)
			if in.SourceID != "" && !contract.IsUUID(in.SourceID) {
				writeError(w, http.StatusBadRequest, "invalid_request")
				return
			}
		}
		if req.AssigneeID != nil {
			in.AssigneeID = strings.TrimSpace(*req.AssigneeID)
			if in.AssigneeID != "" && !contract.IsUUID(in.AssigneeID) {
				writeError(w, http.StatusBadRequest, "invalid_request")
				return
			}
		}
		if err := ValidateCreate(&in); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request")
			return
		}

		var created Item
		err := tenanttx.WithTx(r.Context(), db, claims, func(tx *sql.Tx) error {
			scope, err := reports.ClusterScope(tx, clusterID)
			if err != nil {
				return err
			}
			actor, err := reports.ActorFor(tx, claims.ProviderID, claims.Subject)
			if err != nil {
				return err
			}
			item, err := Create(tx, scope, actor, in, now())
			if err != nil {
				return err
			}
			created = item
			return nil
		})
		if err != nil {
			writeServiceError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, created)
	})
}

// ---- reads ----

type listFilters struct {
	Status       string
	Priority     string
	AssigneeID   string // "" = any, "unassigned", or uuid
	HasAssignee  bool
	Overdue      bool
	DueBefore    *time.Time
	Limit        int
	Now          time.Time
}

// parseFilters strictly validates the remediation list query.
// Unknown parameters are rejected so typos cannot silently
// widen a query.
func parseFilters(q url.Values, now time.Time) (listFilters, error) {
	f := listFilters{Limit: 100, Now: now}
	allowed := map[string]bool{
		"status": true, "priority": true, "assignee_user_id": true,
		"overdue": true, "due_before": true, "limit": true,
	}
	for key := range q {
		if !allowed[key] {
			return f, fmt.Errorf("%w: unknown filter %s", ErrInvalidInput, key)
		}
	}
	if v := strings.TrimSpace(q.Get("status")); v != "" {
		if !ValidStatus(v) {
			return f, fmt.Errorf("%w: status", ErrInvalidInput)
		}
		f.Status = v
	}
	if v := strings.TrimSpace(q.Get("priority")); v != "" {
		if !ValidPriority(v) {
			return f, fmt.Errorf("%w: priority", ErrInvalidInput)
		}
		f.Priority = v
	}
	if v := strings.TrimSpace(q.Get("assignee_user_id")); v != "" {
		if v != "unassigned" && !contract.IsUUID(v) {
			return f, fmt.Errorf("%w: assignee_user_id", ErrInvalidInput)
		}
		f.AssigneeID = v
		f.HasAssignee = true
	}
	if v := strings.TrimSpace(q.Get("overdue")); v != "" {
		parsed, err := strconv.ParseBool(v)
		if err != nil {
			return f, fmt.Errorf("%w: overdue", ErrInvalidInput)
		}
		f.Overdue = parsed
	}
	if v := strings.TrimSpace(q.Get("due_before")); v != "" {
		parsed, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return f, fmt.Errorf("%w: due_before", ErrInvalidInput)
		}
		f.DueBefore = &parsed
	}
	if v := strings.TrimSpace(q.Get("limit")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			return f, fmt.Errorf("%w: limit", ErrInvalidInput)
		}
		f.Limit = n
	}
	return f, nil
}

const itemColumns = `id::text, provider_id::text, customer_id::text, cluster_id::text,
	title, description, priority, status, source_type, source_id::text,
	created_by_user_id::text, assignee_user_id::text, due_at, created_at, resolved_at`

func scanItemRows(rows *sql.Rows) ([]Item, error) {
	items := []Item{}
	for rows.Next() {
		var item Item
		var sourceType, sourceID, createdBy, assignee sql.NullString
		var dueAtScanned, resolvedScanned sql.NullTime
		if err := rows.Scan(&item.ID, &item.ProviderID, &item.CustomerID,
			&item.ClusterID, &item.Title, &item.Description, &item.Priority,
			&item.Status, &sourceType, &sourceID, &createdBy,
			&assignee, &dueAtScanned, &item.CreatedAt, &resolvedScanned); err != nil {
			return nil, err
		}
		applyItemNulls(&item, sourceType, sourceID, createdBy, assignee, dueAtScanned, resolvedScanned)
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

// ListHandler returns filtered remediation items (reports.read).
func ListHandler(db *sql.DB) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := auth.ClaimsFromContext(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if db == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable")
			return
		}
		clusterID := r.PathValue("id")
		if !contract.IsUUID(clusterID) {
			writeError(w, http.StatusBadRequest, "invalid_cluster_id")
			return
		}
		filters, err := parseFilters(r.URL.Query(), now())
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_filter")
			return
		}

		var items []Item
		err = tenanttx.WithTxReadOnly(r.Context(), db, claims, func(tx *sql.Tx) error {
			if _, err := reports.ClusterScope(tx, clusterID); err != nil {
				return err
			}
			query := `SELECT ` + itemColumns + ` FROM remediation_items
			           WHERE cluster_id = $1`
			args := []any{clusterID}
			n := 2
			if filters.Status != "" {
				query += fmt.Sprintf(" AND status = $%d", n)
				args = append(args, filters.Status)
				n++
			}
			if filters.Priority != "" {
				query += fmt.Sprintf(" AND priority = $%d", n)
				args = append(args, filters.Priority)
				n++
			}
			if filters.HasAssignee {
				if filters.AssigneeID == "unassigned" {
					query += " AND assignee_user_id IS NULL"
				} else {
					query += fmt.Sprintf(" AND assignee_user_id = $%d", n)
					args = append(args, filters.AssigneeID)
					n++
				}
			}
			if filters.DueBefore != nil {
				query += fmt.Sprintf(" AND due_at IS NOT NULL AND due_at < $%d", n)
				args = append(args, *filters.DueBefore)
				n++
			}
			if filters.Overdue {
				query += fmt.Sprintf(` AND due_at IS NOT NULL AND due_at < $%d
				                        AND status IN ('open','acknowledged','in_progress','blocked')`, n)
				args = append(args, filters.Now)
				n++
			}
			query += fmt.Sprintf(" ORDER BY created_at DESC, id DESC LIMIT $%d", n)
			args = append(args, filters.Limit)

			rows, err := tx.QueryContext(r.Context(), query, args...)
			if err != nil {
				return err
			}
			defer rows.Close()
			items, err = scanItemRows(rows)
			return err
		})
		if err != nil {
			writeServiceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
	})
}

type detailResponse struct {
	Item   Item    `json:"item"`
	Events []Event `json:"events"`
}

// DetailHandler returns one item with its full event history.
func DetailHandler(db *sql.DB) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := auth.ClaimsFromContext(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if db == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable")
			return
		}
		clusterID, itemID, ok := clusterAndItemIDs(w, r)
		if !ok {
			return
		}
		var detail detailResponse
		err := tenanttx.WithTxReadOnly(r.Context(), db, claims, func(tx *sql.Tx) error {
			scope, err := reports.ClusterScope(tx, clusterID)
			if err != nil {
				return err
			}
			item, err := LoadItem(tx, itemID)
			if err != nil {
				return err
			}
			if item.ClusterID != scope.ClusterID {
				return ErrItemNotFound
			}
			events, err := LoadEvents(tx, itemID)
			if err != nil {
				return err
			}
			item.EventCount = len(events)
			detail = detailResponse{Item: item, Events: events}
			return nil
		})
		if err != nil {
			writeServiceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, detail)
	})
}

// AssigneesHandler lists assignable provider users (write-any).
func AssigneesHandler(db *sql.DB) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := auth.ClaimsFromContext(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if db == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable")
			return
		}
		clusterID := r.PathValue("id")
		if !contract.IsUUID(clusterID) {
			writeError(w, http.StatusBadRequest, "invalid_cluster_id")
			return
		}
		var assignees []Assignee
		err := tenanttx.WithTxReadOnly(r.Context(), db, claims, func(tx *sql.Tx) error {
			scope, err := reports.ClusterScope(tx, clusterID)
			if err != nil {
				return err
			}
			rows, err := tx.QueryContext(r.Context(),
				`SELECT id::text, email, display_name, role FROM users
				  WHERE provider_id = $1
				  ORDER BY email, id`, scope.ProviderID)
			if err != nil {
				return err
			}
			defer rows.Close()
			assignees = []Assignee{}
			for rows.Next() {
				var a Assignee
				if err := rows.Scan(&a.ID, &a.Email, &a.DisplayName, &a.Role); err != nil {
					return err
				}
				assignees = append(assignees, a)
			}
			return rows.Err()
		})
		if err != nil {
			writeServiceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"assignees": assignees})
	})
}

// ---- write actions ----

// TransitionHandler applies a lifecycle transition (write-any).
func TransitionHandler(db *sql.DB) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := auth.ClaimsFromContext(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if db == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable")
			return
		}
		clusterID, itemID, ok2 := clusterAndItemIDs(w, r)
		if !ok2 {
			return
		}
		var req transitionRequest
		if !decodeStrict(w, r, &req) {
			return
		}
		if req.ToStatus == nil || !ValidStatus(strings.TrimSpace(*req.ToStatus)) {
			writeError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		idemKey := ""
		if req.IdempotencyKey != nil {
			idemKey = strings.TrimSpace(*req.IdempotencyKey)
			if len(idemKey) > 128 {
				writeError(w, http.StatusBadRequest, "invalid_request")
				return
			}
		}
		toStatus := strings.TrimSpace(*req.ToStatus)

		var result TransitionResult
		err := tenanttx.WithTx(r.Context(), db, claims, func(tx *sql.Tx) error {
			scope, err := reports.ClusterScope(tx, clusterID)
			if err != nil {
				return err
			}
			actor, err := reports.ActorFor(tx, claims.ProviderID, claims.Subject)
			if err != nil {
				return err
			}
			res, err := Transition(tx, scope, actor, itemID, toStatus, idemKey, now())
			if err != nil {
				return err
			}
			result = res
			return nil
		})
		if err != nil {
			writeServiceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, result.Item)
	})
}

// AssignHandler sets or clears the assignee (write-any). A null
// or empty assignee_user_id clears the assignment.
func AssignHandler(db *sql.DB) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := auth.ClaimsFromContext(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if db == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable")
			return
		}
		clusterID, itemID, ok2 := clusterAndItemIDs(w, r)
		if !ok2 {
			return
		}
		var req assignRequest
		if !decodeStrict(w, r, &req) {
			return
		}
		userID := ""
		if req.AssigneeUserID != nil {
			userID = strings.TrimSpace(*req.AssigneeUserID)
			if userID != "" && !contract.IsUUID(userID) {
				writeError(w, http.StatusBadRequest, "invalid_request")
				return
			}
		}
		var updated Item
		err := tenanttx.WithTx(r.Context(), db, claims, func(tx *sql.Tx) error {
			scope, err := reports.ClusterScope(tx, clusterID)
			if err != nil {
				return err
			}
			actor, err := reports.ActorFor(tx, claims.ProviderID, claims.Subject)
			if err != nil {
				return err
			}
			item, err := Assign(tx, scope, actor, itemID, userID)
			if err != nil {
				return err
			}
			updated = item
			return nil
		})
		if err != nil {
			writeServiceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, updated)
	})
}

// CommentHandler appends a comment (write-any).
func CommentHandler(db *sql.DB) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := auth.ClaimsFromContext(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if db == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable")
			return
		}
		clusterID, itemID, ok2 := clusterAndItemIDs(w, r)
		if !ok2 {
			return
		}
		var req commentRequest
		if !decodeStrict(w, r, &req) {
			return
		}
		if req.Body == nil {
			writeError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		body, err := ValidateComment(*req.Body)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		var event Event
		err = tenanttx.WithTx(r.Context(), db, claims, func(tx *sql.Tx) error {
			scope, err := reports.ClusterScope(tx, clusterID)
			if err != nil {
				return err
			}
			actor, err := reports.ActorFor(tx, claims.ProviderID, claims.Subject)
			if err != nil {
				return err
			}
			ev, err := Comment(tx, scope, actor, itemID, body)
			if err != nil {
				return err
			}
			event = ev
			return nil
		})
		if err != nil {
			writeServiceError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, event)
	})
}

// DueHandler sets or clears the due date (write-any). A null
// due_at clears it.
func DueHandler(db *sql.DB) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := auth.ClaimsFromContext(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if db == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable")
			return
		}
		clusterID, itemID, ok2 := clusterAndItemIDs(w, r)
		if !ok2 {
			return
		}
		var req dueRequest
		if !decodeStrict(w, r, &req) {
			return
		}
		var updated Item
		err := tenanttx.WithTx(r.Context(), db, claims, func(tx *sql.Tx) error {
			scope, err := reports.ClusterScope(tx, clusterID)
			if err != nil {
				return err
			}
			actor, err := reports.ActorFor(tx, claims.ProviderID, claims.Subject)
			if err != nil {
				return err
			}
			item, err := SetDue(tx, scope, actor, itemID, req.DueAt)
			if err != nil {
				return err
			}
			updated = item
			return nil
		})
		if err != nil {
			writeServiceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, updated)
	})
}

// ---- helpers ----

func clusterAndItemIDs(w http.ResponseWriter, r *http.Request) (string, string, bool) {
	clusterID := r.PathValue("id")
	itemID := r.PathValue("itemId")
	if !contract.IsUUID(clusterID) || !contract.IsUUID(itemID) {
		writeError(w, http.StatusBadRequest, "invalid_id")
		return "", "", false
	}
	return clusterID, itemID, true
}

func decodeStrict(w http.ResponseWriter, r *http.Request, v any) bool {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRemediationRequestBytes+1))
	if err != nil || len(body) > maxRemediationRequestBytes {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return false
	}
	return true
}

func writeServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, reports.ErrClusterNotFound), errors.Is(err, ErrItemNotFound):
		writeError(w, http.StatusNotFound, "not_found")
	case errors.Is(err, ErrInvalidTransition):
		writeError(w, http.StatusConflict, "invalid_transition")
	case errors.Is(err, ErrInvalidSource):
		writeError(w, http.StatusBadRequest, "invalid_source")
	case errors.Is(err, ErrInvalidAssignee):
		writeError(w, http.StatusBadRequest, "invalid_assignee")
	case errors.Is(err, ErrInvalidInput):
		writeError(w, http.StatusBadRequest, "invalid_request")
	default:
		log.Printf("remediation: service error: %v", err)
		writeError(w, http.StatusServiceUnavailable, "service_unavailable")
	}
}

func writeError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
