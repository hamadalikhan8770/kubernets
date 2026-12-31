package tenanttx

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/hamadalikhan8770/kubernets/services/api/internal/auth"
)

// --------------------------------------------------------------------
// Fake database/sql driver: records every statement so unit tests can
// assert the exact transaction-local setup WithTx issues, without a
// real PostgreSQL. Real isolation behaviour is proven separately by
// tenanttx_integration_test.go against PostgreSQL 16.
// --------------------------------------------------------------------

type fakeEvent struct {
	kind   string
	connID int64
	sql    string
	args   []string
}

type fakeRecorder struct {
	mu sync.Mutex

	events []fakeEvent

	beginErr             error
	commitErr            error
	execErr              error
	execFailSub          string
	membershipFound      bool
	membershipProviderID string
	membershipCustomerID *string
	membershipRole       string
	identitySessionUser  string
	identityCurrentUser  string
	identitySuper        bool
	identityBypassRLS    bool
	identityMissing      bool
	identityErr          error
	tripwireProvider     *string
	tripwireCustomer     *string
	tripwireMissing      bool
	tripwireErr          error
	liveProvider         string
	liveCustomer         string
	beginReadOnly        bool
}

var fakeRec = &fakeRecorder{}

func (r *fakeRecorder) record(kind string, connID int64, query string, args []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, fakeEvent{kind: kind, connID: connID, sql: query, args: args})
}

func (r *fakeRecorder) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = nil
	r.beginErr = nil
	r.commitErr = nil
	r.execErr = nil
	r.execFailSub = ""
	r.membershipFound = false
	r.membershipProviderID = ""
	r.membershipCustomerID = nil
	r.membershipRole = ""
	r.identitySessionUser = ""
	r.identityCurrentUser = ""
	r.identitySuper = false
	r.identityBypassRLS = false
	r.identityMissing = false
	r.identityErr = nil
	r.tripwireProvider = nil
	r.tripwireCustomer = nil
	r.tripwireMissing = false
	r.tripwireErr = nil
	r.liveProvider = ""
	r.liveCustomer = ""
	r.beginReadOnly = false
}

func (r *fakeRecorder) snapshot() []fakeEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]fakeEvent, len(r.events))
	copy(out, r.events)
	return out
}

func (r *fakeRecorder) count(kind string) int {
	n := 0
	for _, e := range r.snapshot() {
		if e.kind == kind {
			n++
		}
	}
	return n
}

type fakeDriver struct{}

var fakeConnSeq atomic.Int64

func (fakeDriver) Open(name string) (driver.Conn, error) {
	return &fakeConn{id: fakeConnSeq.Add(1)}, nil
}

func init() {
	sql.Register("tenanttx_fake", fakeDriver{})
}

type fakeConn struct {
	id int64
}

func (c *fakeConn) Prepare(query string) (driver.Stmt, error) {
	return &fakeStmt{conn: c, query: query}, nil
}

func (c *fakeConn) Close() error { return nil }

func (c *fakeConn) Begin() (driver.Tx, error) {
	fakeRec.record("begin", c.id, "", nil)
	if fakeRec.beginErr != nil {
		return nil, fakeRec.beginErr
	}
	return &fakeTx{conn: c}, nil
}

func (c *fakeConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	fakeRec.record("begin", c.id, "", nil)
	fakeRec.mu.Lock()
	fakeRec.beginReadOnly = opts.ReadOnly
	fakeRec.mu.Unlock()
	if fakeRec.beginErr != nil {
		return nil, fakeRec.beginErr
	}
	return &fakeTx{conn: c}, nil
}

type fakeTx struct {
	conn *fakeConn
}

func (t *fakeTx) Commit() error {
	fakeRec.record("commit", t.conn.id, "", nil)
	return fakeRec.commitErr
}

func (t *fakeTx) Rollback() error {
	fakeRec.record("rollback", t.conn.id, "", nil)
	return nil
}

type fakeStmt struct {
	conn  *fakeConn
	query string
}

func (s *fakeStmt) Close() error { return nil }

func (s *fakeStmt) NumInput() int { return -1 }

func (s *fakeStmt) Exec(args []driver.Value) (driver.Result, error) {
	vals := argStrings(args)
	fakeRec.record("exec", s.conn.id, s.query, vals)
	// Track live GUC values from set_config statements so the
	// tripwire query reports what the session currently holds,
	// including work-function tampering (KUB-47 tests).
	if len(vals) > 0 && strings.Contains(s.query, "set_config('app.provider_id'") {
		fakeRec.setLiveGUC("provider", vals[0])
	} else if len(vals) > 0 && strings.Contains(s.query, "set_config('app.customer_id'") {
		fakeRec.setLiveGUC("customer", vals[0])
	}
	if fakeRec.execErr != nil && fakeRec.execFailSub != "" && strings.Contains(s.query, fakeRec.execFailSub) {
		return nil, fakeRec.execErr
	}
	return fakeResult{}, nil
}

func (s *fakeStmt) Query(args []driver.Value) (driver.Rows, error) {
	fakeRec.record("query", s.conn.id, s.query, argStrings(args))
	if strings.Contains(s.query, "session_user") {
		if fakeRec.identityErr != nil {
			return nil, fakeRec.identityErr
		}
		return fakeRec.identityRows(), nil
	}
	if strings.Contains(s.query, "current_setting('app.provider_id'") {
		if fakeRec.tripwireErr != nil {
			return nil, fakeRec.tripwireErr
		}
		return fakeRec.gucRows(), nil
	}
	rows := &fakeRows{cols: []string{"provider_id", "customer_id", "role"}}
	if fakeRec.membershipFound {
		var cust driver.Value
		if fakeRec.membershipCustomerID != nil {
			cust = *fakeRec.membershipCustomerID
		}
		rows.rows = [][]driver.Value{{fakeRec.membershipProviderID, cust, fakeRec.membershipRole}}
	}
	return rows, nil
}

// identityRows builds the verifyAppConnection result from the
// identity knobs. Empty sessionUser defaults to kubeservice_app;
// empty currentUser defaults to the session user.
func (r *fakeRecorder) identityRows() driver.Rows {
	cols := []string{"session_user", "current_user", "rolsuper", "rolbypassrls"}
	if r.identityMissing {
		return &fakeRows{cols: cols}
	}
	sessionUser := r.identitySessionUser
	if sessionUser == "" {
		sessionUser = "kubeservice_app"
	}
	currentUser := r.identityCurrentUser
	if currentUser == "" {
		currentUser = sessionUser
	}
	return &fakeRows{
		cols: cols,
		rows: [][]driver.Value{{sessionUser, currentUser, r.identitySuper, r.identityBypassRLS}},
	}
}

func (r *fakeRecorder) setLiveGUC(which, value string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if which == "provider" {
		r.liveProvider = value
	} else {
		r.liveCustomer = value
	}
}

// gucRows builds the verifyContextUnchanged result: the live
// tracked GUC values, unless a test overrides them to simulate
// tampering left in place at commit.
func (r *fakeRecorder) gucRows() driver.Rows {
	r.mu.Lock()
	defer r.mu.Unlock()
	cols := []string{"app.provider_id", "app.customer_id"}
	if r.tripwireMissing {
		return &fakeRows{cols: cols}
	}
	provider := r.liveProvider
	if r.tripwireProvider != nil {
		provider = *r.tripwireProvider
	}
	customer := r.liveCustomer
	if r.tripwireCustomer != nil {
		customer = *r.tripwireCustomer
	}
	return &fakeRows{cols: cols, rows: [][]driver.Value{{provider, customer}}}
}

type fakeRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *fakeRows) Columns() []string { return r.cols }

func (r *fakeRows) Close() error { return nil }

func (r *fakeRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

type fakeResult struct{}

func (fakeResult) LastInsertId() (int64, error) {
	return 0, errors.New("fake: no last insert id")
}

func (fakeResult) RowsAffected() (int64, error) { return 0, nil }

func argStrings(args []driver.Value) []string {
	out := make([]string, len(args))
	for i, a := range args {
		switch v := a.(type) {
		case nil:
			out[i] = "<nil>"
		case string:
			out[i] = v
		case []byte:
			out[i] = string(v)
		default:
			out[i] = fmt.Sprint(v)
		}
	}
	return out
}

func newFakeDB(t *testing.T) *sql.DB {
	t.Helper()
	fakeRec.reset()
	db, err := sql.Open("tenanttx_fake", "")
	if err != nil {
		t.Fatalf("open fake db: %v", err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

const (
	fakeProviderID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	fakeCustomerID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	fakeOtherID    = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	fakeSubject    = "sub-123"
)

func fakeProviderClaims() *auth.Claims {
	return &auth.Claims{Subject: fakeSubject, ProviderID: fakeProviderID, Role: "provider_admin"}
}

func fakeViewerClaims() *auth.Claims {
	return &auth.Claims{Subject: fakeSubject, ProviderID: fakeProviderID, CustomerID: fakeCustomerID, Role: "customer_viewer"}
}

func setMembership(found bool, providerID string, customerID *string, role string) {
	fakeRec.membershipFound = found
	fakeRec.membershipProviderID = providerID
	fakeRec.membershipCustomerID = customerID
	fakeRec.membershipRole = role
}

func eventKinds(events []fakeEvent) []string {
	kinds := make([]string, len(events))
	for i, e := range events {
		kinds[i] = e.kind
	}
	return kinds
}

func assertKinds(t *testing.T, events []fakeEvent, want []string) {
	t.Helper()
	got := eventKinds(events)
	if len(got) != len(want) {
		t.Fatalf("event kinds = %v, want %v (events: %+v)", got, want, events)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("event kinds = %v, want %v (events: %+v)", got, want, events)
		}
	}
}

func findEvents(events []fakeEvent, kind string, sub string) []fakeEvent {
	var out []fakeEvent
	for _, e := range events {
		if e.kind == kind && strings.Contains(e.sql, sub) {
			out = append(out, e)
		}
	}
	return out
}

// assertTxLocalOnly fails if any EXEC uses a session-level SET
// (anything other than SET LOCAL ROLE). Tenant GUCs must only ever
// be set with set_config(..., true) (transaction-local).
func assertTxLocalOnly(t *testing.T, events []fakeEvent) {
	t.Helper()
	for _, e := range events {
		if e.kind == "exec" && strings.HasPrefix(e.sql, "SET ") && !strings.Contains(e.sql, "SET LOCAL") {
			t.Errorf("session-level SET issued (forbidden): %q", e.sql)
		}
	}
}

func assertSingleConn(t *testing.T, events []fakeEvent) {
	t.Helper()
	if len(events) == 0 {
		return
	}
	id := events[0].connID
	for _, e := range events {
		if e.connID != id {
			t.Errorf("events span connections %d and %d; tx work must stay on one connection", id, e.connID)
		}
	}
}

func TestWithTxProviderHappyPath(t *testing.T) {
	db := newFakeDB(t)
	setMembership(true, fakeProviderID, nil, "provider_admin")

	called := false
	err := WithTx(context.Background(), db, fakeProviderClaims(), func(tx *sql.Tx) error {
		called = true
		_, err := tx.ExecContext(context.Background(), "INSERT INTO clusters (name) VALUES ($1)", "c1")
		return err
	})
	if err != nil {
		t.Fatalf("WithTx: %v", err)
	}
	if !called {
		t.Fatal("work function was not called")
	}

	events := fakeRec.snapshot()
	assertKinds(t, events, []string{"begin", "query", "exec", "exec", "query", "exec", "query", "commit"})
	assertTxLocalOnly(t, events)
	assertSingleConn(t, events)

	prov := findEvents(events, "exec", "set_config('app.provider_id'")
	if len(prov) != 1 {
		t.Fatalf("provider set_config events = %d, want 1: %+v", len(prov), events)
	}
	if prov[0].sql != "SELECT set_config('app.provider_id', $1, true)" {
		t.Errorf("provider set_config SQL = %q, want transaction-local form", prov[0].sql)
	}
	if len(prov[0].args) != 1 || prov[0].args[0] != fakeProviderID {
		t.Errorf("provider set_config args = %v, want [%s]", prov[0].args, fakeProviderID)
	}
	if identity := findEvents(events, "query", "session_user"); len(identity) != 1 {
		t.Fatalf("identity check events = %d, want 1 (before any tenant setup)", len(identity))
	}
	custClear := findEvents(events, "exec", "set_config('app.customer_id'")
	if len(custClear) != 1 {
		t.Fatalf("provider customer set_config events = %d, want 1 (explicit clear)", len(custClear))
	}
	if custClear[0].sql != "SELECT set_config('app.customer_id', $1, true)" {
		t.Errorf("customer set_config SQL = %q, want transaction-local form", custClear[0].sql)
	}
	if len(custClear[0].args) != 1 || custClear[0].args[0] != "" {
		t.Errorf("provider customer args = %v, want [\"\"] (explicitly cleared, never left to session state)", custClear[0].args)
	}
	if got := findEvents(events, "exec", "SET LOCAL ROLE"); len(got) != 0 {
		t.Errorf("provider session must not switch role, got %+v", got)
	}

	membership := findEvents(events, "query", "FROM users")
	if len(membership) != 1 {
		t.Fatalf("membership query events = %d, want 1", len(membership))
	}
	if len(membership[0].args) != 2 || membership[0].args[0] != fakeProviderID || membership[0].args[1] != fakeSubject {
		t.Errorf("membership args = %v, want [%s %s] (verified sub, never email/input)", membership[0].args, fakeProviderID, fakeSubject)
	}
	if fakeRec.count("rollback") != 0 {
		t.Errorf("rollback recorded on happy path; deferred rollback must be a no-op after commit")
	}
}

func TestWithTxViewerSetsCustomerAndRole(t *testing.T) {
	db := newFakeDB(t)
	cust := fakeCustomerID
	setMembership(true, fakeProviderID, &cust, "customer_viewer")

	err := WithTx(context.Background(), db, fakeViewerClaims(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(context.Background(), "SELECT 1")
		return err
	})
	if err != nil {
		t.Fatalf("WithTx: %v", err)
	}

	events := fakeRec.snapshot()
	assertKinds(t, events, []string{"begin", "query", "exec", "exec", "exec", "query", "exec", "query", "commit"})
	assertTxLocalOnly(t, events)
	assertSingleConn(t, events)

	custEv := findEvents(events, "exec", "set_config('app.customer_id'")
	if len(custEv) != 1 {
		t.Fatalf("customer set_config events = %d, want 1: %+v", len(custEv), events)
	}
	if custEv[0].sql != "SELECT set_config('app.customer_id', $1, true)" {
		t.Errorf("customer set_config SQL = %q, want transaction-local form", custEv[0].sql)
	}
	if len(custEv[0].args) != 1 || custEv[0].args[0] != fakeCustomerID {
		t.Errorf("customer set_config args = %v, want [%s]", custEv[0].args, fakeCustomerID)
	}

	roleEv := findEvents(events, "exec", "SET LOCAL ROLE")
	if len(roleEv) != 1 {
		t.Fatalf("SET LOCAL ROLE events = %d, want 1", len(roleEv))
	}
	if roleEv[0].sql != "SET LOCAL ROLE kubeservice_viewer" {
		t.Errorf("role SQL = %q, want SET LOCAL ROLE kubeservice_viewer", roleEv[0].sql)
	}
}

func TestWithTxNormalisesUppercaseUUIDs(t *testing.T) {
	db := newFakeDB(t)
	setMembership(true, fakeProviderID, nil, "provider_operator")

	claims := &auth.Claims{Subject: fakeSubject, ProviderID: strings.ToUpper(fakeProviderID), Role: "provider_operator"}
	err := WithTx(context.Background(), db, claims, func(tx *sql.Tx) error { return nil })
	if err != nil {
		t.Fatalf("WithTx: %v", err)
	}
	prov := findEvents(fakeRec.snapshot(), "exec", "app.provider_id")
	if len(prov) != 1 || prov[0].args[0] != fakeProviderID {
		t.Errorf("provider arg = %+v, want normalised lowercase %s", prov, fakeProviderID)
	}
}

func TestWithTxFnErrorRollsBack(t *testing.T) {
	db := newFakeDB(t)
	setMembership(true, fakeProviderID, nil, "provider_admin")
	errWork := errors.New("work failed")

	err := WithTx(context.Background(), db, fakeProviderClaims(), func(tx *sql.Tx) error {
		return errWork
	})
	if !errors.Is(err, errWork) {
		t.Fatalf("WithTx error = %v, want %v", err, errWork)
	}
	if fakeRec.count("commit") != 0 {
		t.Error("commit recorded after work error")
	}
	if fakeRec.count("rollback") != 1 {
		t.Errorf("rollback count = %d, want 1", fakeRec.count("rollback"))
	}
}

func TestWithTxInvalidClaimsNeverTouchesDB(t *testing.T) {
	cases := []struct {
		name   string
		claims *auth.Claims
	}{
		{"nil claims", nil},
		{"empty subject", &auth.Claims{ProviderID: fakeProviderID, Role: "provider_admin"}},
		{"blank subject", &auth.Claims{Subject: "  ", ProviderID: fakeProviderID, Role: "provider_admin"}},
		{"bad provider uuid", &auth.Claims{Subject: fakeSubject, ProviderID: "not-a-uuid", Role: "provider_admin"}},
		{"missing provider", &auth.Claims{Subject: fakeSubject, Role: "provider_admin"}},
		{"viewer missing customer", &auth.Claims{Subject: fakeSubject, ProviderID: fakeProviderID, Role: "customer_viewer"}},
		{"viewer bad customer", &auth.Claims{Subject: fakeSubject, ProviderID: fakeProviderID, CustomerID: "nope", Role: "customer_viewer"}},
		{"unknown role", &auth.Claims{Subject: fakeSubject, ProviderID: fakeProviderID, Role: "superuser"}},
		{"empty role", &auth.Claims{Subject: fakeSubject, ProviderID: fakeProviderID}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := newFakeDB(t)
			called := false
			err := WithTx(context.Background(), db, tc.claims, func(tx *sql.Tx) error {
				called = true
				return nil
			})
			if !errors.Is(err, ErrInvalidClaims) {
				t.Fatalf("error = %v, want ErrInvalidClaims", err)
			}
			if called {
				t.Error("work function called with invalid claims")
			}
			if got := fakeRec.snapshot(); len(got) != 0 {
				t.Errorf("database touched despite invalid claims: %+v", got)
			}
		})
	}
}

func TestWithTxMembershipMismatchRollsBack(t *testing.T) {
	other := fakeOtherID

	cases := []struct {
		name   string
		claims *auth.Claims
		found  bool
		pid    string
		cid    *string
		role   string
	}{
		{"no provisioned user", fakeProviderClaims(), false, "", nil, ""},
		{"role mismatch", fakeProviderClaims(), true, fakeProviderID, nil, "provider_operator"},
		{"provider mismatch", fakeProviderClaims(), true, fakeOtherID, nil, "provider_admin"},
		{"viewer row is provider role", fakeViewerClaims(), true, fakeProviderID, nil, "provider_admin"},
		{"viewer customer null in row", fakeViewerClaims(), true, fakeProviderID, nil, "customer_viewer"},
		{"viewer customer differs", fakeViewerClaims(), true, fakeProviderID, &other, "customer_viewer"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := newFakeDB(t)
			setMembership(tc.found, tc.pid, tc.cid, tc.role)
			called := false
			err := WithTx(context.Background(), db, tc.claims, func(tx *sql.Tx) error {
				called = true
				return nil
			})
			if !errors.Is(err, ErrIdentityMismatch) {
				t.Fatalf("error = %v, want ErrIdentityMismatch", err)
			}
			if called {
				t.Error("work function called despite membership mismatch")
			}
			if fakeRec.count("commit") != 0 {
				t.Error("commit recorded despite membership mismatch")
			}
			if fakeRec.count("rollback") != 1 {
				t.Errorf("rollback count = %d, want 1", fakeRec.count("rollback"))
			}
		})
	}
}

func TestWithTxSetupFailureRollsBack(t *testing.T) {
	db := newFakeDB(t)
	cust := fakeCustomerID
	setMembership(true, fakeProviderID, &cust, "customer_viewer")
	fakeRec.execFailSub = "app.customer_id"
	fakeRec.execErr = errors.New("boom")

	called := false
	err := WithTx(context.Background(), db, fakeViewerClaims(), func(tx *sql.Tx) error {
		called = true
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "set customer context") {
		t.Fatalf("error = %v, want customer context setup failure", err)
	}
	if called {
		t.Error("work function called after setup failure")
	}
	if fakeRec.count("commit") != 0 || fakeRec.count("rollback") != 1 {
		t.Errorf("commit=%d rollback=%d, want 0/1", fakeRec.count("commit"), fakeRec.count("rollback"))
	}
}

func TestWithTxBeginFailure(t *testing.T) {
	db := newFakeDB(t)
	fakeRec.beginErr = errors.New("cannot begin")

	called := false
	err := WithTx(context.Background(), db, fakeProviderClaims(), func(tx *sql.Tx) error {
		called = true
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "begin") {
		t.Fatalf("error = %v, want begin failure", err)
	}
	if called {
		t.Error("work function called after begin failure")
	}
}

func TestWithTxCommitFailure(t *testing.T) {
	db := newFakeDB(t)
	setMembership(true, fakeProviderID, nil, "provider_admin")
	fakeRec.commitErr = errors.New("commit boom")

	called := false
	err := WithTx(context.Background(), db, fakeProviderClaims(), func(tx *sql.Tx) error {
		called = true
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "commit") {
		t.Fatalf("error = %v, want commit failure", err)
	}
	if !called {
		t.Error("work function not called before commit failure")
	}
	if fakeRec.count("commit") != 1 {
		t.Errorf("commit attempts = %d, want 1", fakeRec.count("commit"))
	}
}

func TestWithTxNilDBAndNilFn(t *testing.T) {
	if err := WithTx(context.Background(), nil, fakeProviderClaims(), func(tx *sql.Tx) error { return nil }); err == nil {
		t.Error("nil db: expected error")
	}
	db := newFakeDB(t)
	if err := WithTx(context.Background(), db, fakeProviderClaims(), nil); err == nil {
		t.Error("nil fn: expected error")
	}
}

func TestWithTxCancelledContext(t *testing.T) {
	db := newFakeDB(t)
	setMembership(true, fakeProviderID, nil, "provider_admin")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	err := WithTx(ctx, db, fakeProviderClaims(), func(tx *sql.Tx) error {
		called = true
		return nil
	})
	if err == nil {
		t.Fatal("expected error for cancelled context")
	}
	if called {
		t.Error("work function called with cancelled context")
	}
	if fakeRec.count("commit") != 0 {
		t.Error("commit recorded with cancelled context")
	}
}

func TestWithTxSequentialReuseReissuesContext(t *testing.T) {
	// Same single pooled connection (MaxOpenConns=1) used for two
	// different tenants in sequence. Each transaction must issue
	// its own transaction-local context; nothing may be assumed
	// to survive from the previous transaction.
	db := newFakeDB(t)

	setMembership(true, fakeProviderID, nil, "provider_admin")
	err := WithTx(context.Background(), db, fakeProviderClaims(), func(tx *sql.Tx) error { return nil })
	if err != nil {
		t.Fatalf("first WithTx: %v", err)
	}
	firstEvents := fakeRec.snapshot()
	firstConn := firstEvents[0].connID
	if custClear := findEvents(firstEvents, "exec", "set_config('app.customer_id'"); len(custClear) != 1 || len(custClear[0].args) != 1 || custClear[0].args[0] != "" {
		t.Errorf("first (provider) tx customer clear = %+v, want one set_config with empty arg", custClear)
	}

	fakeRec.reset()
	cust := fakeCustomerID
	setMembership(true, fakeOtherID, &cust, "customer_viewer")
	viewerB := &auth.Claims{Subject: fakeSubject, ProviderID: fakeOtherID, CustomerID: fakeCustomerID, Role: "customer_viewer"}
	err = WithTx(context.Background(), db, viewerB, func(tx *sql.Tx) error { return nil })
	if err != nil {
		t.Fatalf("second WithTx: %v", err)
	}
	events := fakeRec.snapshot()
	if len(events) == 0 || events[0].connID != firstConn {
		t.Fatalf("expected pooled connection reuse (conn %d), events: %+v", firstConn, events)
	}
	prov := findEvents(events, "exec", "app.provider_id")
	if len(prov) != 1 || prov[0].args[0] != fakeOtherID {
		t.Errorf("second tx provider args = %+v, want [%s] (fresh per-transaction context)", prov, fakeOtherID)
	}
	assertTxLocalOnly(t, events)
}

func TestTenantFromClaims(t *testing.T) {
	cases := []struct {
		name     string
		in       *auth.Claims
		wantErr  bool
		provider string
		customer string
		viewer   bool
		role     string
		subject  string
	}{
		{"provider_admin ignores customer claim", &auth.Claims{Subject: "s1", ProviderID: fakeProviderID, CustomerID: "garbage", Role: "provider_admin"}, false, fakeProviderID, "", false, "provider_admin", "s1"},
		{"provider_operator wide scope", &auth.Claims{Subject: "s2", ProviderID: fakeProviderID, Role: "provider_operator"}, false, fakeProviderID, "", false, "provider_operator", "s2"},
		{"customer_viewer scoped", &auth.Claims{Subject: "s3", ProviderID: fakeProviderID, CustomerID: fakeCustomerID, Role: "customer_viewer"}, false, fakeProviderID, fakeCustomerID, true, "customer_viewer", "s3"},
		{"trims whitespace", &auth.Claims{Subject: "  s4 ", ProviderID: " " + fakeProviderID + " ", Role: " provider_admin "}, false, fakeProviderID, "", false, "provider_admin", "s4"},
		{"nil", nil, true, "", "", false, "", ""},
		{"empty subject", &auth.Claims{ProviderID: fakeProviderID, Role: "provider_admin"}, true, "", "", false, "", ""},
		{"bad provider", &auth.Claims{Subject: "s", ProviderID: "x", Role: "provider_admin"}, true, "", "", false, "", ""},
		{"viewer no customer", &auth.Claims{Subject: "s", ProviderID: fakeProviderID, Role: "customer_viewer"}, true, "", "", false, "", ""},
		{"viewer bad customer", &auth.Claims{Subject: "s", ProviderID: fakeProviderID, CustomerID: "x", Role: "customer_viewer"}, true, "", "", false, "", ""},
		{"unknown role", &auth.Claims{Subject: "s", ProviderID: fakeProviderID, Role: "root"}, true, "", "", false, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tenantFromClaims(tc.in)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidClaims) {
					t.Fatalf("error = %v, want ErrInvalidClaims", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("tenantFromClaims: %v", err)
			}
			if got.providerID != tc.provider || got.customerID != tc.customer ||
				got.viewer != tc.viewer || got.role != tc.role || got.subject != tc.subject {
				t.Errorf("got %+v, want provider=%s customer=%s viewer=%v role=%s subject=%s",
					got, tc.provider, tc.customer, tc.viewer, tc.role, tc.subject)
			}
		})
	}
}

func TestParseUUID(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", true},
		{"AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", true},
		{"AaAaAaAa-AaAa-4AaA-8AaA-AaAaAaAaAaAa", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", true},
		{"01234567-89ab-cdef-0123-456789abcdef", "01234567-89ab-cdef-0123-456789abcdef", true},
		{"", "", false},
		{"not-a-uuid", "", false},
		{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "", false},
		{"gggggggg-gggg-4ggg-8ggg-gggggggggggg", "", false},
		{"aaaaaaaa_aaaa_4aaa_8aaa_aaaaaaaaaaaa", "", false},
		{"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa", "", false},
		{"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaaa", "", false},
		{"{aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa}", "", false},
	}
	for _, tc := range cases {
		got, ok := parseUUID(tc.in)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("parseUUID(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestWithTxRejectsUntrustedConnection(t *testing.T) {
	cases := []struct {
		name    string
		session string
		current string
		super   bool
		bypass  bool
		missing bool
		qerr    error
	}{
		{"superuser connection", "", "", true, false, false, nil},
		{"bypassrls connection", "", "", false, true, false, nil},
		{"wrong session user", "postgres_super", "", false, false, false, nil},
		{"session role switched to viewer", "", "kubeservice_viewer", false, false, false, nil},
		{"identity row missing", "", "", false, false, true, nil},
		{"identity query fails", "", "", false, false, false, errors.New("identity boom")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := newFakeDB(t)
			setMembership(true, fakeProviderID, nil, "provider_admin")
			fakeRec.identitySessionUser = tc.session
			fakeRec.identityCurrentUser = tc.current
			fakeRec.identitySuper = tc.super
			fakeRec.identityBypassRLS = tc.bypass
			fakeRec.identityMissing = tc.missing
			fakeRec.identityErr = tc.qerr
			called := false
			err := WithTx(context.Background(), db, fakeProviderClaims(), func(tx *sql.Tx) error {
				called = true
				return nil
			})
			if !errors.Is(err, ErrUntrustedConnection) {
				t.Fatalf("error = %v, want ErrUntrustedConnection", err)
			}
			if called {
				t.Error("work function called on untrusted connection")
			}
			if n := len(findEvents(fakeRec.snapshot(), "exec", "set_config")); n != 0 {
				t.Errorf("tenant GUCs set despite untrusted connection: %d set_config execs", n)
			}
			if fakeRec.count("commit") != 0 || fakeRec.count("rollback") != 1 {
				t.Errorf("commit=%d rollback=%d, want 0/1", fakeRec.count("commit"), fakeRec.count("rollback"))
			}
		})
	}
}

// TestWithTxRejectsPersistentContextTamper proves the KUB-47
// final-value tripwire: when the tenant GUCs still differ from
// what WithTx set at commit time, the transaction rolls back
// with ErrContextTampered and never commits. Also covers the
// customer-GUC variant on the viewer path and a failing
// tripwire query (both fail closed).
func TestWithTxRejectsPersistentContextTamper(t *testing.T) {
	db := newFakeDB(t)
	setMembership(true, fakeProviderID, nil, "provider_admin")
	other := fakeOtherID
	fakeRec.tripwireProvider = &other

	called := false
	err := WithTx(context.Background(), db, fakeProviderClaims(), func(tx *sql.Tx) error {
		called = true
		return nil
	})
	if !errors.Is(err, ErrContextTampered) {
		t.Fatalf("WithTx with tampered final provider GUC: err = %v, want ErrContextTampered", err)
	}
	if !called {
		t.Error("work function was not called (tripwire runs after fn, before commit)")
	}
	if fakeRec.count("commit") != 0 || fakeRec.count("rollback") != 1 {
		t.Errorf("commit=%d rollback=%d, want 0/1 (tampered transaction must not commit)", fakeRec.count("commit"), fakeRec.count("rollback"))
	}

	// Customer GUC tamper on the viewer path, left in place.
	db2 := newFakeDB(t)
	cust := fakeCustomerID
	setMembership(true, fakeProviderID, &cust, "customer_viewer")
	fakeRec.tripwireCustomer = &other
	viewer := &auth.Claims{Subject: fakeSubject, ProviderID: fakeProviderID, CustomerID: fakeCustomerID, Role: "customer_viewer"}
	err = WithTx(context.Background(), db2, viewer, func(tx *sql.Tx) error { return nil })
	if !errors.Is(err, ErrContextTampered) {
		t.Fatalf("viewer WithTx with tampered final customer GUC: err = %v, want ErrContextTampered", err)
	}
	if fakeRec.count("commit") != 0 {
		t.Error("tampered viewer transaction committed, want rollback")
	}

	// A failing tripwire query also fails closed.
	db3 := newFakeDB(t)
	setMembership(true, fakeProviderID, nil, "provider_admin")
	fakeRec.tripwireMissing = true
	err = WithTx(context.Background(), db3, fakeProviderClaims(), func(tx *sql.Tx) error { return nil })
	if !errors.Is(err, ErrContextTampered) {
		t.Fatalf("WithTx with missing tripwire row: err = %v, want ErrContextTampered", err)
	}
	if fakeRec.count("commit") != 0 {
		t.Error("transaction with unverifiable context committed, want rollback")
	}
}

// TestWithTxFinalValueTripwireMissesTransientTamper documents
// the tripwire's known blindness (KUB-47 review finding): a
// work function that changes the provider GUC and restores it
// before returning leaves matching final values, so the
// transaction commits. The real-PostgreSQL proof that a
// cross-tenant UPDATE inside that window persists is
// TestIntegrationGUCTransientSpoofWritePersists.
func TestWithTxFinalValueTripwireMissesTransientTamper(t *testing.T) {
	db := newFakeDB(t)
	setMembership(true, fakeProviderID, nil, "provider_admin")

	err := WithTx(context.Background(), db, fakeProviderClaims(), func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(context.Background(), "SELECT set_config('app.provider_id', $1, true)", fakeOtherID); err != nil {
			return err
		}
		// Attacker statements would run here, under the spoofed scope.
		_, err := tx.ExecContext(context.Background(), "SELECT set_config('app.provider_id', $1, true)", fakeProviderID)
		return err
	})
	if err != nil {
		t.Fatalf("WithTx transient tamper: err = %v, want nil (final values match; tripwire is blind to restored tampering by design)", err)
	}
	if fakeRec.count("commit") != 1 {
		t.Errorf("commits = %d, want 1 (transient tamper undetected by final-value check)", fakeRec.count("commit"))
	}
}

// TestWithTxReadOnlyBeginsReadOnlyTransaction proves
// WithTxReadOnly begins a read-only transaction (so the
// database rejects writes, even under a spoofed GUC — proven
// for real in TestIntegrationReadOnlyTxBlocksSpoofedWrite)
// while plain WithTx does not.
func TestWithTxReadOnlyBeginsReadOnlyTransaction(t *testing.T) {
	db := newFakeDB(t)
	setMembership(true, fakeProviderID, nil, "provider_admin")
	err := WithTxReadOnly(context.Background(), db, fakeProviderClaims(), func(tx *sql.Tx) error { return nil })
	if err != nil {
		t.Fatalf("WithTxReadOnly: %v", err)
	}
	if !fakeRec.beginReadOnly {
		t.Error("WithTxReadOnly did not begin a read-only transaction")
	}

	db2 := newFakeDB(t)
	setMembership(true, fakeProviderID, nil, "provider_admin")
	if err := WithTx(context.Background(), db2, fakeProviderClaims(), func(tx *sql.Tx) error { return nil }); err != nil {
		t.Fatalf("WithTx: %v", err)
	}
	if fakeRec.beginReadOnly {
		t.Error("plain WithTx began a read-only transaction, want read-write")
	}
}
