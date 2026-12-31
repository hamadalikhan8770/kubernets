//go:build integration

// PostgreSQL integration tests for tenanttx (KUB-43).
//
// These tests run against a REAL PostgreSQL 16 (no mocks): the
// tenant-context helper is exercised through genuine
// non-superuser sessions connected as kubeservice_app, proving
// forced-RLS isolation end to end. They are excluded from the
// default build by the "integration" tag and run in CI with:
//
//	go test -tags=integration ./services/api/internal/tenanttx/...
//
// Prerequisites: migrations 000001-000008 applied to an empty
// database (see db/README.md) and TENANTTX_TEST_DATABASE_URL set
// to a SUPERUSER connection URL for that database (used only for
// test setup: schema/role checks and seeding). When the variable
// is unset every test skips explicitly — a skip is never reported
// as a pass; the integration CI job always sets it.
package tenanttx_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/hamadalikhan8770/kubernets/services/api/internal/auth"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/tenanttx"
)

const (
	itProvider1     = "11111111-1111-4111-8111-111111111111"
	itProvider2     = "22222222-2222-4222-8222-222222222222"
	itCustomer1a    = "33333333-3333-4333-8333-333333333333"
	itCustomer1b    = "44444444-4444-4444-8444-444444444444"
	itCustomer2     = "55555555-5555-4555-8555-555555555555"
	itAdmin1User    = "66666666-6666-4666-8666-666666666666"
	itOperator1User = "77777777-7777-4777-8777-777777777777"
	itViewerUser    = "88888888-8888-4888-8888-888888888888"
	itAdmin2User    = "99999999-9999-4999-8999-999999999999"
	itCluster1      = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	itCluster2      = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	itCluster3      = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
)

type itFixtures struct {
	admin1User string
	cluster3   string
}

func itAdmin1Claims() *auth.Claims {
	return &auth.Claims{Subject: "it-admin-p1", ProviderID: itProvider1, Role: "provider_admin"}
}

func itAdmin2Claims() *auth.Claims {
	return &auth.Claims{Subject: "it-admin-p2", ProviderID: itProvider2, Role: "provider_admin"}
}

func itViewerClaims() *auth.Claims {
	return &auth.Claims{Subject: "it-viewer-c1a", ProviderID: itProvider1, CustomerID: itCustomer1a, Role: "customer_viewer"}
}

func itOpen(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("ping postgres: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// itSetup connects as the superuser (setup only), verifies the
// migrated schema and that kubeservice_app is a genuine
// non-superuser LOGIN role, connects as kubeservice_app, and
// reseeds a deterministic two-tenant fixture.
func itSetup(t *testing.T) (*sql.DB, *sql.DB, itFixtures) {
	t.Helper()
	superDSN := os.Getenv("TENANTTX_TEST_DATABASE_URL")
	if superDSN == "" {
		t.Skip("TENANTTX_TEST_DATABASE_URL is not set: PostgreSQL integration tests NOT executed " +
			"(run with -tags=integration against a migrated PostgreSQL 16; see services/api/README.md)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	super := itOpen(t, superDSN)

	var nTables int
	err := super.QueryRowContext(ctx,
		"SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname = 'public' AND tablename IN ('providers', 'customers', 'users', 'clusters', 'audit_log')").Scan(&nTables)
	if err != nil {
		t.Fatalf("schema check: %v", err)
	}
	if nTables != 5 {
		t.Fatalf("expected migrated schema (5 tenant tables), found %d; apply db/migrations 000001-000008 first", nTables)
	}

	// Migrations create kubeservice_app NOLOGIN (deployment
	// provisions LOGIN later). For this ephemeral test database,
	// enable LOGIN with a test-only password so sessions are
	// genuine kubeservice_app connections.
	if _, err := super.ExecContext(ctx, "ALTER ROLE kubeservice_app WITH LOGIN PASSWORD 'testonly'"); err != nil {
		t.Fatalf("alter kubeservice_app to LOGIN: %v", err)
	}
	var isSuper, bypassRLS, canLogin bool
	err = super.QueryRowContext(ctx,
		"SELECT rolsuper, rolbypassrls, rolcanlogin FROM pg_roles WHERE rolname = 'kubeservice_app'").
		Scan(&isSuper, &bypassRLS, &canLogin)
	if err != nil {
		t.Fatalf("role check: %v", err)
	}
	if isSuper || bypassRLS || !canLogin {
		t.Fatalf("kubeservice_app must be non-superuser, non-BYPASSRLS, LOGIN (got super=%v bypassrls=%v login=%v)",
			isSuper, bypassRLS, canLogin)
	}

	u, err := url.Parse(superDSN)
	if err != nil {
		t.Fatalf("parse TENANTTX_TEST_DATABASE_URL: %v", err)
	}
	u.User = url.UserPassword("kubeservice_app", "testonly")
	app := itOpen(t, u.String())

	var currentUser string
	if err := app.QueryRowContext(ctx, "SELECT current_user::text").Scan(&currentUser); err != nil {
		t.Fatalf("app current_user: %v", err)
	}
	if currentUser != "kubeservice_app" {
		t.Fatalf("app session user = %q, want kubeservice_app", currentUser)
	}

	if _, err := super.ExecContext(ctx, "TRUNCATE providers, customers, users, clusters, audit_log CASCADE"); err != nil {
		t.Fatalf("truncate seed tables: %v", err)
	}
	itExec(t, super, "INSERT INTO providers (id, name, slug) VALUES ($1, 'Provider One', 'it-p1'), ($2, 'Provider Two', 'it-p2')",
		itProvider1, itProvider2)
	itExec(t, super, "INSERT INTO customers (id, provider_id, name) VALUES ($1, $2, 'Customer 1A'), ($3, $2, 'Customer 1B'), ($4, $5, 'Customer 2')",
		itCustomer1a, itProvider1, itCustomer1b, itCustomer2, itProvider2)
	itExec(t, super, "INSERT INTO users (id, provider_id, customer_id, email, display_name, role, oidc_subject) VALUES "+
		"($1, $2, NULL, 'admin1@it.example', 'Admin One', 'provider_admin', 'it-admin-p1'), "+
		"($3, $2, NULL, 'op1@it.example', 'Operator One', 'provider_operator', 'it-op-p1'), "+
		"($4, $2, $5, 'viewer@it.example', 'Viewer', 'customer_viewer', 'it-viewer-c1a'), "+
		"($6, $7, NULL, 'admin2@it.example', 'Admin Two', 'provider_admin', 'it-admin-p2')",
		itAdmin1User, itProvider1, itOperator1User, itViewerUser, itCustomer1a, itAdmin2User, itProvider2)
	itExec(t, super, "INSERT INTO clusters (id, provider_id, customer_id, name, kube_version, region, status) VALUES "+
		"($1, $2, $3, 'cluster-1a', '1.30', 'region-a', 'active'), "+
		"($4, $2, $5, 'cluster-1b', '1.31', 'region-a', 'active'), "+
		"($6, $7, $8, 'cluster-2', '1.30', 'region-b', 'active')",
		itCluster1, itProvider1, itCustomer1a, itCluster2, itCustomer1b, itCluster3, itProvider2, itCustomer2)

	return super, app, itFixtures{admin1User: itAdmin1User, cluster3: itCluster3}
}

func itExec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := db.ExecContext(ctx, query, args...); err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}

func itCountTx(t *testing.T, ctx context.Context, tx *sql.Tx, query string, args ...any) int {
	t.Helper()
	var n int
	if err := tx.QueryRowContext(ctx, query, args...).Scan(&n); err != nil {
		t.Fatalf("count %q: %v", query, err)
	}
	return n
}

func itCurrentUserTx(t *testing.T, ctx context.Context, tx *sql.Tx) string {
	t.Helper()
	var u string
	if err := tx.QueryRowContext(ctx, "SELECT current_user::text").Scan(&u); err != nil {
		t.Fatalf("current_user: %v", err)
	}
	return u
}

func TestIntegrationProviderScopeAndRole(t *testing.T) {
	_, app, _ := itSetup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	err := tenanttx.WithTx(ctx, app, itAdmin1Claims(), func(tx *sql.Tx) error {
		if u := itCurrentUserTx(t, ctx, tx); u != "kubeservice_app" {
			t.Errorf("provider session role = %q, want kubeservice_app", u)
		}
		if n := itCountTx(t, ctx, tx, "SELECT count(*) FROM clusters"); n != 2 {
			t.Errorf("provider clusters visible = %d, want 2 (own tenant only)", n)
		}
		if n := itCountTx(t, ctx, tx, "SELECT count(*) FROM customers"); n != 2 {
			t.Errorf("provider customers visible = %d, want 2", n)
		}
		if n := itCountTx(t, ctx, tx, "SELECT count(*) FROM users"); n != 3 {
			t.Errorf("provider users visible = %d, want 3", n)
		}
		if n := itCountTx(t, ctx, tx, "SELECT count(*) FROM clusters WHERE provider_id = $1", itProvider2); n != 0 {
			t.Errorf("other tenant clusters visible = %d, want 0", n)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithTx provider: %v", err)
	}
}

func TestIntegrationViewerScopeAndReadOnly(t *testing.T) {
	_, app, _ := itSetup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	err := tenanttx.WithTx(ctx, app, itViewerClaims(), func(tx *sql.Tx) error {
		if u := itCurrentUserTx(t, ctx, tx); u != "kubeservice_viewer" {
			t.Errorf("viewer session role = %q, want kubeservice_viewer", u)
		}
		if n := itCountTx(t, ctx, tx, "SELECT count(*) FROM clusters"); n != 1 {
			t.Errorf("viewer clusters visible = %d, want 1 (own customer only)", n)
		}
		if n := itCountTx(t, ctx, tx, "SELECT count(*) FROM customers"); n != 1 {
			t.Errorf("viewer customers visible = %d, want 1", n)
		}
		if n := itCountTx(t, ctx, tx, "SELECT count(*) FROM users"); n != 1 {
			t.Errorf("viewer users visible = %d, want 1 (self)", n)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithTx viewer: %v", err)
	}

	// Database-level read-only: even a correct-tenant INSERT
	// must be denied by privileges, not just by RLS. (Own
	// transaction: a failed statement aborts its transaction.)
	err = tenanttx.WithTx(ctx, app, itViewerClaims(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			"INSERT INTO clusters (id, provider_id, customer_id, name) VALUES ($1, $2, $3, 'viewer-write')",
			"dddddddd-dddd-4ddd-8ddd-dddddddddddd", itProvider1, itCustomer1a)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("viewer INSERT error = %v, want permission denied", err)
	}
}

func TestIntegrationCrossTenantWriteRejected(t *testing.T) {
	super, app, fx := itSetup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Each rejected statement gets its own transaction: in
	// PostgreSQL a failed statement aborts the transaction, so
	// a further statement in the same tx would only see 25P02.
	err := tenanttx.WithTx(ctx, app, itAdmin1Claims(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			"INSERT INTO clusters (id, provider_id, customer_id, name) VALUES ($1, $2, $3, 'cross-tenant')",
			"eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", itProvider2, itCustomer2)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "row-level security") {
		t.Errorf("cross-tenant cluster INSERT error = %v, want RLS violation", err)
	}

	err = tenanttx.WithTx(ctx, app, itAdmin1Claims(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			"INSERT INTO customers (id, provider_id, name) VALUES ($1, $2, 'cross-tenant')",
			"ffffffff-ffff-4fff-8fff-ffffffffffff", itProvider2)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "row-level security") {
		t.Errorf("cross-tenant customer INSERT error = %v, want RLS violation", err)
	}

	err = tenanttx.WithTx(ctx, app, itAdmin1Claims(), func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "UPDATE clusters SET name = 'hacked' WHERE id = $1", fx.cluster3)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 0 {
			t.Errorf("cross-tenant UPDATE affected %d rows, want 0", n)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithTx cross-tenant UPDATE: %v", err)
	}

	err = tenanttx.WithTx(ctx, app, itAdmin1Claims(), func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "DELETE FROM clusters WHERE id = $1", fx.cluster3)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 0 {
			t.Errorf("cross-tenant DELETE affected %d rows, want 0", n)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithTx cross-tenant DELETE: %v", err)
	}

	var name string
	if err := super.QueryRowContext(ctx, "SELECT name FROM clusters WHERE id = $1", fx.cluster3).Scan(&name); err != nil {
		t.Fatalf("verify other tenant cluster intact: %v", err)
	}
	if name != "cluster-2" {
		t.Errorf("other tenant cluster name = %q, want unchanged %q", name, "cluster-2")
	}
}

func TestIntegrationProviderIgnoresCustomerClaimByDesign(t *testing.T) {
	// Recorded design: provider roles are provider-wide. Even if
	// a provider token somehow carries a customer_id claim, the
	// helper must not narrow (or widen) scope based on it.
	_, app, _ := itSetup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	claims := itAdmin1Claims()
	claims.CustomerID = itCustomer2
	err := tenanttx.WithTx(ctx, app, claims, func(tx *sql.Tx) error {
		if n := itCountTx(t, ctx, tx, "SELECT count(*) FROM clusters"); n != 2 {
			t.Errorf("provider clusters visible = %d, want 2 (provider-wide despite customer claim)", n)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithTx provider with customer claim: %v", err)
	}
}

func TestIntegrationInvalidAndUnprovisionedFailClosed(t *testing.T) {
	_, app, _ := itSetup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	cases := []struct {
		name   string
		claims *auth.Claims
		want   error
	}{
		{"nil claims", nil, tenanttx.ErrInvalidClaims},
		{"viewer missing customer", &auth.Claims{Subject: "it-viewer-c1a", ProviderID: itProvider1, Role: "customer_viewer"}, tenanttx.ErrInvalidClaims},
		{"bad provider uuid", &auth.Claims{Subject: "it-admin-p1", ProviderID: "nope", Role: "provider_admin"}, tenanttx.ErrInvalidClaims},
		{"unknown role", &auth.Claims{Subject: "it-admin-p1", ProviderID: itProvider1, Role: "root"}, tenanttx.ErrInvalidClaims},
		{"unprovisioned subject", &auth.Claims{Subject: "it-nobody", ProviderID: itProvider1, Role: "provider_admin"}, tenanttx.ErrIdentityMismatch},
		{"viewer claims with admin subject", &auth.Claims{Subject: "it-admin-p1", ProviderID: itProvider1, CustomerID: itCustomer1a, Role: "customer_viewer"}, tenanttx.ErrIdentityMismatch},
		{"provider claims with viewer subject", &auth.Claims{Subject: "it-viewer-c1a", ProviderID: itProvider1, Role: "provider_admin"}, tenanttx.ErrIdentityMismatch},
		{"wrong provider for subject", &auth.Claims{Subject: "it-admin-p1", ProviderID: itProvider2, Role: "provider_admin"}, tenanttx.ErrIdentityMismatch},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			err := tenanttx.WithTx(ctx, app, tc.claims, func(tx *sql.Tx) error {
				called = true
				return nil
			})
			if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
			if called {
				t.Error("work function called for rejected identity")
			}
		})
	}
}

func TestIntegrationNoContextSeesNothing(t *testing.T) {
	// Bypass attempt: querying through the raw pool without
	// WithTx must fail closed (RLS deny-all with unset GUCs).
	_, app, _ := itSetup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	var n int
	if err := app.QueryRowContext(ctx, "SELECT count(*) FROM clusters").Scan(&n); err != nil {
		t.Fatalf("raw count: %v", err)
	}
	if n != 0 {
		t.Errorf("raw pool without tenant context saw %d clusters, want 0", n)
	}
	var unset bool
	if err := app.QueryRowContext(ctx, "SELECT app_current_provider() IS NULL").Scan(&unset); err != nil {
		t.Fatalf("raw provider check: %v", err)
	}
	if !unset {
		t.Error("app_current_provider() not NULL outside a scoped transaction")
	}
}

func TestIntegrationContextClearedAfterCommitAndRollback(t *testing.T) {
	_, app, _ := itSetup(t)
	app.SetMaxOpenConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	backendPID := func() int {
		var pid int
		if err := app.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
			t.Fatalf("raw backend pid: %v", err)
		}
		return pid
	}
	ctxUnset := func() {
		var unset bool
		if err := app.QueryRowContext(ctx, "SELECT app_current_provider() IS NULL").Scan(&unset); err != nil {
			t.Fatalf("raw provider check: %v", err)
		}
		if !unset {
			t.Error("tenant context leaked onto pooled connection after transaction ended")
		}
	}

	var pidInTx int
	err := tenanttx.WithTx(ctx, app, itAdmin1Claims(), func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pidInTx); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithTx commit path: %v", err)
	}
	if pidRaw := backendPID(); pidRaw != pidInTx {
		t.Fatalf("expected same pooled connection (pid %d), raw query used pid %d; cannot prove clearing", pidInTx, pidRaw)
	}
	ctxUnset()

	errWork := errors.New("rollback please")
	err = tenanttx.WithTx(ctx, app, itAdmin1Claims(), func(tx *sql.Tx) error {
		return errWork
	})
	if !errors.Is(err, errWork) {
		t.Fatalf("WithTx rollback path error = %v, want work error", err)
	}
	if pidRaw := backendPID(); pidRaw != pidInTx {
		t.Fatalf("expected same pooled connection (pid %d), raw query used pid %d", pidInTx, pidRaw)
	}
	ctxUnset()

	// Fresh contexts still work correctly on the reused connection.
	if err := tenanttx.WithTx(ctx, app, itViewerClaims(), func(tx *sql.Tx) error {
		if n := itCountTx(t, ctx, tx, "SELECT count(*) FROM clusters"); n != 1 {
			t.Errorf("viewer after reuse clusters = %d, want 1", n)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithTx viewer after reuse: %v", err)
	}
	if err := tenanttx.WithTx(ctx, app, itAdmin2Claims(), func(tx *sql.Tx) error {
		if n := itCountTx(t, ctx, tx, "SELECT count(*) FROM clusters"); n != 1 {
			t.Errorf("provider2 after reuse clusters = %d, want 1 (no provider1 leakage)", n)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithTx provider2 after reuse: %v", err)
	}
}

func TestIntegrationConcurrentIsolation(t *testing.T) {
	_, app, _ := itSetup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	workers := []struct {
		name     string
		claims   *auth.Claims
		wantRows int
	}{
		{"provider1", itAdmin1Claims(), 2},
		{"viewer1a", itViewerClaims(), 1},
		{"provider2", itAdmin2Claims(), 1},
	}
	const perWorker = 6

	errCh := make(chan error, len(workers)*perWorker)
	var wg sync.WaitGroup
	for _, w := range workers {
		for k := 0; k < perWorker; k++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				err := tenanttx.WithTx(ctx, app, w.claims, func(tx *sql.Tx) error {
					count := func() (int, error) {
						var n int
						err := tx.QueryRowContext(ctx, "SELECT count(*) FROM clusters").Scan(&n)
						return n, err
					}
					n1, err := count()
					if err != nil {
						return err
					}
					time.Sleep(15 * time.Millisecond)
					n2, err := count()
					if err != nil {
						return err
					}
					if n1 != w.wantRows || n2 != w.wantRows {
						return fmt.Errorf("%s saw %d then %d clusters, want %d throughout", w.name, n1, n2, w.wantRows)
					}
					return nil
				})
				if err != nil {
					errCh <- err
				}
			}()
		}
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}

func TestIntegrationAuditProtectionsIntact(t *testing.T) {
	_, app, fx := itSetup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	var auditID string
	err := tenanttx.WithTx(ctx, app, itAdmin1Claims(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx,
			"INSERT INTO audit_log (provider_id, customer_id, actor_user_id, actor_email, action) VALUES ($1, NULL, $2, $3, 'it.providerwide') RETURNING id",
			itProvider1, fx.admin1User, "admin1@it.example").Scan(&auditID)
	})
	if err != nil {
		t.Fatalf("provider audit INSERT: %v", err)
	}
	if auditID == "" {
		t.Fatal("audit INSERT returned empty id")
	}

	var customerAuditID string
	err = tenanttx.WithTx(ctx, app, itAdmin1Claims(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx,
			"INSERT INTO audit_log (provider_id, customer_id, actor_user_id, actor_email, action) VALUES ($1, $2, $3, $4, 'it.customer') RETURNING id",
			itProvider1, itCustomer1a, fx.admin1User, "admin1@it.example").Scan(&customerAuditID)
	})
	if err != nil {
		t.Fatalf("provider customer-audit INSERT: %v", err)
	}
	if customerAuditID == "" {
		t.Fatal("customer audit INSERT returned empty id")
	}

	// Separate transactions per rejected statement (a failed
	// statement aborts its transaction in PostgreSQL). kubeservice_app
	// holds no UPDATE/DELETE grant on audit_log, so mutations are
	// denied at privilege level before the append-only trigger is
	// reached (the trigger itself is covered by
	// db/tests/tenant_isolation.sql under an owner session).
	err = tenanttx.WithTx(ctx, app, itAdmin1Claims(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "UPDATE audit_log SET action = 'tampered' WHERE id = $1", auditID)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("audit UPDATE error = %v, want permission denied", err)
	}

	err = tenanttx.WithTx(ctx, app, itAdmin1Claims(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "DELETE FROM audit_log WHERE id = $1", auditID)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("audit DELETE error = %v, want permission denied", err)
	}

	// Migration 000007: customer-scoped sessions see only their
	// own customer's audit rows; provider-wide rows stay hidden.
	err = tenanttx.WithTx(ctx, app, itViewerClaims(), func(tx *sql.Tx) error {
		if n := itCountTx(t, ctx, tx, "SELECT count(*) FROM audit_log WHERE action = 'it.providerwide'"); n != 0 {
			t.Errorf("viewer provider-wide audit rows visible = %d, want 0 (migration 000007)", n)
		}
		if n := itCountTx(t, ctx, tx, "SELECT count(*) FROM audit_log WHERE action = 'it.customer'"); n != 1 {
			t.Errorf("viewer own-customer audit rows visible = %d, want 1", n)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithTx viewer audit read: %v", err)
	}

	err = tenanttx.WithTx(ctx, app, itViewerClaims(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			"INSERT INTO audit_log (provider_id, actor_user_id, action) VALUES ($1, $2, 'viewer.write')",
			itProvider1, itViewerUser)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("viewer audit INSERT error = %v, want permission denied", err)
	}
}

func TestIntegrationCancelledContextFailsClosed(t *testing.T) {
	_, app, _ := itSetup(t)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	err := tenanttx.WithTx(ctx, app, itAdmin1Claims(), func(tx *sql.Tx) error {
		called = true
		return nil
	})
	if err == nil {
		t.Fatal("expected error for cancelled context")
	}
	if called {
		t.Error("work function called with cancelled context")
	}
}

func TestIntegrationRestrictedAppConnectionAccepted(t *testing.T) {
	_, app, _ := itSetup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	err := tenanttx.WithTx(ctx, app, itAdmin1Claims(), func(tx *sql.Tx) error {
		var sessionUser, currentUser string
		if err := tx.QueryRowContext(ctx, "SELECT session_user::text, current_user::text").Scan(&sessionUser, &currentUser); err != nil {
			return err
		}
		if sessionUser != "kubeservice_app" || currentUser != "kubeservice_app" {
			t.Errorf("session_user=%q current_user=%q, want kubeservice_app/kubeservice_app", sessionUser, currentUser)
		}
		if n := itCountTx(t, ctx, tx, "SELECT count(*) FROM clusters"); n != 2 {
			t.Errorf("provider clusters visible = %d, want 2", n)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithTx restricted app connection: %v", err)
	}
}

func TestIntegrationSuperuserConnectionRejected(t *testing.T) {
	super, _, _ := itSetup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// The hazard is real: a superuser session bypasses RLS and
	// sees every tenant's rows on a raw query.
	var all int
	if err := super.QueryRowContext(ctx, "SELECT count(*) FROM clusters").Scan(&all); err != nil {
		t.Fatalf("superuser raw count: %v", err)
	}
	if all != 3 {
		t.Fatalf("superuser raw clusters = %d, want 3 (all tenants; proves RLS bypass)", all)
	}

	called := false
	err := tenanttx.WithTx(ctx, super, itAdmin1Claims(), func(tx *sql.Tx) error {
		called = true
		return nil
	})
	if !errors.Is(err, tenanttx.ErrUntrustedConnection) {
		t.Fatalf("WithTx(superuser) error = %v, want ErrUntrustedConnection", err)
	}
	if called {
		t.Error("work function executed on superuser connection")
	}
}

func TestIntegrationBypassRLSConnectionRejected(t *testing.T) {
	super, app, _ := itSetup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	itExec(t, super, "ALTER ROLE kubeservice_app BYPASSRLS")
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer ccancel()
		_, _ = super.ExecContext(cctx, "ALTER ROLE kubeservice_app NOBYPASSRLS")
	})

	called := false
	err := tenanttx.WithTx(ctx, app, itAdmin1Claims(), func(tx *sql.Tx) error {
		called = true
		return nil
	})
	if !errors.Is(err, tenanttx.ErrUntrustedConnection) {
		t.Fatalf("WithTx(BYPASSRLS app) error = %v, want ErrUntrustedConnection", err)
	}
	if called {
		t.Error("work function executed on BYPASSRLS connection")
	}
}

func TestIntegrationDifferentRoleRejected(t *testing.T) {
	super, _, _ := itSetup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// itSetup already skipped unless TENANTTX_TEST_DATABASE_URL is
	// set, so it is guaranteed non-empty here.
	superDSN := os.Getenv("TENANTTX_TEST_DATABASE_URL")
	itExec(t, super, "DROP ROLE IF EXISTS it_other_app")
	itExec(t, super, "CREATE ROLE it_other_app LOGIN PASSWORD 'testonly'")
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer ccancel()
		_, _ = super.ExecContext(cctx, "DROP ROLE IF EXISTS it_other_app")
	})

	u, err := url.Parse(superDSN)
	if err != nil {
		t.Fatalf("parse superuser DSN: %v", err)
	}
	u.User = url.UserPassword("it_other_app", "testonly")
	other := itOpen(t, u.String())

	called := false
	err = tenanttx.WithTx(ctx, other, itAdmin1Claims(), func(tx *sql.Tx) error {
		called = true
		return nil
	})
	if !errors.Is(err, tenanttx.ErrUntrustedConnection) {
		t.Fatalf("WithTx(other role) error = %v, want ErrUntrustedConnection", err)
	}
	if called {
		t.Error("work function executed on unexpected-role connection")
	}
}

func TestIntegrationProviderScopeWithPreseededSessionGUC(t *testing.T) {
	// A session-level app.customer_id left on a pooled connection
	// must not narrow a provider-wide transaction: WithTx sets
	// the customer GUC transaction-locally to ” on every tx.
	_, app, _ := itSetup(t)
	app.SetMaxOpenConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	if _, err := app.ExecContext(ctx, "SELECT set_config('app.customer_id', $1, false)", itCustomer1a); err != nil {
		t.Fatalf("preseed session-level app.customer_id: %v", err)
	}
	var poisoned sql.NullString
	if err := app.QueryRowContext(ctx, "SELECT app_current_customer()").Scan(&poisoned); err != nil {
		t.Fatalf("read preseeded session GUC: %v", err)
	}
	if !poisoned.Valid || !strings.EqualFold(poisoned.String, itCustomer1a) {
		t.Fatalf("preseeded session customer = %q (valid=%v), want %s (test setup broken)", poisoned.String, poisoned.Valid, itCustomer1a)
	}

	err := tenanttx.WithTx(ctx, app, itAdmin1Claims(), func(tx *sql.Tx) error {
		var inTx sql.NullString
		if err := tx.QueryRowContext(ctx, "SELECT app_current_customer()").Scan(&inTx); err != nil {
			return err
		}
		if inTx.Valid {
			t.Errorf("in-transaction app_current_customer() = %q, want NULL (provider-wide)", inTx.String)
		}
		if n := itCountTx(t, ctx, tx, "SELECT count(*) FROM clusters"); n != 2 {
			t.Errorf("provider clusters visible with preseeded session GUC = %d, want 2 (both own customers)", n)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithTx provider with preseeded session GUC: %v", err)
	}
}

// ---------------------------------------------------------------------------
// KUB-45 security evaluation: custom-GUC spoofability reproduction.
//
// The tests below run on a genuine kubeservice_app connection
// against real PostgreSQL 16. Tenant context lives in custom
// GUCs (app.provider_id / app.customer_id), and arbitrary SQL
// executing inside a valid tenanttx transaction can change those
// GUCs and thereby redirect RLS scope to another tenant.
//
// KUB-45 (evaluation) proved this with tests asserting the raw
// behaviour. KUB-47 then added a final-value tripwire at commit
// (verifyContextUnchanged): GUC tampering LEFT IN PLACE at
// commit is now rejected and rolled back, while transient
// tampering RESTORED before commit remains undetectable — the
// tests below assert exactly that split, and remain the
// reproducible evidence for
// docs/security-tenant-context-evaluation.md. If a future
// design closes the transient hole (per-tenant login
// identities), update these assertions and the evaluation.
// ---------------------------------------------------------------------------

// TestIntegrationGUCProviderSpoofWithinTx proves scenario 3-4 of
// the KUB-45 evaluation: inside a valid provider1 transaction,
// transaction-local set_config changes app.provider_id, and
// subsequent queries then read provider2 rows through RLS.
func TestIntegrationGUCProviderSpoofWithinTx(t *testing.T) {
	_, app, _ := itSetup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	err := tenanttx.WithTx(ctx, app, itAdmin1Claims(), func(tx *sql.Tx) error {
		// Baseline (scenario 1): provider1 sees only its own clusters.
		if n := itCountTx(t, ctx, tx, "SELECT count(*) FROM clusters"); n != 2 {
			t.Errorf("baseline provider1 clusters = %d, want 2 (own tenant only)", n)
		}
		// Simulated injected SQL: redirect the tenant GUC mid-transaction.
		if _, err := tx.ExecContext(ctx, "SELECT set_config('app.provider_id', $1, true)", itProvider2); err != nil {
			return err
		}
		if n := itCountTx(t, ctx, tx, "SELECT count(*) FROM clusters"); n != 1 {
			t.Errorf("after in-tx provider GUC spoof: clusters visible = %d, want 1 (provider2 via spoofed GUC)", n)
		}
		var name string
		if err := tx.QueryRowContext(ctx, "SELECT name FROM clusters").Scan(&name); err != nil {
			return err
		}
		if name != "cluster-2" {
			t.Errorf("after spoof: visible cluster = %q, want cluster-2 (other provider)", name)
		}
		// Restore before returning: the KUB-47 tripwire compares
		// only final values, so this transient read spoof is
		// invisible to it (see TestIntegrationGUCTransientSpoofWritePersists).
		if _, err := tx.ExecContext(ctx, "SELECT set_config('app.provider_id', $1, true)", itProvider1); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithTx provider1 with in-tx GUC spoof: %v", err)
	}
}

// TestIntegrationGUCCustomerSpoofWithinTx proves the customer
// variant on the viewer path: a customer_viewer transaction
// (already downgraded to the SELECT-only kubeservice_viewer
// role) can still change app.customer_id and read a sibling
// customer's rows. It also pins the boundary that DOES hold:
// spoofing the GUC grants no write privilege — the viewer's
// SELECT-only grants still deny INSERT.
func TestIntegrationGUCCustomerSpoofWithinTx(t *testing.T) {
	_, app, _ := itSetup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	err := tenanttx.WithTx(ctx, app, itViewerClaims(), func(tx *sql.Tx) error {
		if n := itCountTx(t, ctx, tx, "SELECT count(*) FROM clusters"); n != 1 {
			t.Errorf("baseline viewer clusters = %d, want 1 (own customer only)", n)
		}
		if _, err := tx.ExecContext(ctx, "SELECT set_config('app.customer_id', $1, true)", itCustomer1b); err != nil {
			return err
		}
		if n := itCountTx(t, ctx, tx, "SELECT count(*) FROM clusters"); n != 1 {
			t.Errorf("after in-tx customer GUC spoof: clusters visible = %d, want 1 (sibling customer via spoofed GUC)", n)
		}
		var name string
		if err := tx.QueryRowContext(ctx, "SELECT name FROM clusters").Scan(&name); err != nil {
			return err
		}
		if name != "cluster-1b" {
			t.Errorf("after spoof: visible cluster = %q, want cluster-1b (sibling customer)", name)
		}
		// Restore before returning (transient tampering — see
		// the provider-spoof test for why the tripwire cannot
		// see this).
		if _, err := tx.ExecContext(ctx, "SELECT set_config('app.customer_id', $1, true)", itCustomer1a); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithTx viewer with in-tx GUC spoof: %v", err)
	}

	// Even with a spoofed customer GUC, the viewer's database
	// grants remain SELECT-only: INSERT is still denied. The GUC
	// controls RLS scope, not privileges.
	err = tenanttx.WithTx(ctx, app, itViewerClaims(), func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "SELECT set_config('app.customer_id', $1, true)", itCustomer1b); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx,
			"INSERT INTO clusters (id, provider_id, customer_id, name) VALUES ($1, $2, $3, 'viewer-spoof-write')",
			"dddddddd-dddd-4ddd-8ddd-dddddddddddd", itProvider1, itCustomer1b)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("viewer INSERT after customer GUC spoof: err = %v, want permission denied (grants unchanged by GUC)", err)
	}
}

// TestIntegrationGUCSessionSpoofRejectedByTripwire covers the
// session-level facet under the KUB-47 tripwire: a
// session-level set_config inside a WithTx transaction leaves
// the GUC changed at commit time, so the final-value check
// rejects the transaction with ErrContextTampered — and the
// rollback also reverts the session-level change, so nothing
// persists on the pooled backend. It also pins the pooled
// rollback behaviour: a transaction-local spoof followed by a
// rollback leaves no residue for the next transaction.
func TestIntegrationGUCSessionSpoofRejectedByTripwire(t *testing.T) {
	_, app, _ := itSetup(t)
	app.SetMaxOpenConns(1) // guarantee every statement hits one backend
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	rawSetProvider := func(value string) {
		t.Helper()
		if _, err := app.ExecContext(ctx, "SELECT set_config('app.provider_id', $1, false)", value); err != nil {
			t.Fatalf("raw set_config provider: %v", err)
		}
	}
	rawCount := func() int {
		t.Helper()
		var n int
		if err := app.QueryRowContext(ctx, "SELECT count(*) FROM clusters").Scan(&n); err != nil {
			t.Fatalf("raw cluster count: %v", err)
		}
		return n
	}
	rawSetProvider("")
	defer rawSetProvider("")

	// Session-level spoof left in place at commit: rejected.
	err := tenanttx.WithTx(ctx, app, itAdmin1Claims(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "SELECT set_config('app.provider_id', $1, false)", itProvider2)
		return err
	})
	if !errors.Is(err, tenanttx.ErrContextTampered) {
		t.Fatalf("session-level spoof tx: err = %v, want ErrContextTampered", err)
	}
	if n := rawCount(); n != 0 {
		t.Errorf("raw query after rejected session spoof: clusters = %d, want 0 (rollback reverted the session change; nothing persisted)", n)
	}

	// WithTx always sets both GUCs transaction-locally, so the
	// next properly scoped transaction is unaffected.
	err = tenanttx.WithTx(ctx, app, itAdmin1Claims(), func(tx *sql.Tx) error {
		if n := itCountTx(t, ctx, tx, "SELECT count(*) FROM clusters"); n != 2 {
			t.Errorf("WithTx provider1 after rejected session spoof: clusters = %d, want 2 (own tenant)", n)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithTx after rejected session spoof: %v", err)
	}

	// Rollback facet: transaction-local spoof + fn error
	// rollback leaves nothing behind either.
	err = tenanttx.WithTx(ctx, app, itAdmin1Claims(), func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "SELECT set_config('app.provider_id', $1, true)", itProvider2); err != nil {
			return err
		}
		return errors.New("force rollback")
	})
	if err == nil {
		t.Fatalf("WithTx force-rollback: err = nil, want the fn error")
	}
	err = tenanttx.WithTx(ctx, app, itAdmin1Claims(), func(tx *sql.Tx) error {
		if n := itCountTx(t, ctx, tx, "SELECT count(*) FROM clusters"); n != 2 {
			t.Errorf("WithTx provider1 after rolled-back spoof: clusters = %d, want 2 (no residue)", n)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithTx after rolled-back spoof: %v", err)
	}
}

// TestIntegrationGUCTransientSpoofWritePersists is the KUB-47
// adversarial reproduction (independent-review finding): a
// provider1 transaction spoofs the provider GUC to provider2,
// UPDATEs provider2's cluster, restores the GUC to provider1,
// and commits successfully — the final-value tripwire passes
// because the values at commit match the claims — yet the
// cross-tenant UPDATE persists. This proves the tripwire is a
// detective control against tampering left in place, NOT a
// barrier against transient spoof-and-restore. It must keep
// passing (as documentation of the boundary) until a design
// with an unforgeable tenant identity (e.g. per-tenant login
// roles, KUB-45 evaluation alternative 3) replaces GUCs.
func TestIntegrationGUCTransientSpoofWritePersists(t *testing.T) {
	super, app, _ := itSetup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	// Fixture hygiene: always restore the seeded name, even if
	// an assertion fails midway (itSetup also reseeds per test).
	defer func() {
		_, _ = super.ExecContext(ctx, "UPDATE clusters SET name = 'cluster-2' WHERE id = $1", itCluster3)
	}()

	err := tenanttx.WithTx(ctx, app, itAdmin1Claims(), func(tx *sql.Tx) error {
		if n := itCountTx(t, ctx, tx, "SELECT count(*) FROM clusters"); n != 2 {
			t.Errorf("baseline provider1 clusters = %d, want 2", n)
		}
		// 1. Spoof the provider GUC to provider2 (transaction-local).
		if _, err := tx.ExecContext(ctx, "SELECT set_config('app.provider_id', $1, true)", itProvider2); err != nil {
			return err
		}
		// 2. Cross-tenant UPDATE under the spoofed scope.
		res, err := tx.ExecContext(ctx, "UPDATE clusters SET name = 'cluster-2-pwned' WHERE id = $1", itCluster3)
		if err != nil {
			return err
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected != 1 {
			t.Errorf("spoofed UPDATE affected = %d rows, want 1 (provider2 row writable under spoofed GUC)", affected)
		}
		// 3. Restore the GUC: final values match the claims again.
		if _, err := tx.ExecContext(ctx, "SELECT set_config('app.provider_id', $1, true)", itProvider1); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatalf("transient spoof tx: err = %v, want nil (final-value tripwire passes by design when tampering is restored)", err)
	}

	// Verify from the setup (superuser) connection that the
	// cross-tenant update actually persisted.
	var name string
	if err := super.QueryRowContext(ctx, "SELECT name FROM clusters WHERE id = $1", itCluster3).Scan(&name); err != nil {
		t.Fatalf("verify persisted update via setup connection: %v", err)
	}
	if name != "cluster-2-pwned" {
		t.Errorf("provider2 cluster name after transient spoof commit = %q, want cluster-2-pwned (update persisted despite matching final GUCs)", name)
	}
}

// TestIntegrationPersistentGUCTamperRejectedAndRolledBack proves
// the tripwire's actual guarantee: when GUC tampering is LEFT
// IN PLACE at commit, WithTx rejects with ErrContextTampered
// and the rollback undoes writes performed under the spoofed
// scope — the cross-tenant UPDATE does not persist.
func TestIntegrationPersistentGUCTamperRejectedAndRolledBack(t *testing.T) {
	super, app, _ := itSetup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	defer func() {
		_, _ = super.ExecContext(ctx, "UPDATE clusters SET name = 'cluster-2' WHERE id = $1", itCluster3)
	}()

	err := tenanttx.WithTx(ctx, app, itAdmin1Claims(), func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "SELECT set_config('app.provider_id', $1, true)", itProvider2); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, "UPDATE clusters SET name = 'cluster-2-pwned' WHERE id = $1", itCluster3)
		if err != nil {
			return err
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected != 1 {
			t.Errorf("spoofed UPDATE affected = %d rows, want 1 (write applies inside the tx, before the tripwire runs)", affected)
		}
		// No restore: tamper remains in place at commit time.
		return nil
	})
	if !errors.Is(err, tenanttx.ErrContextTampered) {
		t.Fatalf("persistent-tamper tx: err = %v, want ErrContextTampered", err)
	}

	var name string
	if err := super.QueryRowContext(ctx, "SELECT name FROM clusters WHERE id = $1", itCluster3).Scan(&name); err != nil {
		t.Fatalf("verify rollback via setup connection: %v", err)
	}
	if name != "cluster-2" {
		t.Errorf("provider2 cluster name after rejected persistent tamper = %q, want cluster-2 (spoofed write rolled back)", name)
	}
}

// TestIntegrationReadOnlyTxBlocksSpoofedWrite proves the
// WithTxReadOnly boundary (KUB-47): a read-only transaction
// scopes reads normally, but the database rejects a write
// attempted after spoofing the provider GUC, and the targeted
// row is unchanged afterwards. Reads under a spoofed GUC
// remain possible (same GUC boundary as WithTx); the
// read-only transaction closes the write side only.
func TestIntegrationReadOnlyTxBlocksSpoofedWrite(t *testing.T) {
	super, app, _ := itSetup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Normal read-only provider transaction: scoped reads work.
	err := tenanttx.WithTxReadOnly(ctx, app, itAdmin1Claims(), func(tx *sql.Tx) error {
		if n := itCountTx(t, ctx, tx, "SELECT count(*) FROM clusters"); n != 2 {
			t.Errorf("read-only provider1 clusters = %d, want 2", n)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithTxReadOnly provider1: %v", err)
	}

	// Spoofed write attempt: the read-only transaction makes
	// PostgreSQL itself reject the UPDATE.
	err = tenanttx.WithTxReadOnly(ctx, app, itAdmin1Claims(), func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "SELECT set_config('app.provider_id', $1, true)", itProvider2); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "UPDATE clusters SET name = 'cluster-2-pwned' WHERE id = $1", itCluster3)
		return err
	})
	if err == nil {
		t.Error("spoofed UPDATE inside read-only transaction: err = nil, want database rejection of the write")
	}

	var name string
	if err := super.QueryRowContext(ctx, "SELECT name FROM clusters WHERE id = $1", itCluster3).Scan(&name); err != nil {
		t.Fatalf("verify row unchanged via setup connection: %v", err)
	}
	if name != "cluster-2" {
		t.Errorf("provider2 cluster name after read-only spoof attempt = %q, want cluster-2 (unchanged)", name)
	}

	// Viewer isolation through the read-only variant.
	err = tenanttx.WithTxReadOnly(ctx, app, itViewerClaims(), func(tx *sql.Tx) error {
		if n := itCountTx(t, ctx, tx, "SELECT count(*) FROM clusters"); n != 1 {
			t.Errorf("read-only viewer clusters = %d, want 1 (own customer only)", n)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithTxReadOnly viewer: %v", err)
	}
}
