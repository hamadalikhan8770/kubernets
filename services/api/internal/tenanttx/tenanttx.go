// Package tenanttx runs database work inside a PostgreSQL
// transaction scoped to the tenant of a verified identity
// (KUB-43, slice 3 of KUB-9).
//
// Identity enters only from auth.Claims produced by the KUB-41
// verifier (via KUB-40 middleware) — never from request input.
// Tenant context is established exclusively with
// transaction-local settings (set_config(..., true) and
// SET LOCAL ROLE), so a pooled connection can never carry one
// tenant's context into another tenant's transaction: commit or
// rollback always discards it. Session-level SET is never used.
//
// The pool MUST connect as the restricted kubeservice_app role:
// WithTx verifies session_user/current_user and the
// non-superuser, non-BYPASSRLS flags before any tenant work and
// fails closed otherwise (ErrUntrustedConnection). Superusers
// and BYPASSRLS roles bypass RLS, so a privileged connection —
// e.g. a pool mistakenly opened with migration/admin credentials
// — must never be accepted as the application pool, even
// cosmetically downgraded with SET LOCAL ROLE (RESET ROLE
// restores the privileged session user). Both tenant GUCs are
// set transaction-locally on every transaction; provider-wide
// sessions explicitly clear app.customer_id to ” so no
// session-level residue can narrow or widen scope.
//
// Security boundary (evaluated in KUB-45; see
// docs/security-tenant-context-evaluation.md): the GUCs protect
// against accidental missing tenant filters in trusted code,
// and transaction-local settings prevent leakage between pooled
// transactions. They do NOT make the tenant context immutable
// against arbitrary SQL executing inside the transaction: any
// statement running under kubeservice_app can call set_config
// and redirect RLS scope for the rest of the transaction
// (reproduced on real PostgreSQL — the GUC-spoof integration
// tests pin this boundary exactly, including which variants
// the tripwire below can and cannot see).
// As a detective control (KUB-47), WithTx re-reads both GUCs
// immediately before commit and rolls back with
// ErrContextTampered if they no longer match what it set. This
// catches tampering left in place at commit — including
// session-level set_config changes — and prevents its writes
// from committing. It cannot detect transient tampering that
// is restored before commit, and it cannot undo cross-tenant
// reads already performed. Read-only work should use
// WithTxReadOnly, whose read-only transaction makes the
// database itself reject writes (even under a spoofed GUC)
// while reads remain within the same boundary.
// Isolation against SQL injection therefore rests on never
// interpolating untrusted input into SQL — parameterized
// queries only — plus least-privilege grants. Do not claim
// injection-resistant isolation from this mechanism.
//
// Identity mapping (recorded decision): the IdP-signed claims
// (provider_id, customer_id, role) are authoritative after
// verification — that is the documented KUB-9 design ("token
// carries provider_id claim"). Inside the scoped transaction the
// helper also verifies membership: the users row for
// (provider_id, oidc_subject = verified sub) must exist and its
// role (and, for customer_viewer, customer) must match the
// claims; missing or mismatched rows fail closed with
// ErrIdentityMismatch. Implications: the trust root is the IdP's
// signing and claim minting (already the middleware trust
// boundary); deleting or changing the DB user row takes effect
// immediately, while claim changes take effect at token expiry;
// provider scope bootstraps from the verified provider claim
// because oidc_subject is unique only per provider. The users
// table remains the lifecycle/audit record (audit actor
// linkage), so identity must be provisioned there (with
// oidc_subject set) for access to work.
package tenanttx

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/hamadalikhan8770/kubernets/services/api/internal/auth"
)

// Fail-closed sentinel errors returned before any work runs.
var (
	ErrInvalidClaims       = errors.New("tenanttx: invalid or missing verified claims")
	ErrIdentityMismatch    = errors.New("tenanttx: verified identity does not match provisioned user")
	ErrUntrustedConnection = errors.New("tenanttx: pool connection is not the restricted kubeservice_app role")
	ErrContextTampered     = errors.New("tenanttx: tenant context GUCs changed during transaction")
)

// appRole is the only database role accepted for the application
// pool (created NOLOGIN by migration 000001; LOGIN is provisioned
// by deployment/local tooling with a non-committed password).
const appRole = "kubeservice_app"

// Verified claim roles recognised here (mirrors the users.role
// CHECK constraint in migration 000001).
const (
	roleProviderAdmin    = "provider_admin"
	roleProviderOperator = "provider_operator"
	roleCustomerViewer   = "customer_viewer"
)

// tenantContext is the validated scoping derived from claims.
// customerID is empty for provider-wide sessions.
type tenantContext struct {
	subject    string
	providerID string
	customerID string
	role       string
	viewer     bool
}

// WithTx runs fn inside one transaction scoped to the tenant in
// claims. It first verifies the pool connection is the
// restricted kubeservice_app identity (see
// verifyAppConnection), establishes transaction-local
// provider/customer context (and, for customer_viewer,
// downgrades to the SELECT-only kubeservice_viewer role),
// verifies the provisioned user row matches the claims, then
// invokes fn with the transaction. Immediately before
// committing it re-reads both tenant GUCs and rolls back with
// ErrContextTampered if they no longer match what it set (the
// package documentation describes exactly what this
// final-value check can and cannot detect). Any failure —
// invalid claims, membership mismatch, context tampering,
// setup or fn error, cancellation — rolls back (the deferred
// rollback is a no-op after a successful commit) and returns
// the error without committing. fn must use the provided
// *sql.Tx for ALL database work; using the *sql.DB directly
// inside fn would bypass the tenant context. Identity is
// taken only from claims (already verified upstream); request
// parameters and headers are never read.
func WithTx(ctx context.Context, db *sql.DB, claims *auth.Claims, fn func(*sql.Tx) error) error {
	return withTx(ctx, db, claims, false, fn)
}

// WithTxReadOnly is WithTx for read-only work: the transaction
// is begun read-only, so the database itself rejects every
// write attempt — including writes attempted after tampering
// with the tenant GUCs mid-transaction (see the package
// documentation and KUB-47). Reads remain subject to the same
// GUC boundary as WithTx; read-only transactions prevent
// cross-tenant writes, not cross-tenant reads under a spoofed
// GUC. Prefer this variant for every handler that only reads.
func WithTxReadOnly(ctx context.Context, db *sql.DB, claims *auth.Claims, fn func(*sql.Tx) error) error {
	return withTx(ctx, db, claims, true, fn)
}

func withTx(ctx context.Context, db *sql.DB, claims *auth.Claims, readOnly bool, fn func(*sql.Tx) error) error {
	if db == nil {
		return errors.New("tenanttx: nil *sql.DB")
	}
	if fn == nil {
		return errors.New("tenanttx: nil work function")
	}
	tc, err := tenantFromClaims(claims)
	if err != nil {
		return err // fail closed before touching the database
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: readOnly})
	if err != nil {
		return fmt.Errorf("tenanttx: begin: %w", err)
	}
	defer tx.Rollback()

	if err := verifyAppConnection(ctx, tx); err != nil {
		return err
	}
	if err := tc.apply(ctx, tx); err != nil {
		return err
	}
	if err := tc.verifyMembership(ctx, tx); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	if err := verifyContextUnchanged(ctx, tx, tc); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("tenanttx: commit: %w", err)
	}
	return nil
}

// verifyContextUnchanged is the final-value tripwire
// (KUB-47): it re-reads both tenant GUCs immediately before
// commit and fails closed if either differs from what apply
// set for this transaction. This detects tampering left in
// place at commit (transaction-local or session-level) and,
// via the deferred rollback, prevents its writes from
// committing. It is a detective control only: tampering that
// is restored before commit is invisible to it, and
// cross-tenant reads already performed cannot be undone. See
// the package documentation for the full boundary.
func verifyContextUnchanged(ctx context.Context, tx *sql.Tx, tc tenantContext) error {
	var providerID, customerID string
	row := tx.QueryRowContext(ctx, `SELECT current_setting('app.provider_id', true), current_setting('app.customer_id', true)`)
	if err := row.Scan(&providerID, &customerID); err != nil {
		return fmt.Errorf("%w: context check: %w", ErrContextTampered, err)
	}
	if providerID != tc.providerID || customerID != tc.customerID {
		return fmt.Errorf("%w: provider_id=%q customer_id=%q, want provider_id=%q customer_id=%q",
			ErrContextTampered, providerID, customerID, tc.providerID, tc.customerID)
	}
	return nil
}

// verifyAppConnection fails closed unless the transaction's
// connection is the restricted application identity:
// session_user and current_user are exactly kubeservice_app and
// that role is neither a superuser nor BYPASSRLS. It runs first
// in every transaction, before tenant GUCs are set and before
// any application work, so a privileged pool (superuser or
// BYPASSRLS — both bypass RLS) can never execute tenant work,
// even if it cosmetically SETs ROLE mid-session: session_user
// always reports the original login role, and RESET ROLE would
// restore it. The customer_viewer downgrade to
// kubeservice_viewer happens later, in apply(), only after this
// baseline verification has passed.
func verifyAppConnection(ctx context.Context, tx *sql.Tx) error {
	var sessionUser, currentUser string
	var isSuper, bypassRLS bool
	row := tx.QueryRowContext(ctx, `SELECT session_user::text, current_user::text, (SELECT rolsuper FROM pg_roles WHERE rolname = session_user::text), (SELECT rolbypassrls FROM pg_roles WHERE rolname = session_user::text)`)
	err := row.Scan(&sessionUser, &currentUser, &isSuper, &bypassRLS)
	if err != nil {
		return fmt.Errorf("%w: identity check: %w", ErrUntrustedConnection, err)
	}
	if sessionUser != appRole || currentUser != appRole {
		return fmt.Errorf("%w: session_user=%q current_user=%q, want %q", ErrUntrustedConnection, sessionUser, currentUser, appRole)
	}
	if isSuper || bypassRLS {
		return fmt.Errorf("%w: role %q is superuser=%v bypassrls=%v", ErrUntrustedConnection, sessionUser, isSuper, bypassRLS)
	}
	return nil
}

// tenantFromClaims validates verified claims into a tenant
// context without touching the database. Provider roles get a
// provider-wide context (any customer_id claim is ignored by
// design); customer_viewer requires both UUIDs.
func tenantFromClaims(claims *auth.Claims) (tenantContext, error) {
	if claims == nil {
		return tenantContext{}, fmt.Errorf("%w: nil claims", ErrInvalidClaims)
	}
	subject := strings.TrimSpace(claims.Subject)
	if subject == "" {
		return tenantContext{}, fmt.Errorf("%w: missing subject", ErrInvalidClaims)
	}
	providerID, ok := parseUUID(strings.TrimSpace(claims.ProviderID))
	if !ok {
		return tenantContext{}, fmt.Errorf("%w: provider_id is not a UUID", ErrInvalidClaims)
	}
	role := strings.TrimSpace(claims.Role)
	switch role {
	case roleProviderAdmin, roleProviderOperator:
		return tenantContext{subject: subject, providerID: providerID, role: role}, nil
	case roleCustomerViewer:
		customerID, ok := parseUUID(strings.TrimSpace(claims.CustomerID))
		if !ok {
			return tenantContext{}, fmt.Errorf("%w: customer_id is not a UUID", ErrInvalidClaims)
		}
		return tenantContext{
			subject:    subject,
			providerID: providerID,
			customerID: customerID,
			role:       role,
			viewer:     true,
		}, nil
	default:
		return tenantContext{}, fmt.Errorf("%w: unsupported role %q", ErrInvalidClaims, claims.Role)
	}
}

// apply establishes transaction-local tenant context. The third
// set_config argument (is_local=true) confines the settings to
// the current transaction; they are discarded on commit or
// rollback and cannot leak to the next user of a pooled
// connection. Both GUCs are always set explicitly: for
// provider-wide sessions tc.customerID is "" and set_config
// stores ”, which app_current_customer() NULLIFs to NULL. This
// overrides any pre-existing session-level app.customer_id for
// the duration of the transaction instead of trusting it.
func (tc tenantContext) apply(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.provider_id', $1, true)`, tc.providerID); err != nil {
		return fmt.Errorf("tenanttx: set provider context: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.customer_id', $1, true)`, tc.customerID); err != nil {
		return fmt.Errorf("tenanttx: set customer context: %w", err)
	}
	if tc.viewer {
		// Downgrade to the SELECT-only viewer role for this
		// transaction only (membership: migration 000005).
		// Read-only is then enforced by database privileges,
		// not only application checks.
		if _, err := tx.ExecContext(ctx, `SET LOCAL ROLE kubeservice_viewer`); err != nil {
			return fmt.Errorf("tenanttx: set viewer role: %w", err)
		}
	}
	return nil
}

// verifyMembership requires a provisioned users row for the
// verified subject within the claimed provider whose role (and,
// for viewers, customer) matches the claims. It runs inside the
// scoped transaction, after any role downgrade, so RLS itself
// scopes the lookup to the claimed tenant.
func (tc tenantContext) verifyMembership(ctx context.Context, tx *sql.Tx) error {
	var providerID string
	var customerID sql.NullString
	var role string
	err := tx.QueryRowContext(ctx,
		`SELECT provider_id, customer_id, role FROM users WHERE provider_id = $1 AND oidc_subject = $2`,
		tc.providerID, tc.subject).Scan(&providerID, &customerID, &role)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: no provisioned user for subject", ErrIdentityMismatch)
	}
	if err != nil {
		return fmt.Errorf("tenanttx: membership lookup: %w", err)
	}
	rowProvider, ok := parseUUID(providerID)
	if !ok || rowProvider != tc.providerID {
		return fmt.Errorf("%w: provider mismatch", ErrIdentityMismatch)
	}
	if role != tc.role {
		return fmt.Errorf("%w: role mismatch: claims %q, provisioned %q", ErrIdentityMismatch, tc.role, role)
	}
	if tc.viewer {
		rowCustomer, ok := parseUUID(customerID.String)
		if !customerID.Valid || !ok || rowCustomer != tc.customerID {
			return fmt.Errorf("%w: customer mismatch", ErrIdentityMismatch)
		}
	}
	return nil
}

// parseUUID reports whether s is a canonical 8-4-4-4-12
// hyphenated UUID and returns it normalised to lowercase. (The
// RLS policy helpers cast the GUCs to uuid; validating here turns
// malformed claims into a clean fail-closed error before any
// query runs.)
func parseUUID(s string) (string, bool) {
	if len(s) != 36 {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return "", false
			}
		default:
			if !isHexDigit(c) {
				return "", false
			}
		}
	}
	return strings.ToLower(s), true
}

func isHexDigit(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')
}
