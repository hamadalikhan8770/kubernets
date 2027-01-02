// Package authz provides centralized role-based access control
// for the API (KUB-42, slice 4 of KUB-9). Authorization is a
// pure function of the verified identity (auth.Claims) and an
// explicit permission allowlist: routes declare the permission
// they require via Require and never compare role strings in
// handlers.
//
// Identity is read only through auth.ClaimsFromContext, which
// only the KUB-40 authentication middleware can populate, and
// only after successful OIDC verification. Headers, query
// parameters and request bodies are never consulted, so
// client-supplied role or identity values cannot escalate
// access.
//
// Failure semantics fail closed at every layer. A missing or
// unverifiable identity is an authentication failure: the auth
// middleware answers 401 before authz runs, and Require also
// answers the same generic 401 if claims are absent from the
// context (defensive; unreachable in correct wiring). An
// authenticated identity whose role is unknown, or which lacks
// the required permission, is unauthorized: 403 with a generic
// body that never reveals role or permission names. Unknown
// roles have no permissions, and an unknown permission is
// denied for every role, so a mistyped permission fails closed
// rather than open. Role matching is exact (no trimming or
// case-folding), which is stricter than the tenanttx layer and
// therefore fails closed on malformed role values.
//
// The role-to-permission matrix is least-privilege and is
// grounded in the KUB-2 personas (Notion “Market Validation”
// page; docs/market-validation-kub-2.md):
//
//   - me.read — every known role may read its own verified
//     identity (the /api/v1/me route). Grounded in the existing
//     route: each persona needs its own identity surface.
//   - reports.read — every known role may read tenant reports
//     and monitoring data: provider_operator for daily
//     monitoring across the provider's customers,
//     customer_viewer for its own tenant only, and
//     provider_admin for review. Grounded in the operator and
//     viewer personas.
//   - provider.administer — provider_admin only: approving the
//     read-only collector, administering OIDC role assignments
//     and the DPA, holding veto. Grounded in the provider
//     admin / security reviewer persona.
//   - data.write — provider_operator only. RECORDED ASSUMPTION
//     (least-privilege, not an approved product requirement):
//     future remediation-tracking mutations (product module 5)
//     are operator actions, with separation of duties — the
//     admin approves but does not operate, and the viewer
//     remains read-only. No write routes exist yet; the
//     permission is defined now so future handlers enforce
//     the boundary from day one. Revisit with product owners.
//
// Tenant scope (provider-wide versus own-customer) is not
// decided here. Permissions control capability; scope is
// enforced by tenanttx.WithTx and PostgreSQL row-level
// security (KUB-43, hardened by KUB-44) from the same verified
// claims, with the database-level kubeservice_viewer role as
// the read-only backstop for viewers. Authorization never
// weakens those layers: handlers must still run database work
// through tenanttx.WithTx, never raw queries.
package authz

import (
	"encoding/json"
	"net/http"

	"github.com/hamadalikhan8770/kubernets/services/api/internal/auth"
)

// Permission is a capability checked by Require. The complete
// set of recognised permissions is the allowlist below; any
// other value is denied for every role.
type Permission string

// Recognised permissions (see the package documentation for the
// role matrix and the basis for each permission).
const (
	PermissionMeRead             Permission = "me.read"
	PermissionReportsRead        Permission = "reports.read"
	PermissionProviderAdminister Permission = "provider.administer"
	PermissionDataWrite          Permission = "data.write"
)

// Verified claim roles recognised by the matrix. These mirror
// the users.role CHECK constraint (migration 000001) and the
// tenanttx role handling; any other role string has no
// permissions.
const (
	RoleProviderAdmin    = "provider_admin"
	RoleProviderOperator = "provider_operator"
	RoleCustomerViewer   = "customer_viewer"
)

// knownPermissions is the permission allowlist. Permissions not
// in this set are denied for every role (default deny), so a
// typo at a Require call site fails closed.
var knownPermissions = map[Permission]bool{
	PermissionMeRead:             true,
	PermissionReportsRead:        true,
	PermissionProviderAdminister: true,
	PermissionDataWrite:          true,
}

// rolePermissions is the least-privilege role-to-permission
// matrix. It is populated once at package init and only ever
// read afterwards, so authorization checks are safe for
// concurrent use without locking. Roles absent from the map
// have no permissions.
var rolePermissions = map[string]map[Permission]bool{
	RoleProviderAdmin: {
		PermissionMeRead:             true,
		PermissionReportsRead:        true,
		PermissionProviderAdminister: true,
	},
	RoleProviderOperator: {
		PermissionMeRead:      true,
		PermissionReportsRead: true,
		PermissionDataWrite:   true,
	},
	RoleCustomerViewer: {
		PermissionMeRead:      true,
		PermissionReportsRead: true,
	},
}

// HasPermission reports whether the verified claims carry the
// permission. It fails closed: nil claims, unknown roles and
// unknown permissions all deny. The decision depends only on
// the claims value, never on request input, and is safe for
// concurrent use.
func HasPermission(claims *auth.Claims, permission Permission) bool {
	if claims == nil {
		return false
	}
	if !knownPermissions[permission] {
		return false
	}
	perms, ok := rolePermissions[claims.Role]
	if !ok {
		return false
	}
	return perms[permission]
}

// Require returns HTTP middleware admitting only requests whose
// verified identity (from auth.ClaimsFromContext) carries the
// permission. Mount it inside (after) the KUB-40 authentication
// middleware, never instead of it:
//
//	auth.Middleware(verifier)(authz.Require(authz.PermissionReportsRead)(handler))
//
// Responses are generic and leak nothing about roles or
// permissions: 401 with an “unauthorized” body when no verified
// claims are present (authentication has not happened or has
// failed), 403 with a “forbidden” body when the identity is
// authenticated but not authorized (unknown role, or role
// lacking the permission). The check is independent of HTTP
// method, path, headers, query parameters and body, so it
// cannot be skipped by varying the request shape.
func Require(permission Permission) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := auth.ClaimsFromContext(r.Context())
			if !ok {
				writeError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			if !HasPermission(claims, permission) {
				writeError(w, http.StatusForbidden, "forbidden")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// writeError writes the single generic rejection body for a
// status, so responses never reveal which authorization check
// failed. The 401 carries WWW-Authenticate: Bearer, matching
// the authentication middleware's failure response.
func writeError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

// HasAnyPermission reports whether the verified claims carry at
// least one of the given permissions. Phase 8 write workflows
// (report generation, remediation tracking) accept
// data.write (operator) or provider.administer (admin): the
// operator runs them day to day and the admin may also act,
// while customer_viewer holds neither and stays read-only. It
// fails closed exactly like HasPermission.
func HasAnyPermission(claims *auth.Claims, permissions ...Permission) bool {
	for _, permission := range permissions {
		if HasPermission(claims, permission) {
			return true
		}
	}
	return false
}

// RequireAny is Require for a set of alternative permissions:
// the request is admitted when the verified identity carries
// at least one of them. Responses stay generic (401 when no
// verified claims, 403 otherwise) and reveal nothing about
// which permission was required.
func RequireAny(permissions ...Permission) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := auth.ClaimsFromContext(r.Context())
			if !ok {
				writeError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			if !HasAnyPermission(claims, permissions...) {
				writeError(w, http.StatusForbidden, "forbidden")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
