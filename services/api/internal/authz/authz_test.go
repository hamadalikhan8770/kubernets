package authz

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hamadalikhan8770/kubernets/services/api/internal/auth"
)

// TestHasPermissionMatrix pins the complete least-privilege
// role-to-permission matrix (KUB-42). Every cell is asserted,
// including the denials that separate the roles:
// provider_admin administers but does not operate,
// provider_operator operates but does not administer, and
// customer_viewer is read-only.
func TestHasPermissionMatrix(t *testing.T) {
	known := []Permission{
		PermissionMeRead,
		PermissionReportsRead,
		PermissionProviderAdminister,
		PermissionDataWrite,
	}
	// want[role][permission] — the documented KUB-42 matrix.
	want := map[string]map[Permission]bool{
		RoleProviderAdmin: {
			PermissionMeRead:             true,
			PermissionReportsRead:        true,
			PermissionProviderAdminister: true,
			PermissionDataWrite:          false,
		},
		RoleProviderOperator: {
			PermissionMeRead:             true,
			PermissionReportsRead:        true,
			PermissionProviderAdminister: false,
			PermissionDataWrite:          true,
		},
		RoleCustomerViewer: {
			PermissionMeRead:             true,
			PermissionReportsRead:        true,
			PermissionProviderAdminister: false,
			PermissionDataWrite:          false,
		},
	}
	for role, perms := range want {
		for _, p := range known {
			if got := HasPermission(&auth.Claims{Role: role}, p); got != perms[p] {
				t.Errorf("HasPermission(role=%q, permission=%q) = %v, want %v", role, p, got, perms[p])
			}
		}
	}
}

// TestHasPermissionDefaultDeny proves unknown roles and unknown
// permissions are denied for everyone: a role string minted by
// an IdP that the matrix does not recognise gets nothing, and a
// mistyped permission fails closed even for provider_admin.
// Matching is exact — case variants and padded values are
// unknown roles, not near-misses we should accept.
func TestHasPermissionDefaultDeny(t *testing.T) {
	known := []Permission{
		PermissionMeRead,
		PermissionReportsRead,
		PermissionProviderAdminister,
		PermissionDataWrite,
	}
	unknownRoles := []string{
		"",
		"superadmin",
		"admin",
		"root",
		"Provider_Admin",
		"PROVIDER_ADMIN",
		"provider_admin ",
		" provider_admin",
		"provider-admin",
		"customer_viewer\n",
	}
	for _, role := range unknownRoles {
		for _, p := range known {
			if HasPermission(&auth.Claims{Role: role}, p) {
				t.Errorf("HasPermission(unknown role=%q, permission=%q) = true, want false (default deny)", role, p)
			}
		}
	}

	// Unknown permissions deny every known role, including admin.
	unknownPerms := []Permission{"", "bogus.permission", "me.write", "reports.write", "provider.admin", "ME.READ", "me.read "}
	for _, role := range []string{RoleProviderAdmin, RoleProviderOperator, RoleCustomerViewer} {
		for _, p := range unknownPerms {
			if HasPermission(&auth.Claims{Role: role}, p) {
				t.Errorf("HasPermission(role=%q, unknown permission=%q) = true, want false (default deny)", role, p)
			}
		}
	}

	// Nil claims deny everything.
	for _, p := range known {
		if HasPermission(nil, p) {
			t.Errorf("HasPermission(nil, %q) = true, want false", p)
		}
	}
}

// TestRequireWithoutClaimsFails401 proves the middleware
// fails closed when it runs without verified claims in the
// context (i.e. authentication never happened): generic 401,
// next handler never runs, for any HTTP method. Authenticated
// but unauthorized requests (403) are covered end-to-end in
// cmd/server tests with real tokens, because only the auth
// middleware can place claims in the context.
func TestRequireWithoutClaimsFails401(t *testing.T) {
	methods := []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}
	for _, perm := range []Permission{PermissionMeRead, PermissionProviderAdminister, PermissionDataWrite, Permission("bogus.permission")} {
		for _, method := range methods {
			called := false
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called = true
			})
			handler := Require(perm)(next)
			req := httptest.NewRequest(method, "/anything", nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("Require(%q) %s without claims: status = %d, want 401", perm, method, rec.Code)
			}
			if called {
				t.Errorf("Require(%q) %s without claims: next handler ran, want fail-closed", perm, method)
			}
			if body := rec.Body.String(); body != "{\"error\":\"unauthorized\"}\n" {
				t.Errorf("Require(%q) %s without claims: body = %q, want generic unauthorized body", perm, method, body)
			}
			if got := rec.Header().Get("WWW-Authenticate"); got != "Bearer" {
				t.Errorf("Require(%q) %s without claims: WWW-Authenticate = %q, want Bearer", perm, method, got)
			}
		}
	}
}
