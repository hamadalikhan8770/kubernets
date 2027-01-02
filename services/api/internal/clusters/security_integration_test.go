//go:build integration

package clusters_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hamadalikhan8770/kubernets/services/api/internal/auth"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/authz"
	collectorapi "github.com/hamadalikhan8770/kubernets/services/api/internal/collector"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/modules"
	"github.com/hamadalikhan8770/kubernets/services/collector/contract"
)

type securityWireFinding struct {
	ID                string          `json:"id"`
	CheckID           string          `json:"check_id"`
	Category          string          `json:"category"`
	Severity          string          `json:"severity"`
	Title             string          `json:"title"`
	ResourceKind      string          `json:"resource_kind"`
	ResourceNamespace string          `json:"resource_namespace"`
	ResourceName      string          `json:"resource_name"`
	Details           json.RawMessage `json:"details"`
	Status            string          `json:"status"`
	DetectedAt        time.Time       `json:"detected_at"`
	LastSeenAt        time.Time       `json:"last_seen_at"`
	ResolvedAt        *time.Time      `json:"resolved_at"`
	ReopenCount       int             `json:"reopen_count"`
}

func secBool(v bool) *bool   { return &v }
func secInt(v int64) *int64  { return &v }

func secHardenedContainer() contract.PodContainerSecurity {
	return contract.PodContainerSecurity{
		Name:                     "main",
		Image:                    "registry.example/api:v1.2.3@sha256:abcdef0123",
		Privileged:               secBool(false),
		RunAsUser:                secInt(10001),
		AllowPrivilegeEscalation: secBool(false),
		ReadOnlyRootFilesystem:   secBool(true),
		HasReadinessProbe:        true,
		HasLivenessProbe:         true,
		HasRequests:              true,
		HasLimits:                true,
	}
}

func secPod(name string, hardened bool) contract.Pod {
	pod := contract.Pod{
		Namespace: "default", Name: name, Phase: "Running", Ready: true,
		ServiceAccount: "api-sa",
	}
	if hardened {
		pod.Security = &contract.PodSecurity{
			AutomountSAToken: secBool(false),
			RunAsNonRoot:     secBool(true),
			Containers:       []contract.PodContainerSecurity{secHardenedContainer()},
		}
	} else {
		pod.Security = &contract.PodSecurity{
			HostNetwork: true,
			Containers: []contract.PodContainerSecurity{{
				Name:            "main",
				Image:           "nginx",
				Privileged:      secBool(true),
				CapabilitiesAdd: []string{"SYS_ADMIN", "sys_ptrace"},
			}},
		}
	}
	return pod
}

func secSnapshot(t *testing.T, at time.Time, capable bool, pods ...contract.Pod) contract.Snapshot {
	t.Helper()
	collectionID, err := contract.NewCollectionID()
	if err != nil {
		t.Fatal(err)
	}
	return contract.Snapshot{
		SchemaVersion:    contract.SchemaVersion,
		CollectionID:     collectionID,
		CollectedAt:      at,
		CollectorVersion: "security-integration-test",
		SecurityMetadata: capable,
		Nodes:            []contract.Node{{Name: "node-1", Ready: true}},
		Pods:             pods,
		Deployments:      []contract.Deployment{},
		Events:           []contract.Event{},
	}
}

// TestIntegrationSecurityFindingsLifecycle drives the real
// ingest path: a capable snapshot creates findings only for
// the unrestricted pod, a fixed pod resolves them, regressing
// reopens with a counter, and an incapable snapshot neither
// creates nor resolves findings. Tenant scope is asserted at
// every step through the real SecurityHandler.
func TestIntegrationSecurityFindingsLifecycle(t *testing.T) {
	db := clSetup(t)

	fixture := newClFixture(t)
	handler := collectorapi.NewHandler(db)
	credentialMux := http.NewServeMux()
	credentialMux.Handle("POST /api/v1/clusters/{clusterID}/collector-credentials",
		auth.Middleware(fixture.verifier)(
			authz.Require(authz.PermissionProviderAdminister)(http.HandlerFunc(handler.CreateCredential))))
	ingestMux := http.NewServeMux()
	ingestMux.Handle("POST /api/v1/collector/snapshots",
		collectorapi.MachineAuth(http.HandlerFunc(handler.Ingest)))
	securityMux := http.NewServeMux()
	securityMux.Handle("GET /api/v1/clusters/{id}/security",
		auth.Middleware(fixture.verifier)(authz.Require(authz.PermissionReportsRead)(modules.SecurityHandler(db))))

	admin := fixture.token(t, "cl-admin-p1", clProvider1, "", "provider_admin")
	viewer := fixture.token(t, "cl-viewer-c1a", clProvider1, clCustomer1a, "customer_viewer")
	createPath := "/api/v1/clusters/" + clClusterAlpha + "/collector-credentials"
	issue := issueCollectorCredential(t, credentialMux, admin, createPath)
	securityPath := "/api/v1/clusters/" + clClusterAlpha + "/security"

	ingest := func(snapshot contract.Snapshot) {
		t.Helper()
		body, err := json.Marshal(snapshot)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/collector/snapshots", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+issue.Credential)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		ingestMux.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("ingest status = %d: %s", rec.Code, rec.Body.String())
		}
	}
	findings := func(token, path string) ([]securityWireFinding, int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		securityMux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			return nil, rec.Code
		}
		var payload struct {
			Findings []securityWireFinding `json:"security"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatalf("decode security payload: %v (%s)", err, rec.Body.String())
		}
		return payload.Findings, rec.Code
	}
	byCheck := func(list []securityWireFinding, checkID, resource string) *securityWireFinding {
		for i := range list {
			if list[i].CheckID == checkID && list[i].ResourceName == resource {
				return &list[i]
			}
		}
		return nil
	}

	base := time.Now().UTC().Add(-12 * time.Minute)

	t.Run("capable snapshot creates findings only for the unrestricted pod", func(t *testing.T) {
		ingest(secSnapshot(t, base, true, secPod("bad-0", false), secPod("good-0", true)))
		list, code := findings(admin, securityPath)
		if code != http.StatusOK {
			t.Fatalf("security read status = %d", code)
		}
		expected := []string{
			"KSR-PRIV-001", "KSR-HOST-001", "KSR-CAP-001", "KSR-ROOT-001",
			"KSR-ESC-001", "KSR-SA-001", "KSR-IMG-001", "KSR-PROBE-001",
			"KSR-PROBE-002", "KSR-RES-001", "KSR-ROFS-001",
		}
		if len(list) != len(expected) {
			t.Fatalf("findings = %d, want %d: %+v", len(list), len(expected), list)
		}
		for _, checkID := range expected {
			finding := byCheck(list, checkID, "bad-0")
			if finding == nil {
				t.Fatalf("missing %s for bad-0 in %+v", checkID, list)
			}
			if finding.Status != "open" || finding.ResolvedAt != nil || finding.ReopenCount != 0 {
				t.Fatalf("%s lifecycle = status %q resolved %v reopen %d", checkID, finding.Status, finding.ResolvedAt, finding.ReopenCount)
			}
			if finding.ResourceKind != "Pod" || finding.ResourceNamespace != "default" {
				t.Fatalf("%s resource = %q %q/%q", checkID, finding.ResourceKind, finding.ResourceNamespace, finding.ResourceName)
			}
			var details struct {
				CatalogueVersion string `json:"catalogue_version"`
			}
			if err := json.Unmarshal(finding.Details, &details); err != nil || details.CatalogueVersion == "" {
				t.Fatalf("%s details missing catalogue version: %v %s", checkID, err, finding.Details)
			}
		}
		if byCheck(list, "KSR-PRIV-001", "good-0") != nil {
			t.Fatal("hardened pod produced a finding")
		}
	})

	t.Run("fixing the pod resolves its findings", func(t *testing.T) {
		ingest(secSnapshot(t, base.Add(2*time.Minute), true, secPod("bad-0", true), secPod("good-0", true)))
		list, _ := findings(admin, securityPath)
		finding := byCheck(list, "KSR-PRIV-001", "bad-0")
		if finding == nil {
			t.Fatal("privilege finding disappeared instead of resolving")
		}
		if finding.Status != "resolved" || finding.ResolvedAt == nil {
			t.Fatalf("finding after fix = status %q resolved_at %v, want resolved with timestamp", finding.Status, finding.ResolvedAt)
		}
		if !finding.ResolvedAt.Equal(base.Add(2*time.Minute).Truncate(time.Microsecond)) {
			t.Fatalf("resolved_at = %v, want snapshot collection time %v", finding.ResolvedAt, base.Add(2*time.Minute).Truncate(time.Microsecond))
		}
	})

	t.Run("regressing reopens with counter and original detected_at", func(t *testing.T) {
		ingest(secSnapshot(t, base.Add(4*time.Minute), true, secPod("bad-0", false), secPod("good-0", true)))
		list, _ := findings(admin, securityPath)
		finding := byCheck(list, "KSR-PRIV-001", "bad-0")
		if finding == nil {
			t.Fatal("privilege finding missing after regression")
		}
		if finding.Status != "open" || finding.ReopenCount != 1 {
			t.Fatalf("reopened finding = status %q reopen_count %d, want open/1", finding.Status, finding.ReopenCount)
		}
		if !finding.DetectedAt.Equal(base.Truncate(time.Microsecond)) {
			t.Fatalf("detected_at = %v, want original %v", finding.DetectedAt, base.Truncate(time.Microsecond))
		}
	})

	t.Run("incapable snapshot neither creates nor resolves findings", func(t *testing.T) {
		sneaky := contract.Pod{Namespace: "default", Name: "sneaky-0", Phase: "Running", Ready: true}
		ingest(secSnapshot(t, base.Add(6*time.Minute), false, sneaky))
		list, _ := findings(admin, securityPath)
		if finding := byCheck(list, "KSR-PRIV-001", "bad-0"); finding == nil || finding.Status != "open" {
			t.Fatalf("incapable snapshot changed lifecycle: %+v", finding)
		}
		for _, finding := range list {
			if finding.ResourceName == "sneaky-0" {
				t.Fatalf("incapable snapshot produced finding: %+v", finding)
			}
		}
	})

	t.Run("tenant scope and authentication are enforced", func(t *testing.T) {
		if _, code := findings(viewer, securityPath); code != http.StatusOK {
			t.Fatalf("same-customer viewer status = %d, want 200", code)
		}
		if list, _ := findings(viewer, "/api/v1/clusters/"+clClusterBeta+"/security"); len(list) != 0 {
			t.Fatal("sibling-customer cluster findings exposed")
		}
		if list, _ := findings(admin, "/api/v1/clusters/"+clClusterGamma+"/security"); len(list) != 0 {
			t.Fatal("cross-provider cluster findings exposed")
		}
		if _, code := findings("", securityPath); code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated status = %d, want 401", code)
		}
	})
}
