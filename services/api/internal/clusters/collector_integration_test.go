//go:build integration

package clusters_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/hamadalikhan8770/kubernets/services/api/internal/auth"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/authz"
	collectorapi "github.com/hamadalikhan8770/kubernets/services/api/internal/collector"
	driftapi "github.com/hamadalikhan8770/kubernets/services/api/internal/drift"
	clusterhealth "github.com/hamadalikhan8770/kubernets/services/api/internal/health"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/modules"
	"github.com/hamadalikhan8770/kubernets/services/collector/contract"
)

func TestIntegrationCollectorCredentialsAndIdempotentIngestion(t *testing.T) {
	db := clSetup(t)
	super := clOpen(t, os.Getenv("TENANTTX_TEST_DATABASE_URL"))

	fixture := newClFixture(t)
	handler := collectorapi.NewHandler(db)
	credentialMux := http.NewServeMux()
	credentialMux.Handle("POST /api/v1/clusters/{clusterID}/collector-credentials",
		auth.Middleware(fixture.verifier)(
			authz.Require(authz.PermissionProviderAdminister)(http.HandlerFunc(handler.CreateCredential))))
	credentialMux.Handle("DELETE /api/v1/clusters/{clusterID}/collector-credentials/{credentialID}",
		auth.Middleware(fixture.verifier)(
			authz.Require(authz.PermissionProviderAdminister)(http.HandlerFunc(handler.RevokeCredential))))
	ingestMux := http.NewServeMux()
	ingestMux.Handle("POST /api/v1/collector/snapshots",
		collectorapi.MachineAuth(http.HandlerFunc(handler.Ingest)))
	healthMux := http.NewServeMux()
	healthMux.Handle("GET /api/v1/clusters/{id}/health",
		auth.Middleware(fixture.verifier)(
			authz.Require(authz.PermissionReportsRead)(clusterhealth.NewHandler(db))))
	driftMux := http.NewServeMux()
	driftMux.Handle("GET /api/v1/clusters/{id}/drift",
		auth.Middleware(fixture.verifier)(
			authz.Require(authz.PermissionReportsRead)(modules.DriftHandler(db))))
	driftMux.Handle("GET /api/v1/clusters/{id}/drift-baselines",
		auth.Middleware(fixture.verifier)(
			authz.Require(authz.PermissionReportsRead)(driftapi.GetBaselineHandler(db))))
	driftMux.Handle("POST /api/v1/clusters/{id}/drift-baselines",
		auth.Middleware(fixture.verifier)(
			authz.Require(authz.PermissionProviderAdminister)(driftapi.CreateBaselineHandler(db))))

	admin := fixture.token(t, "cl-admin-p1", clProvider1, "", "provider_admin")
	operator := fixture.token(t, "cl-operator-p1", clProvider1, "", "provider_operator")
	viewer := fixture.token(t, "cl-viewer-c1a", clProvider1, clCustomer1a, "customer_viewer")
	createPath := "/api/v1/clusters/" + clClusterAlpha + "/collector-credentials"
	baselinePath := "/api/v1/clusters/" + clClusterAlpha + "/drift-baselines"
	baselineBody := `{"deployments":[{"namespace":"default","name":"api","replicas":3,"severity":"critical","containers":[{"name":"main","image":"registry.example/api:v1","env_names":["LOG_LEVEL"]}],"labels":{"app":"api"}},{"namespace":"default","name":"worker","replicas":1}]}`

	t.Run("baseline revisions are validated, provider-admin controlled, and tenant scoped", func(t *testing.T) {
		if got := clDoCollectorRequest(t, driftMux, http.MethodPost, baselinePath, operator, baselineBody).Code; got != http.StatusForbidden {
			t.Fatalf("operator baseline create status = %d, want 403", got)
		}
		if got := clDoCollectorRequest(t, driftMux, http.MethodPost, baselinePath, viewer, baselineBody).Code; got != http.StatusForbidden {
			t.Fatalf("viewer baseline create status = %d, want 403", got)
		}
		unknownField := `{"deployments":[{"namespace":"default","name":"api","replicas":3,"secret":"must-not-be-accepted"}]}`
		if got := clDoCollectorRequest(t, driftMux, http.MethodPost, baselinePath, admin, unknownField).Code; got != http.StatusBadRequest {
			t.Fatalf("baseline with unsupported/sensitive field status = %d, want 400", got)
		}
		created := clDoCollectorRequest(t, driftMux, http.MethodPost, baselinePath, admin, baselineBody)
		if created.Code != http.StatusCreated {
			t.Fatalf("admin baseline create status = %d: %s", created.Code, created.Body.String())
		}
		var response struct {
			Baseline struct {
				Revision    int64 `json:"revision"`
				Deployments []struct {
					Name     string `json:"name"`
					Severity string `json:"severity"`
				} `json:"deployments"`
			} `json:"baseline"`
		}
		if err := json.Unmarshal(created.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		if response.Baseline.Revision != 1 || len(response.Baseline.Deployments) != 2 ||
			response.Baseline.Deployments[0].Name != "api" ||
			response.Baseline.Deployments[0].Severity != "critical" {
			t.Fatalf("created baseline = %+v", response.Baseline)
		}
		secondRevision := clDoCollectorRequest(t, driftMux, http.MethodPost, baselinePath, admin, baselineBody)
		if secondRevision.Code != http.StatusCreated {
			t.Fatalf("second baseline revision status = %d: %s", secondRevision.Code, secondRevision.Body.String())
		}
		if err := json.Unmarshal(secondRevision.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		if response.Baseline.Revision != 2 {
			t.Fatalf("second baseline revision = %d, want 2", response.Baseline.Revision)
		}
		var revisionCount int
		if err := super.QueryRow(`SELECT count(*) FROM configuration_baselines WHERE cluster_id = $1`, clClusterAlpha).Scan(&revisionCount); err != nil || revisionCount != 2 {
			t.Fatalf("stored baseline revisions = %d, err=%v; want immutable revision history of 2", revisionCount, err)
		}
		if got := clDoCollectorRequest(t, driftMux, http.MethodGet, baselinePath, viewer, "").Code; got != http.StatusOK {
			t.Fatalf("same-tenant baseline read status = %d, want 200", got)
		}
		if got := clDoCollectorRequest(t, driftMux, http.MethodGet,
			"/api/v1/clusters/"+clClusterBeta+"/drift-baselines", viewer, "").Code; got != http.StatusNotFound {
			t.Fatalf("sibling-customer baseline read status = %d, want 404", got)
		}
	})

	t.Run("credential issuance is provider-admin only and cluster scoped", func(t *testing.T) {
		if got := clDoCollectorRequest(t, credentialMux, http.MethodPost, createPath, operator, `{}`).Code; got != http.StatusForbidden {
			t.Fatalf("operator issuance status = %d, want 403", got)
		}
		otherProviderPath := "/api/v1/clusters/" + clClusterGamma + "/collector-credentials"
		if got := clDoCollectorRequest(t, credentialMux, http.MethodPost, otherProviderPath, admin, `{}`).Code; got != http.StatusNotFound {
			t.Fatalf("cross-provider issuance status = %d, want 404", got)
		}
		inactiveClusterPath := "/api/v1/clusters/" + clClusterDelta + "/collector-credentials"
		if got := clDoCollectorRequest(t, credentialMux, http.MethodPost, inactiveClusterPath, admin, `{}`).Code; got != http.StatusNotFound {
			t.Fatalf("inactive cluster issuance status = %d, want 404", got)
		}
	})

	issue := issueCollectorCredential(t, credentialMux, admin, createPath)
	idParts := strings.SplitN(strings.TrimPrefix(issue.Credential, "ksc_"), ".", 2)
	if len(idParts) != 2 || idParts[0] != issue.ID {
		t.Fatalf("unexpected credential format: %q", issue.Credential)
	}
	secret, err := base64.RawURLEncoding.DecodeString(idParts[1])
	if err != nil || len(secret) != sha256.Size {
		t.Fatalf("credential secret is not 256-bit base64url: %v", err)
	}
	wantHash := sha256.Sum256(secret)
	var storedHash []byte
	if err := super.QueryRow(`SELECT secret_hash FROM collector_credential_secrets WHERE credential_id = $1`, issue.ID).Scan(&storedHash); err != nil {
		t.Fatalf("read stored credential digest: %v", err)
	}
	if len(storedHash) != sha256.Size || subtle.ConstantTimeCompare(storedHash, wantHash[:]) != 1 {
		t.Fatal("database did not store only the credential SHA-256 digest")
	}
	var appVisibleHash []byte
	if err := db.QueryRow(`SELECT secret_hash FROM collector_credential_secrets WHERE credential_id = $1`, issue.ID).Scan(&appVisibleHash); err == nil {
		t.Fatal("restricted application role can directly read collector credential digests")
	}

	snapshot := integrationCollectorSnapshot(t)
	snapshot.Deployments = []contract.Deployment{
		{
			Namespace: "default", Name: "api", Desired: 2,
			Labels: map[string]string{"app": "api", "extra": "x"},
			Containers: []contract.Container{{
				Name: "main", Image: "registry.example/api:v2",
				EnvNames: []string{"LOG_LEVEL", "DEBUG"},
			}},
		},
		{Namespace: "default", Name: "extra", Desired: 1},
	}
	snapshotBody, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	request := func(token, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/collector/snapshots", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		ingestMux.ServeHTTP(rec, req)
		return rec
	}

	t.Run("valid credential persists a server-derived status and retries idempotently", func(t *testing.T) {
		first := request(issue.Credential, string(snapshotBody))
		if first.Code != http.StatusCreated {
			t.Fatalf("first ingest status = %d: %s", first.Code, first.Body.String())
		}
		var response map[string]any
		if err := json.Unmarshal(first.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		if response["accepted"] != true {
			t.Fatalf("ingest response = %v", response)
		}
		health := clDoCollectorRequest(t, healthMux, http.MethodGet,
			"/api/v1/clusters/"+clClusterAlpha+"/health", admin, "")
		if health.Code != http.StatusOK {
			t.Fatalf("health endpoint status = %d: %s", health.Code, health.Body.String())
		}
		var healthResponse struct {
			Status           string `json:"status"`
			HasSnapshot      bool   `json:"has_snapshot"`
			Stale            bool   `json:"stale"`
			SchemaVersion    int    `json:"schema_version"`
			CollectorVersion string `json:"collector_version"`
		}
		if err := json.Unmarshal(health.Body.Bytes(), &healthResponse); err != nil {
			t.Fatal(err)
		}
		if healthResponse.Status != "degraded" || !healthResponse.HasSnapshot ||
			healthResponse.Stale || healthResponse.SchemaVersion != contract.SchemaVersion ||
			healthResponse.CollectorVersion != snapshot.CollectorVersion {
			t.Fatalf("health response after ingestion = %+v", healthResponse)
		}
		driftResponse := clDoCollectorRequest(t, driftMux, http.MethodGet,
			"/api/v1/clusters/"+clClusterAlpha+"/drift", admin, "")
		if driftResponse.Code != http.StatusOK {
			t.Fatalf("drift endpoint status = %d: %s", driftResponse.Code, driftResponse.Body.String())
		}
		var driftPayload struct {
			Drift []struct {
				Key      string          `json:"finding_key"`
				Status   string          `json:"status"`
				Severity string          `json:"severity"`
				Expected json.RawMessage `json:"expected"`
				Observed json.RawMessage `json:"observed"`
			} `json:"drift"`
		}
		if err := json.Unmarshal(driftResponse.Body.Bytes(), &driftPayload); err != nil {
			t.Fatal(err)
		}
		if len(driftPayload.Drift) != 6 {
			t.Fatalf("drift findings = %d, want replica/image/label/environment mismatches, missing, and unexpected: %+v", len(driftPayload.Drift), driftPayload.Drift)
		}
		wantKeys := map[string]bool{
			"Deployment/default/api/replicas":     true,
			"Deployment/default/api/images":       true,
			"Deployment/default/api/labels":       true,
			"Deployment/default/api/environment":  true,
			"Deployment/default/worker/missing":   true,
			"Deployment/default/extra/unexpected": true,
		}
		for _, finding := range driftPayload.Drift {
			if finding.Status != "open" || !json.Valid(finding.Expected) || !json.Valid(finding.Observed) {
				t.Errorf("finding lacks open status/evidence: %+v", finding)
			}
			if !wantKeys[finding.Key] {
				t.Errorf("unexpected drift finding key %q", finding.Key)
			}
			delete(wantKeys, finding.Key)
		}
		if len(wantKeys) != 0 {
			t.Fatalf("missing drift finding keys: %v", wantKeys)
		}
		if !strings.Contains(driftResponse.Body.String(), "registry.example/api:v1") ||
			!strings.Contains(driftResponse.Body.String(), "registry.example/api:v2") {
			t.Fatalf("images evidence missing from drift response: %s", driftResponse.Body.String())
		}
		if got := clDoCollectorRequest(t, healthMux, http.MethodGet,
			"/api/v1/clusters/"+clClusterBeta+"/health", viewer, "").Code; got != http.StatusNotFound {
			t.Fatalf("viewer cross-customer health status = %d, want 404", got)
		}
		retry := request(issue.Credential, string(snapshotBody))
		if retry.Code != http.StatusNoContent {
			t.Fatalf("idempotent retry status = %d: %s", retry.Code, retry.Body.String())
		}

		conflicting := snapshot
		conflicting.Nodes = []contract.Node{{Name: "node-1", Ready: true}}
		conflictBody, err := json.Marshal(conflicting)
		if err != nil {
			t.Fatal(err)
		}
		conflict := request(issue.Credential, string(conflictBody))
		if conflict.Code != http.StatusConflict {
			t.Fatalf("conflicting retry status = %d, want 409: %s", conflict.Code, conflict.Body.String())
		}

		var count int
		var status string
		err = super.QueryRow(`
			SELECT count(*), max(status)
			FROM cluster_health_snapshots
			WHERE cluster_id = $1 AND collection_id = $2`,
			clClusterAlpha, snapshot.CollectionID).Scan(&count, &status)
		if err != nil || count != 1 || status != "degraded" {
			t.Fatalf("persisted count/status = %d/%q, err=%v; want one degraded snapshot", count, status, err)
		}

		matchingSnapshot := snapshot
		matchingSnapshot.CollectionID, err = contract.NewCollectionID()
		if err != nil {
			t.Fatal(err)
		}
		matchingSnapshot.CollectedAt = time.Now().UTC().Add(2 * time.Second)
		matchingSnapshot.Deployments = []contract.Deployment{
			{
				Namespace: "default", Name: "api", Desired: 3,
				Labels: map[string]string{"app": "api"},
				Containers: []contract.Container{{
					Name: "main", Image: "registry.example/api:v1",
					EnvNames: []string{"LOG_LEVEL"},
				}},
			},
			{Namespace: "default", Name: "worker", Desired: 1},
		}
		matchingBody, err := json.Marshal(matchingSnapshot)
		if err != nil {
			t.Fatal(err)
		}
		if got := request(issue.Credential, string(matchingBody)).Code; got != http.StatusCreated {
			t.Fatalf("matching snapshot ingest status = %d", got)
		}
		var openFindings int
		if err := super.QueryRow(`SELECT count(*) FROM configuration_drift WHERE cluster_id = $1 AND status = 'open'`, clClusterAlpha).Scan(&openFindings); err != nil || openFindings != 0 {
			t.Fatalf("open findings after matching snapshot = %d, err=%v; want 0", openFindings, err)
		}

		reopenedSnapshot := matchingSnapshot
		reopenedSnapshot.CollectionID, err = contract.NewCollectionID()
		if err != nil {
			t.Fatal(err)
		}
		reopenedSnapshot.CollectedAt = time.Now().UTC().Add(3 * time.Second)
		reopenedSnapshot.Deployments[0].Desired = 2
		reopenedBody, err := json.Marshal(reopenedSnapshot)
		if err != nil {
			t.Fatal(err)
		}
		if got := request(issue.Credential, string(reopenedBody)).Code; got != http.StatusCreated {
			t.Fatalf("reopened snapshot ingest status = %d", got)
		}
		var reopenCount int
		var reopenedStatus string
		if err := super.QueryRow(`
			SELECT status, reopen_count FROM configuration_drift
			 WHERE cluster_id = $1 AND finding_key = 'Deployment/default/api/replicas'`,
			clClusterAlpha).Scan(&reopenedStatus, &reopenCount); err != nil || reopenedStatus != "open" || reopenCount != 1 {
			t.Fatalf("reopened finding = status %q reopen_count %d err=%v; want open/1", reopenedStatus, reopenCount, err)
		}

		outOfOrderSnapshot := matchingSnapshot
		outOfOrderSnapshot.CollectionID, err = contract.NewCollectionID()
		if err != nil {
			t.Fatal(err)
		}
		outOfOrderSnapshot.CollectedAt = snapshot.CollectedAt
		outOfOrderBody, err := json.Marshal(outOfOrderSnapshot)
		if err != nil {
			t.Fatal(err)
		}
		if got := request(issue.Credential, string(outOfOrderBody)).Code; got != http.StatusCreated {
			t.Fatalf("out-of-order snapshot ingest status = %d", got)
		}
		if err := super.QueryRow(`
			SELECT status, reopen_count FROM configuration_drift
			 WHERE cluster_id = $1 AND finding_key = 'Deployment/default/api/replicas'`,
			clClusterAlpha).Scan(&reopenedStatus, &reopenCount); err != nil || reopenedStatus != "open" || reopenCount != 1 {
			t.Fatalf("older snapshot changed latest finding = status %q reopen_count %d err=%v; want open/1", reopenedStatus, reopenCount, err)
		}

		equalTimestampSnapshot := matchingSnapshot
		equalTimestampSnapshot.CollectedAt = time.Now().UTC().Add(4 * time.Second)
		equalTimestampSnapshot.CollectionID = "ffffffff-ffff-4fff-8fff-ffffffffffff"
		equalTimestampSnapshot.Deployments[0].Desired = 3
		equalTimestampSnapshotBody, err := json.Marshal(equalTimestampSnapshot)
		if err != nil {
			t.Fatal(err)
		}
		if got := request(issue.Credential, string(equalTimestampSnapshotBody)).Code; got != http.StatusCreated {
			t.Fatalf("first equal-timestamp snapshot ingest status = %d", got)
		}

		equalTimestampSnapshot.CollectionID = "00000000-0000-4000-8000-000000000001"
		equalTimestampSnapshot.Deployments[0].Desired = 2
		equalTimestampSnapshotBody, err = json.Marshal(equalTimestampSnapshot)
		if err != nil {
			t.Fatal(err)
		}
		if got := request(issue.Credential, string(equalTimestampSnapshotBody)).Code; got != http.StatusCreated {
			t.Fatalf("second equal-timestamp snapshot ingest status = %d", got)
		}
		if err := super.QueryRow(`
			SELECT status, reopen_count FROM configuration_drift
			 WHERE cluster_id = $1 AND finding_key = 'Deployment/default/api/replicas'`,
			clClusterAlpha).Scan(&reopenedStatus, &reopenCount); err != nil || reopenedStatus != "open" || reopenCount != 2 {
			t.Fatalf("latest equal-timestamp snapshot finding = status %q reopen_count %d err=%v; want open/2", reopenedStatus, reopenCount, err)
		}
	})

	t.Run("request cannot choose tenant scope or unsupported schema", func(t *testing.T) {
		unknownField := strings.TrimSuffix(string(snapshotBody), "}") + `,"provider_id":"` + clProvider2 + `"}`
		if got := request(issue.Credential, unknownField).Code; got != http.StatusBadRequest {
			t.Fatalf("tenant-injection status = %d, want 400", got)
		}
		// Sensitive-field exclusion: an env VALUE field inside a
		// container must be rejected by strict decoding — values
		// are never collected, persisted, or compared.
		envValueField := strings.Replace(string(snapshotBody),
			`"image":"registry.example/api:v2"`,
			`"image":"registry.example/api:v2","value":"must-not-persist"`, 1)
		if envValueField == string(snapshotBody) {
			t.Fatal("test setup: snapshot body does not contain the container image to tamper")
		}
		if got := request(issue.Credential, envValueField).Code; got != http.StatusBadRequest {
			t.Fatalf("env-value injection status = %d, want 400", got)
		}
		unsupported := snapshot
		unsupported.SchemaVersion++
		body, err := json.Marshal(unsupported)
		if err != nil {
			t.Fatal(err)
		}
		if got := request(issue.Credential, string(body)).Code; got != http.StatusBadRequest {
			t.Fatalf("unsupported schema status = %d, want 400", got)
		}
	})

	t.Run("malformed and oversized requests fail closed", func(t *testing.T) {
		if got := request("malformed", string(snapshotBody)).Code; got != http.StatusUnauthorized {
			t.Fatalf("malformed credential status = %d, want 401", got)
		}
		wrongSecret := issue.Credential
		if strings.HasSuffix(wrongSecret, "A") {
			wrongSecret = strings.TrimSuffix(wrongSecret, "A") + "B"
		} else {
			wrongSecret += "A"
		}
		if got := request(wrongSecret, string(snapshotBody)).Code; got != http.StatusUnauthorized {
			t.Fatalf("wrong secret status = %d, want 401", got)
		}
		oversized := request(issue.Credential, strings.Repeat("x", contract.MaxSnapshotBytes+1))
		if oversized.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversized request status = %d, want 413", oversized.Code)
		}
	})

	t.Run("revocation and expiry take effect immediately", func(t *testing.T) {
		revokePath := createPath + "/" + issue.ID
		if got := clDoCollectorRequest(t, credentialMux, http.MethodDelete, revokePath, admin, "").Code; got != http.StatusNoContent {
			t.Fatalf("revoke status = %d", got)
		}
		if got := request(issue.Credential, string(snapshotBody)).Code; got != http.StatusUnauthorized {
			t.Fatalf("revoked credential ingest status = %d, want 401", got)
		}

		expiring := issueCollectorCredential(t, credentialMux, admin, createPath)
		clExec(t, super, `UPDATE collector_credentials
			SET created_at = now() - interval '2 seconds',
				expires_at = now() - interval '1 second'
			WHERE id = $1`, expiring.ID)
		if got := request(expiring.Credential, string(snapshotBody)).Code; got != http.StatusUnauthorized {
			t.Fatalf("expired credential ingest status = %d, want 401", got)
		}
	})

	t.Run("collector endpoint rejects methods and query-based scope", func(t *testing.T) {
		get := httptest.NewRequest(http.MethodGet, "/api/v1/collector/snapshots", nil)
		getRec := httptest.NewRecorder()
		ingestMux.ServeHTTP(getRec, get)
		if getRec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("GET status = %d, want 405", getRec.Code)
		}
		queryReq := httptest.NewRequest(http.MethodPost, "/api/v1/collector/snapshots?customer_id="+clCustomer1a, bytes.NewReader(snapshotBody))
		queryReq.Header.Set("Authorization", "Bearer "+issue.Credential)
		queryReq.Header.Set("Content-Type", "application/json")
		queryRec := httptest.NewRecorder()
		ingestMux.ServeHTTP(queryRec, queryReq)
		if queryRec.Code != http.StatusBadRequest {
			t.Fatalf("query scope status = %d, want 400", queryRec.Code)
		}
	})
}

type issuedCollectorCredential struct {
	ID         string    `json:"id"`
	ClusterID  string    `json:"cluster_id"`
	ExpiresAt  time.Time `json:"expires_at"`
	Credential string    `json:"credential"`
}

func issueCollectorCredential(t *testing.T, handler http.Handler, admin, path string) issuedCollectorCredential {
	t.Helper()
	rec := clDoCollectorRequest(t, handler, http.MethodPost, path, admin, `{}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("issue credential returned %d: %s", rec.Code, rec.Body.String())
	}
	var result issuedCollectorCredential
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.ClusterID != clClusterAlpha || result.Credential == "" {
		t.Fatalf("issued credential response = %+v", result)
	}
	return result
}

func clDoCollectorRequest(t *testing.T, handler http.Handler, method, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func integrationCollectorSnapshot(t *testing.T) contract.Snapshot {
	t.Helper()
	collectionID, err := contract.NewCollectionID()
	if err != nil {
		t.Fatal(err)
	}
	return contract.Snapshot{
		SchemaVersion:    contract.SchemaVersion,
		CollectionID:     collectionID,
		CollectedAt:      time.Now().UTC(),
		CollectorVersion: "integration-test",
		Nodes:            []contract.Node{{Name: "node-1", Ready: false}},
		Pods:             []contract.Pod{},
		Deployments:      []contract.Deployment{},
		Events:           []contract.Event{},
	}
}
