package drift

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/hamadalikhan8770/kubernets/services/collector/contract"
)

func TestAnalyzeFindsMissingReplicaMismatchAndUnexpectedDeploymentsDeterministically(t *testing.T) {
	baseline := Baseline{Deployments: []DeploymentBaseline{
		{Namespace: "prod", Name: "api", Replicas: 3, Severity: "critical"},
		{Namespace: "prod", Name: "worker", Replicas: 2},
		{Namespace: "prod", Name: "gone", Replicas: 1},
	}}
	snapshot := testSnapshot(
		contract.Deployment{Namespace: "prod", Name: "api", Desired: 2},
		contract.Deployment{Namespace: "prod", Name: "extra", Desired: 4},
	)

	first, err := Analyze(baseline, snapshot, 7)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Analyze(baseline, snapshot, 7)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("analysis changed between identical inputs: %#v != %#v", first, second)
	}
	if len(first) != 4 {
		t.Fatalf("got %d findings, want two missing, one replica mismatch, and one unexpected", len(first))
	}
	wantKeys := []string{
		"Deployment/prod/api/replicas",
		"Deployment/prod/extra/unexpected",
		"Deployment/prod/gone/missing",
		"Deployment/prod/worker/missing",
	}
	for i, finding := range first {
		if finding.Key != wantKeys[i] || finding.BaselineRevision != 7 {
			t.Errorf("finding %d = %+v, want key %q and revision 7", i, finding, wantKeys[i])
		}
		if !json.Valid(finding.Expected) || !json.Valid(finding.Observed) {
			t.Errorf("finding %q has invalid evidence", finding.Key)
		}
	}
	if first[0].Severity != "critical" || first[1].Severity != "warning" {
		t.Fatalf("severity rules not applied: %+v", first)
	}
	normalized, err := NormalizeBaseline(Baseline{Deployments: []DeploymentBaseline{
		{Namespace: "prod", Name: "worker"},
		{Namespace: "prod", Name: "api"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if normalized.Deployments[0].Name != "api" || normalized.Deployments[0].Severity != "warning" {
		t.Fatalf("baseline normalization = %+v, want sorted entries with default severity", normalized)
	}
}

func TestAnalyzeProducesNoFindingsForMatchingBaseline(t *testing.T) {
	findings, err := Analyze(
		Baseline{Deployments: []DeploymentBaseline{{Namespace: "prod", Name: "api", Replicas: 2}}},
		testSnapshot(contract.Deployment{Namespace: "prod", Name: "api", Desired: 2}),
		1,
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("got findings for a matching baseline: %+v", findings)
	}
}

func TestNormalizeBaselineRejectsInvalidOrDuplicateResources(t *testing.T) {
	tests := []struct {
		name     string
		baseline Baseline
	}{
		{name: "negative replicas", baseline: Baseline{Deployments: []DeploymentBaseline{{Namespace: "prod", Name: "api", Replicas: -1}}}},
		{name: "invalid severity", baseline: Baseline{Deployments: []DeploymentBaseline{{Namespace: "prod", Name: "api", Severity: "fatal"}}}},
		{name: "invalid resource name", baseline: Baseline{Deployments: []DeploymentBaseline{{Namespace: "prod", Name: "API"}}}},
		{name: "duplicate resource", baseline: Baseline{Deployments: []DeploymentBaseline{
			{Namespace: "prod", Name: "api"},
			{Namespace: "prod", Name: "api"},
		}}},
		{name: "duplicate container", baseline: Baseline{Deployments: []DeploymentBaseline{{
			Namespace: "prod", Name: "api",
			Containers: []ContainerBaseline{{Name: "main", Image: "img:1"}, {Name: "main", Image: "img:2"}},
		}}},
		{name: "invalid container name", baseline: Baseline{Deployments: []DeploymentBaseline{{
			Namespace: "prod", Name: "api",
			Containers: []ContainerBaseline{{Name: "Main", Image: "img:1"}},
		}}},
		{name: "empty container image", baseline: Baseline{Deployments: []DeploymentBaseline{{
			Namespace: "prod", Name: "api",
			Containers: []ContainerBaseline{{Name: "main"}},
		}}},
		{name: "image with whitespace", baseline: Baseline{Deployments: []DeploymentBaseline{{
			Namespace: "prod", Name: "api",
			Containers: []ContainerBaseline{{Name: "main", Image: "img: 1"}},
		}}},
		{name: "invalid env name", baseline: Baseline{Deployments: []DeploymentBaseline{{
			Namespace: "prod", Name: "api",
			Containers: []ContainerBaseline{{Name: "main", Image: "img:1", EnvNames: []string{"BAD-NAME"}}},
		}}},
		{name: "duplicate env name", baseline: Baseline{Deployments: []DeploymentBaseline{{
			Namespace: "prod", Name: "api",
			Containers: []ContainerBaseline{{Name: "main", Image: "img:1", EnvNames: []string{"MODE", "MODE"}}},
		}}},
		{name: "invalid label key", baseline: Baseline{Deployments: []DeploymentBaseline{{
			Namespace: "prod", Name: "api",
			Labels: map[string]string{"-bad": "x"},
		}}},
		{name: "invalid label value", baseline: Baseline{Deployments: []DeploymentBaseline{{
			Namespace: "prod", Name: "api",
			Labels: map[string]string{"app": strings.Repeat("v", 64)},
		}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := NormalizeBaseline(test.baseline); err == nil {
				t.Fatal("invalid baseline was accepted")
			}
		})
	}
}

func TestAnalyzeComparesImagesLabelsAndEnvironmentNames(t *testing.T) {
	baseline := Baseline{Deployments: []DeploymentBaseline{{
		Namespace: "prod", Name: "api", Replicas: 2,
		Containers: []ContainerBaseline{{
			Name: "main", Image: "registry.example/api:v1",
			EnvNames: []string{"LOG_LEVEL"},
		}},
		Labels: map[string]string{"app": "api"},
	}}}
	snapshot := testSnapshot(contract.Deployment{
		Namespace: "prod", Name: "api", Desired: 2,
		Labels: map[string]string{"app": "api", "extra": "x"},
		Containers: []contract.Container{{
			Name: "main", Image: "registry.example/api:v2",
			EnvNames: []string{"LOG_LEVEL", "DEBUG"},
		}},
	})
	findings, err := Analyze(baseline, snapshot, 3)
	if err != nil {
		t.Fatal(err)
	}
	wantKeys := []string{
		"Deployment/prod/api/environment",
		"Deployment/prod/api/images",
		"Deployment/prod/api/labels",
	}
	if len(findings) != len(wantKeys) {
		t.Fatalf("got %d findings, want %d: %+v", len(findings), len(wantKeys), findings)
	}
	for i, finding := range findings {
		if finding.Key != wantKeys[i] {
			t.Errorf("finding %d key = %q, want %q", i, finding.Key, wantKeys[i])
		}
		if !json.Valid(finding.Expected) || !json.Valid(finding.Observed) {
			t.Errorf("finding %q has invalid evidence", finding.Key)
		}
	}
	images := findings[1]
	if !strings.Contains(string(images.Expected), "registry.example/api:v1") ||
		!strings.Contains(string(images.Observed), "registry.example/api:v2") {
		t.Fatalf("images evidence = expected %s observed %s", images.Expected, images.Observed)
	}
	environment := findings[0]
	if !strings.Contains(string(environment.Expected), "LOG_LEVEL") ||
		!strings.Contains(string(environment.Observed), "DEBUG") {
		t.Fatalf("environment evidence = expected %s observed %s", environment.Expected, environment.Observed)
	}
}

func TestAnalyzeLegacyBaselineLeavesNewFieldsUnmanaged(t *testing.T) {
	// Stored replica-only baselines (pre-expansion JSON without
	// containers/labels keys) must remain valid and must not gain
	// image/label/environment findings.
	var baseline Baseline
	legacy := []byte(`{"deployments":[{"namespace":"prod","name":"api","replicas":2,"severity":"critical"}]}`)
	if err := json.Unmarshal(legacy, &baseline); err != nil {
		t.Fatal(err)
	}
	snapshot := testSnapshot(contract.Deployment{
		Namespace: "prod", Name: "api", Desired: 2,
		Labels:     map[string]string{"app": "changed"},
		Containers: []contract.Container{{Name: "main", Image: "registry.example/api:v9", EnvNames: []string{"NEW_VAR"}}},
	})
	findings, err := Analyze(baseline, snapshot, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("legacy baseline produced findings for unmanaged fields: %+v", findings)
	}
}

func TestAnalyzePresentEmptyLabelsExpectNoLabels(t *testing.T) {
	baseline := Baseline{Deployments: []DeploymentBaseline{{
		Namespace: "prod", Name: "api", Replicas: 1,
		Labels: map[string]string{},
	}}}
	snapshot := testSnapshot(contract.Deployment{
		Namespace: "prod", Name: "api", Desired: 1,
		Labels: map[string]string{"app": "api"},
	})
	findings, err := Analyze(baseline, snapshot, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].Key != "Deployment/prod/api/labels" {
		t.Fatalf("findings = %+v, want single labels finding", findings)
	}
	if string(findings[0].Expected) != "{}" {
		t.Fatalf("expected evidence = %s, want {}", findings[0].Expected)
	}
}

func TestAnalyzeRejectsInvalidSnapshotConfiguration(t *testing.T) {
	baseline := Baseline{Deployments: []DeploymentBaseline{{Namespace: "prod", Name: "api", Replicas: 1}}}
	invalid := []contract.Deployment{
		{Namespace: "prod", Name: "api", Desired: 1, Containers: []contract.Container{
			{Name: "main", Image: "img:1"}, {Name: "main", Image: "img:2"},
		}},
		{Namespace: "prod", Name: "api", Desired: 1, Containers: []contract.Container{
			{Name: "main", Image: "img:1", EnvNames: []string{"1BAD"}},
		}},
		{Namespace: "prod", Name: "api", Desired: 1, Labels: map[string]string{"-bad": "x"}},
	}
	for i, deployment := range invalid {
		if _, err := Analyze(baseline, testSnapshot(deployment), 1); err == nil {
			t.Errorf("invalid snapshot #%d was accepted", i)
		}
	}
}

func testSnapshot(deployments ...contract.Deployment) contract.Snapshot {
	return contract.Snapshot{Deployments: deployments}
}
