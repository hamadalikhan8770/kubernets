package contract

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestSnapshotValidationAndServerHealthCalculation(t *testing.T) {
	snapshot := validSnapshot(t)
	if err := snapshot.Validate(); err != nil {
		t.Fatalf("valid snapshot rejected: %v", err)
	}
	if got := HealthStatus(snapshot); got != "healthy" {
		t.Fatalf("health status = %q, want healthy", got)
	}

	snapshot.Nodes[0].Ready = false
	if got := HealthStatus(snapshot); got != "degraded" {
		t.Fatalf("health status = %q, want degraded", got)
	}
	snapshot.Nodes[0].Ready = true
	snapshot.Events = append(snapshot.Events, Event{Namespace: "default", Name: "warn", Type: "Warning"})
	if got := HealthStatus(snapshot); got != "degraded" {
		t.Fatalf("warning event health status = %q, want degraded", got)
	}
}

func TestEmptyNodeSnapshotIsUnknown(t *testing.T) {
	snapshot := validSnapshot(t)
	snapshot.Nodes = []Node{}
	if got := HealthStatus(snapshot); got != "unknown" {
		t.Fatalf("health status = %q, want unknown", got)
	}
}

func TestSnapshotRejectsUnsupportedSchemaAndOversizedFields(t *testing.T) {
	snapshot := validSnapshot(t)
	snapshot.SchemaVersion++
	if err := snapshot.Validate(); err == nil {
		t.Fatal("unsupported schema version accepted")
	}
	snapshot = validSnapshot(t)
	snapshot.Events = []Event{{
		Namespace: "default",
		Name:      "warning",
		Reason:    "Warning",
		Type:      "Warning",
		Message:   strings.Repeat("x", MaxEventMessage+1),
	}}
	if err := snapshot.Validate(); err == nil {
		t.Fatal("oversized event message accepted")
	}
}

func TestNewCollectionIDIsRFC4122ShapeAndUnique(t *testing.T) {
	first, err := NewCollectionID()
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewCollectionID()
	if err != nil {
		t.Fatal(err)
	}
	if !IsUUID(first) || first == second {
		t.Fatalf("generated IDs = %q, %q", first, second)
	}
}

func TestSnapshotValidationCoversDeploymentConfigurationSurface(t *testing.T) {
	withDeployment := func(deployment Deployment) Snapshot {
		snapshot := validSnapshot(t)
		snapshot.Deployments = []Deployment{deployment}
		return snapshot
	}
	valid := Deployment{
		Namespace: "prod", Name: "api", Desired: 2,
		Labels: map[string]string{"app": "api", "team/name": "payments"},
		Containers: []Container{{
			Name: "main", Image: "registry.example/api:v1",
			EnvNames: []string{"LOG_LEVEL"},
		}},
	}
	if err := withDeployment(valid).Validate(); err != nil {
		t.Fatalf("valid deployment configuration rejected: %v", err)
	}

	manyLabels := make(map[string]string, MaxLabelsPerDeployment+1)
	for i := 0; i < MaxLabelsPerDeployment+1; i++ {
		manyLabels[fmt.Sprintf("label-%d", i)] = "v"
	}
	invalid := []struct {
		name       string
		deployment Deployment
	}{
		{name: "too many labels", deployment: Deployment{Namespace: "prod", Name: "api", Labels: manyLabels}},
		{name: "label value too long", deployment: Deployment{Namespace: "prod", Name: "api", Labels: map[string]string{"app": strings.Repeat("v", 64)}}},
		{name: "duplicate container", deployment: Deployment{Namespace: "prod", Name: "api", Containers: []Container{{Name: "main", Image: "img:1"}, {Name: "main", Image: "img:2"}}}},
		{name: "empty image", deployment: Deployment{Namespace: "prod", Name: "api", Containers: []Container{{Name: "main"}}}},
		{name: "duplicate env name", deployment: Deployment{Namespace: "prod", Name: "api", Containers: []Container{{Name: "main", Image: "img:1", EnvNames: []string{"MODE", "MODE"}}}}},
		{name: "too many containers", deployment: func() Deployment {
			containers := make([]Container, MaxContainersPerDeployment+1)
			for i := range containers {
				containers[i] = Container{Name: "c" + string(rune('a'+i%26)) + string(rune('0'+i/26)), Image: "img:1"}
			}
			return Deployment{Namespace: "prod", Name: "api", Containers: containers}
		}()},
	}
	for _, test := range invalid {
		t.Run(test.name, func(t *testing.T) {
			if err := withDeployment(test.deployment).Validate(); err == nil {
				t.Fatal("invalid deployment configuration accepted")
			}
		})
	}
}

func validSnapshot(t *testing.T) Snapshot {
	t.Helper()
	id, err := NewCollectionID()
	if err != nil {
		t.Fatal(err)
	}
	return Snapshot{
		SchemaVersion:    SchemaVersion,
		CollectionID:     id,
		CollectedAt:      time.Now().UTC(),
		CollectorVersion: "test",
		Nodes:            []Node{{Name: "node-1", Ready: true}},
		Pods:             []Pod{},
		Deployments:      []Deployment{},
		Events:           []Event{},
	}
}
