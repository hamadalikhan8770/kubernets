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

func TestSnapshotValidationCoversVersionFields(t *testing.T) {
	// Absent version fields stay valid (older collectors).
	if err := validSnapshot(t).Validate(); err != nil {
		t.Fatalf("snapshot without version fields rejected: %v", err)
	}
	for _, version := range []string{"v1.37.4", "1.38.0", "v1.30.0+k3s1", "v1.31.2-eks-1234567", "v1.34.13-gke.2037000-a01"} {
		snapshot := validSnapshot(t)
		snapshot.ServerVersion = version
		snapshot.Nodes[0].KubeletVersion = version
		if err := snapshot.Validate(); err != nil {
			t.Errorf("version %q rejected: %v", version, err)
		}
		if !IsValidVersionString(version) {
			t.Errorf("IsValidVersionString(%q) = false, want true", version)
		}
	}
	for _, version := range []string{"1.37", "v1", "latest", "v1.37.x", "v1.37.4 ", " v1.37.4", "v1.37.4-alpha/beta", strings.Repeat("v", MaxVersionLength+1)} {
		if IsValidVersionString(version) {
			t.Errorf("IsValidVersionString(%q) = true, want false", version)
		}
		snapshot := validSnapshot(t)
		snapshot.ServerVersion = version
		if err := snapshot.Validate(); err == nil {
			t.Errorf("invalid server version %q accepted", version)
		}
		snapshot = validSnapshot(t)
		snapshot.Nodes[0].KubeletVersion = version
		if err := snapshot.Validate(); err == nil {
			t.Errorf("invalid kubelet version %q accepted", version)
		}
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

func TestSnapshotValidationCoversPodSecuritySurface(t *testing.T) {
	boolp := func(v bool) *bool { return &v }
	intp := func(v int64) *int64 { return &v }
	withSecurity := func() Snapshot {
		snapshot := validSnapshot(t)
		snapshot.SecurityMetadata = true
		snapshot.Pods = []Pod{{
			Namespace: "default", Name: "api-0", Phase: "Running", Ready: true,
			Security: &PodSecurity{
				AutomountSAToken: boolp(false),
				Containers: []PodContainerSecurity{{
					Name: "main", Image: "registry.example/api:v1",
					Privileged: boolp(false), RunAsUser: intp(10001),
					CapabilitiesAdd: []string{"NET_BIND_SERVICE"},
				}},
			},
		}}
		return snapshot
	}

	t.Run("complete security metadata validates", func(t *testing.T) {
		if err := withSecurity().Validate(); err != nil {
			t.Fatalf("valid security snapshot rejected: %v", err)
		}
	})
	t.Run("marker without per-pod metadata is rejected", func(t *testing.T) {
		snapshot := withSecurity()
		snapshot.Pods[0].Security = nil
		if err := snapshot.Validate(); err == nil {
			t.Fatal("snapshot with capability marker but no pod security accepted")
		}
	})
	t.Run("security metadata without marker is rejected", func(t *testing.T) {
		snapshot := withSecurity()
		snapshot.SecurityMetadata = false
		if err := snapshot.Validate(); err == nil {
			t.Fatal("ambiguous security metadata accepted")
		}
	})
	t.Run("duplicate security containers are rejected", func(t *testing.T) {
		snapshot := withSecurity()
		snapshot.Pods[0].Security.Containers = append(
			snapshot.Pods[0].Security.Containers,
			snapshot.Pods[0].Security.Containers[0])
		if err := snapshot.Validate(); err == nil {
			t.Fatal("duplicate container names accepted")
		}
	})
	t.Run("negative run-as identity is rejected", func(t *testing.T) {
		snapshot := withSecurity()
		snapshot.Pods[0].Security.Containers[0].RunAsUser = intp(-1)
		if err := snapshot.Validate(); err == nil {
			t.Fatal("negative runAsUser accepted")
		}
	})
	t.Run("duplicate capabilities are rejected case-insensitively", func(t *testing.T) {
		snapshot := withSecurity()
		snapshot.Pods[0].Security.Containers[0].CapabilitiesAdd = []string{"SYS_ADMIN", "sys_admin"}
		if err := snapshot.Validate(); err == nil {
			t.Fatal("duplicate capabilities accepted")
		}
	})
	t.Run("oversized capability list is rejected", func(t *testing.T) {
		snapshot := withSecurity()
		caps := make([]string, MaxCapabilitiesPerContainer+1)
		for i := range caps {
			caps[i] = fmt.Sprintf("CAP%d", i)
		}
		snapshot.Pods[0].Security.Containers[0].CapabilitiesAdd = caps
		if err := snapshot.Validate(); err == nil {
			t.Fatal("oversized capability list accepted")
		}
	})
}
