package security

import (
	"encoding/json"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/hamadalikhan8770/kubernets/services/collector/contract"
)

func boolPtr(v bool) *bool  { return &v }
func intPtr(v int64) *int64 { return &v }

// hardenedContainer is a fully constrained container: every
// v1 check passes on it.
func hardenedContainer() contract.PodContainerSecurity {
	return contract.PodContainerSecurity{
		Name:                     "main",
		Image:                    "registry.example/api:v1.2.3@sha256:abcdef0123",
		Privileged:               boolPtr(false),
		RunAsNonRoot:             boolPtr(true),
		RunAsUser:                intPtr(10001),
		AllowPrivilegeEscalation: boolPtr(false),
		ReadOnlyRootFilesystem:   boolPtr(true),
		CapabilitiesAdd:          []string{"NET_BIND_SERVICE"},
		HasReadinessProbe:        true,
		HasLivenessProbe:         true,
		HasRequests:              true,
		HasLimits:                true,
	}
}

func hardenedPod() contract.Pod {
	return contract.Pod{
		Namespace:      "default",
		Name:           "api-0",
		Phase:          "Running",
		Ready:          true,
		ServiceAccount: "api-sa",
		Security: &contract.PodSecurity{
			AutomountSAToken: boolPtr(false),
			RunAsNonRoot:     boolPtr(true),
			Containers:       []contract.PodContainerSecurity{hardenedContainer()},
		},
	}
}

func snapshotWith(pods ...contract.Pod) contract.Snapshot {
	return contract.Snapshot{
		SchemaVersion:    1,
		CollectionID:     "00000000-0000-4000-8000-000000000001",
		CollectedAt:      time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC),
		CollectorVersion: "engine-test",
		SecurityMetadata: true,
		Nodes:            []contract.Node{{Name: "node-1", Ready: true}},
		Pods:             pods,
		Deployments:      []contract.Deployment{},
		Events:           []contract.Event{},
	}
}

func checkIDs(findings []Finding) []string {
	ids := []string{}
	for _, finding := range findings {
		ids = append(ids, finding.CheckID)
	}
	sort.Strings(ids)
	return ids
}

func wantIDs(t *testing.T, findings []Finding, want ...string) {
	t.Helper()
	sorted := append([]string{}, want...)
	sort.Strings(sorted)
	if got := checkIDs(findings); !reflect.DeepEqual(got, sorted) {
		t.Fatalf("check ids = %v, want %v", got, sorted)
	}
}

func withContainer(pod *contract.Pod, mutate func(*contract.PodContainerSecurity)) {
	mutate(&pod.Security.Containers[0])
}

func TestEvaluateHardenedPodHasNoFindings(t *testing.T) {
	wantIDs(t, Evaluate(snapshotWith(hardenedPod())))
}

func TestEvaluateIncapableSnapshotIsNeverEvaluated(t *testing.T) {
	snapshot := snapshotWith(hardenedPod())
	snapshot.SecurityMetadata = false
	withContainer(&snapshot.Pods[0], func(c *contract.PodContainerSecurity) {
		c.Privileged = boolPtr(true)
	})
	if got := Evaluate(snapshot); got != nil {
		t.Fatalf("incapable snapshot findings = %v, want nil (insufficient data, not a pass)", got)
	}
}

func TestEvaluateUnrestrictedPodFiresEveryCheck(t *testing.T) {
	pod := contract.Pod{
		Namespace: "default", Name: "naked-0", Phase: "Running", Ready: true,
		Security: &contract.PodSecurity{
			HostNetwork: true,
			Containers: []contract.PodContainerSecurity{{
				Name:            "main",
				Image:           "nginx",
				Privileged:      boolPtr(true),
				CapabilitiesAdd: []string{"SYS_ADMIN"},
			}},
		},
	}
	wantIDs(t, Evaluate(snapshotWith(pod)),
		"KSR-PRIV-001", "KSR-HOST-001", "KSR-CAP-001", "KSR-ROOT-001",
		"KSR-ESC-001", "KSR-SA-001", "KSR-IMG-001", "KSR-PROBE-001",
		"KSR-PROBE-002", "KSR-RES-001", "KSR-ROFS-001")
}

// Each case relaxes exactly one aspect of a hardened pod, so
// exactly one check must fire: positive and negative coverage
// for every rule in a single table.
func TestEvaluateSingleAspectPerCheck(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*contract.Pod)
		want   string
	}{
		{"privileged", func(p *contract.Pod) {
			withContainer(p, func(c *contract.PodContainerSecurity) { c.Privileged = boolPtr(true) })
		}, "KSR-PRIV-001"},
		{"hostPID", func(p *contract.Pod) { p.Security.HostPID = true }, "KSR-HOST-001"},
		{"dangerous capability", func(p *contract.Pod) {
			withContainer(p, func(c *contract.PodContainerSecurity) { c.CapabilitiesAdd = []string{"SYS_ADMIN"} })
		}, "KSR-CAP-001"},
		{"root constraint removed", func(p *contract.Pod) {
			p.Security.RunAsNonRoot = nil
			withContainer(p, func(c *contract.PodContainerSecurity) {
				c.RunAsNonRoot = nil
				c.RunAsUser = nil
			})
		}, "KSR-ROOT-001"},
		{"runAsUser zero", func(p *contract.Pod) {
			p.Security.RunAsNonRoot = nil
			withContainer(p, func(c *contract.PodContainerSecurity) {
				c.RunAsNonRoot = nil
				c.RunAsUser = intPtr(0)
			})
		}, "KSR-ROOT-001"},
		{"escalation unset", func(p *contract.Pod) {
			withContainer(p, func(c *contract.PodContainerSecurity) { c.AllowPrivilegeEscalation = nil })
		}, "KSR-ESC-001"},
		{"sa token automount unset", func(p *contract.Pod) { p.Security.AutomountSAToken = nil }, "KSR-SA-001"},
		{"image latest", func(p *contract.Pod) {
			withContainer(p, func(c *contract.PodContainerSecurity) { c.Image = "registry.example/api:latest" })
		}, "KSR-IMG-001"},
		{"image untagged", func(p *contract.Pod) {
			withContainer(p, func(c *contract.PodContainerSecurity) { c.Image = "registry.example/api" })
		}, "KSR-IMG-001"},
		{"no readiness probe", func(p *contract.Pod) {
			withContainer(p, func(c *contract.PodContainerSecurity) { c.HasReadinessProbe = false })
		}, "KSR-PROBE-001"},
		{"no liveness probe", func(p *contract.Pod) {
			withContainer(p, func(c *contract.PodContainerSecurity) { c.HasLivenessProbe = false })
		}, "KSR-PROBE-002"},
		{"no requests", func(p *contract.Pod) {
			withContainer(p, func(c *contract.PodContainerSecurity) { c.HasRequests = false })
		}, "KSR-RES-001"},
		{"no limits", func(p *contract.Pod) {
			withContainer(p, func(c *contract.PodContainerSecurity) { c.HasLimits = false })
		}, "KSR-RES-001"},
		{"writable rootfs", func(p *contract.Pod) {
			withContainer(p, func(c *contract.PodContainerSecurity) { c.ReadOnlyRootFilesystem = boolPtr(false) })
		}, "KSR-ROFS-001"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pod := hardenedPod()
			tc.mutate(&pod)
			wantIDs(t, Evaluate(snapshotWith(pod)), tc.want)
		})
	}
}

func TestRootConstraintPrecedence(t *testing.T) {
	// Pod-level runAsNonRoot satisfies a container that sets
	// nothing itself.
	pod := hardenedPod()
	withContainer(&pod, func(c *contract.PodContainerSecurity) {
		c.RunAsNonRoot = nil
		c.RunAsUser = nil
	})
	wantIDs(t, Evaluate(snapshotWith(pod)))

	// Container runAsUser 10001 satisfies the check even when
	// runAsNonRoot is unset everywhere.
	pod = hardenedPod()
	pod.Security.RunAsNonRoot = nil
	withContainer(&pod, func(c *contract.PodContainerSecurity) { c.RunAsNonRoot = nil })
	wantIDs(t, Evaluate(snapshotWith(pod)))
}

func TestImageUnpinned(t *testing.T) {
	cases := []struct {
		image string
		want  bool
	}{
		{"nginx", true},
		{"nginx:latest", true},
		{"nginx:1.27.3", false},
		{"registry.example:5000/api", true},
		{"registry.example:5000/api:v2", false},
		{"registry.example/api@sha256:abcdef0123", false},
		{"registry.example/api:v1@sha256:abcdef0123", false},
	}
	for _, tc := range cases {
		if got := imageUnpinned(tc.image); got != tc.want {
			t.Errorf("imageUnpinned(%q) = %v, want %v", tc.image, got, tc.want)
		}
	}
}

func TestDangerousCapabilitiesNormalization(t *testing.T) {
	got := dangerousCapabilities([]string{"sys_admin", "NET_BIND_SERVICE", "ALL", "Sys_Ptrace"})
	want := []string{"ALL", "SYS_ADMIN", "SYS_PTRACE"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("dangerousCapabilities = %v, want %v", got, want)
	}
	if got := dangerousCapabilities([]string{"NET_BIND_SERVICE"}); len(got) != 0 {
		t.Fatalf("safe capability flagged: %v", got)
	}
}

func TestEvaluateIsDeterministicAndSorted(t *testing.T) {
	second := hardenedPod()
	second.Name = "zzz-0"
	withContainer(&second, func(c *contract.PodContainerSecurity) { c.Privileged = boolPtr(true) })
	first := hardenedPod()
	first.Name = "aaa-0"
	withContainer(&first, func(c *contract.PodContainerSecurity) { c.Privileged = boolPtr(true) })
	a := Evaluate(snapshotWith(second, first))
	b := Evaluate(snapshotWith(first, second))
	if len(a) != 2 || a[0].Key >= a[1].Key {
		t.Fatalf("findings not key-sorted: %+v", a)
	}
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("evaluation not deterministic:\n%+v\n%+v", a, b)
	}
}

func TestFindingDetailsCarryCatalogueAndEvidence(t *testing.T) {
	pod := hardenedPod()
	withContainer(&pod, func(c *contract.PodContainerSecurity) { c.Privileged = boolPtr(true) })
	findings := Evaluate(snapshotWith(pod))
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(findings))
	}
	var details struct {
		CheckID          string `json:"check_id"`
		CatalogueVersion string `json:"catalogue_version"`
		Explanation      string `json:"explanation"`
		Guidance         string `json:"guidance"`
		Evidence         struct {
			Container  string `json:"container"`
			Privileged bool   `json:"privileged"`
		} `json:"evidence"`
	}
	if err := json.Unmarshal(findings[0].Details, &details); err != nil {
		t.Fatal(err)
	}
	if details.CheckID != "KSR-PRIV-001" || details.CatalogueVersion != CatalogueVersion ||
		details.Explanation == "" || details.Guidance == "" ||
		details.Evidence.Container != "main" || !details.Evidence.Privileged {
		t.Fatalf("details = %+v", details)
	}
	if findings[0].Key != "KSR-PRIV-001|Pod|default/api-0/main" {
		t.Fatalf("key = %q", findings[0].Key)
	}
	if findings[0].Severity != "critical" || findings[0].Category != "privilege" {
		t.Fatalf("finding metadata = %+v", findings[0])
	}
}
