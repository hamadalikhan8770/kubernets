package kube

import (
	"encoding/json"
	"testing"
)

// KSR-RES-001 presence semantics: only the cpu and memory keys
// count, independently for requests and limits. Quantities are
// never decoded, so fixture values are arbitrary raw JSON.
func TestPodSecurityResourcePresenceRequiresCPUOrMemory(t *testing.T) {
	cases := []struct {
		name         string
		requests     map[string]json.RawMessage
		limits       map[string]json.RawMessage
		wantRequests bool
		wantLimits   bool
	}{
		{
			name:         "cpu requests and memory limits",
			requests:     map[string]json.RawMessage{"cpu": json.RawMessage(`"100m"`)},
			limits:       map[string]json.RawMessage{"memory": json.RawMessage(`"128Mi"`)},
			wantRequests: true,
			wantLimits:   true,
		},
		{
			name:         "memory requests and cpu limits",
			requests:     map[string]json.RawMessage{"memory": json.RawMessage(`"256Mi"`)},
			limits:       map[string]json.RawMessage{"cpu": json.RawMessage(`"500m"`)},
			wantRequests: true,
			wantLimits:   true,
		},
		{
			name:         "both keys on both sides",
			requests:     map[string]json.RawMessage{"cpu": json.RawMessage(`"100m"`), "memory": json.RawMessage(`"128Mi"`)},
			limits:       map[string]json.RawMessage{"cpu": json.RawMessage(`"200m"`), "memory": json.RawMessage(`"256Mi"`)},
			wantRequests: true,
			wantLimits:   true,
		},
		{
			name:         "only ephemeral-storage does not count",
			requests:     map[string]json.RawMessage{"ephemeral-storage": json.RawMessage(`"1Gi"`)},
			limits:       map[string]json.RawMessage{"ephemeral-storage": json.RawMessage(`"2Gi"`)},
			wantRequests: false,
			wantLimits:   false,
		},
		{
			name:         "unrelated hugepages key does not count",
			requests:     map[string]json.RawMessage{"hugepages-2Mi": json.RawMessage(`"100Mi"`)},
			limits:       map[string]json.RawMessage{},
			wantRequests: false,
			wantLimits:   false,
		},
		{
			name:         "requests independent of limits",
			requests:     map[string]json.RawMessage{"cpu": json.RawMessage(`"100m"`)},
			limits:       map[string]json.RawMessage{"ephemeral-storage": json.RawMessage(`"1Gi"`)},
			wantRequests: true,
			wantLimits:   false,
		},
		{
			name:         "limits independent of requests",
			requests:     map[string]json.RawMessage{"ephemeral-storage": json.RawMessage(`"1Gi"`)},
			limits:       map[string]json.RawMessage{"memory": json.RawMessage(`"128Mi"`)},
			wantRequests: false,
			wantLimits:   true,
		},
		{
			name:         "empty maps",
			requests:     map[string]json.RawMessage{},
			limits:       map[string]json.RawMessage{},
			wantRequests: false,
			wantLimits:   false,
		},
		{
			name:         "nil maps",
			requests:     nil,
			limits:       nil,
			wantRequests: false,
			wantLimits:   false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := kubePodSpec{
				Containers: []kubeContainer{{
					Name:  "main",
					Image: "registry.example/api:v1",
					Resources: &kubeResources{
						Requests: tc.requests,
						Limits:   tc.limits,
					},
				}},
			}
			_, security := podSecurity(spec)
			if len(security.Containers) != 1 {
				t.Fatalf("containers = %d, want 1", len(security.Containers))
			}
			container := security.Containers[0]
			if container.HasRequests != tc.wantRequests {
				t.Errorf("has_requests = %v, want %v", container.HasRequests, tc.wantRequests)
			}
			if container.HasLimits != tc.wantLimits {
				t.Errorf("has_limits = %v, want %v", container.HasLimits, tc.wantLimits)
			}
		})
	}
}

func TestPodSecurityWithoutResourcesSection(t *testing.T) {
	spec := kubePodSpec{
		Containers: []kubeContainer{{
			Name:  "main",
			Image: "registry.example/api:v1",
		}},
	}
	_, security := podSecurity(spec)
	container := security.Containers[0]
	if container.HasRequests || container.HasLimits {
		t.Fatalf("presence = requests %v limits %v, want both false without a resources section",
			container.HasRequests, container.HasLimits)
	}
}
