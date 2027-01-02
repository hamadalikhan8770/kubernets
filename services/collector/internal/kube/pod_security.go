package kube

import (
	"encoding/json"

	"github.com/hamadalikhan8770/kubernets/services/collector/contract"
)

// Pod security metadata extraction for the Phase 7
// security/reliability checks. Only the named non-sensitive
// pod spec fields below are ever decoded from the Kubernetes
// API response: host-namespace flags, service-account name and
// token automount, pod/container securityContext identity and
// privilege fields, capability names, probe presence, and
// cpu/memory resource request/limit presence. Args, commands, env values
// (including valueFrom), volumes and mounts are deliberately
// never read — the same discipline the drift collector applies
// to deployment pod templates. Init and ephemeral containers
// are not collected in v1 (documented limitation).

// kubePodSpec is the decoded subset of a pod's spec.
type kubePodSpec struct {
	ServiceAccountName string                  `json:"serviceAccountName"`
	AutomountSAToken   *bool                   `json:"automountServiceAccountToken"`
	HostNetwork        bool                    `json:"hostNetwork"`
	HostPID            bool                    `json:"hostPID"`
	HostIPC            bool                    `json:"hostIPC"`
	SecurityContext    *kubePodSecurityContext `json:"securityContext"`
	Containers         []kubeContainer         `json:"containers"`
}

// kubePodSecurityContext is the decoded pod-level
// securityContext subset.
type kubePodSecurityContext struct {
	RunAsUser    *int64 `json:"runAsUser"`
	RunAsGroup   *int64 `json:"runAsGroup"`
	RunAsNonRoot *bool  `json:"runAsNonRoot"`
}

// kubeContainer is the decoded subset of one regular pod
// container. Probe fields decode presence only.
type kubeContainer struct {
	Name            string                        `json:"name"`
	Image           string                        `json:"image"`
	SecurityContext *kubeContainerSecurityContext `json:"securityContext"`
	ReadinessProbe  *json.RawMessage              `json:"readinessProbe"`
	LivenessProbe   *json.RawMessage              `json:"livenessProbe"`
	StartupProbe    *json.RawMessage              `json:"startupProbe"`
	Resources       *kubeResources                `json:"resources"`
}

// kubeContainerSecurityContext is the decoded container
// securityContext subset.
type kubeContainerSecurityContext struct {
	Privileged               *bool             `json:"privileged"`
	RunAsUser                *int64            `json:"runAsUser"`
	RunAsGroup               *int64            `json:"runAsGroup"`
	RunAsNonRoot             *bool             `json:"runAsNonRoot"`
	AllowPrivilegeEscalation *bool             `json:"allowPrivilegeEscalation"`
	ReadOnlyRootFilesystem   *bool             `json:"readOnlyRootFilesystem"`
	Capabilities             *kubeCapabilities `json:"capabilities"`
}

// kubeCapabilities carries capability names only.
type kubeCapabilities struct {
	Add []string `json:"add"`
}

// kubeResources decodes request/limit key presence only;
// values are never materialised. Only the cpu and memory keys
// count towards the KSR-RES-001 presence checks; unrelated
// keys such as ephemeral-storage do not.
type kubeResources struct {
	Requests map[string]json.RawMessage `json:"requests"`
	Limits   map[string]json.RawMessage `json:"limits"`
}

// podSecurity converts a decoded pod spec into the contract
// security metadata. Pointer fields are carried through
// verbatim so unset-vs-set semantics survive to the engine.
func podSecurity(spec kubePodSpec) (string, *contract.PodSecurity) {
	security := &contract.PodSecurity{
		HostNetwork:      spec.HostNetwork,
		HostPID:          spec.HostPID,
		HostIPC:          spec.HostIPC,
		AutomountSAToken: spec.AutomountSAToken,
		Containers:       []contract.PodContainerSecurity{},
	}
	if spec.SecurityContext != nil {
		security.RunAsUser = spec.SecurityContext.RunAsUser
		security.RunAsGroup = spec.SecurityContext.RunAsGroup
		security.RunAsNonRoot = spec.SecurityContext.RunAsNonRoot
	}
	for _, container := range spec.Containers {
		converted := contract.PodContainerSecurity{
			Name:              container.Name,
			Image:             container.Image,
			HasReadinessProbe: container.ReadinessProbe != nil,
			HasLivenessProbe:  container.LivenessProbe != nil,
			HasStartupProbe:   container.StartupProbe != nil,
		}
		if sc := container.SecurityContext; sc != nil {
			converted.Privileged = sc.Privileged
			converted.RunAsUser = sc.RunAsUser
			converted.RunAsGroup = sc.RunAsGroup
			converted.RunAsNonRoot = sc.RunAsNonRoot
			converted.AllowPrivilegeEscalation = sc.AllowPrivilegeEscalation
			converted.ReadOnlyRootFilesystem = sc.ReadOnlyRootFilesystem
			if sc.Capabilities != nil {
				converted.CapabilitiesAdd = sc.Capabilities.Add
			}
		}
		if resources := container.Resources; resources != nil {
			converted.HasRequests = hasCPUOrMemory(resources.Requests)
			converted.HasLimits = hasCPUOrMemory(resources.Limits)
		}
		security.Containers = append(security.Containers, converted)
	}
	return spec.ServiceAccountName, security
}

// hasCPUOrMemory reports whether a requests/limits map carries
// a cpu or memory key. Values are never decoded — presence of
// the key is the only signal the catalogue consumes.
func hasCPUOrMemory(resources map[string]json.RawMessage) bool {
	if _, ok := resources["cpu"]; ok {
		return true
	}
	_, ok := resources["memory"]
	return ok
}
