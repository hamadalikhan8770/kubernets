package contract

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	SchemaVersion       = 1
	MaxSnapshotBytes    = 1 << 20
	MaxNodes            = 500
	MaxPods             = 4000
	MaxDeployments      = 2000
	MaxEvents           = 500
	MaxCollectorVersion = 64
	MaxEventMessage     = 2048
	// MaxVersionLength bounds Kubernetes version strings (API
	// server gitVersion and per-node kubeletVersion), including
	// managed-provider suffixes such as "+k3s1" or "-eks-...".
	MaxVersionLength = 64

	// Deployment configuration surface collected for drift
	// comparison (Phase 5). Only non-sensitive metadata is carried:
	// container images, environment variable NAMES (never values),
	// and object labels. Bounds keep a snapshot inside
	// MaxSnapshotBytes at realistic cluster sizes; ingestion
	// rejects anything larger.
	MaxContainersPerDeployment = 32
	MaxEnvNamesPerContainer    = 128
	MaxLabelsPerDeployment     = 32
	MaxImageLength             = 512

	// Pod security metadata collected for the Phase 7
	// security/reliability checks. Only non-sensitive pod spec
	// metadata is carried (securityContext booleans/ids,
	// capability names, probe/resource presence, image
	// references, service account name). Env values, volumes,
	// args and commands are never collected. Bounds keep a
	// snapshot inside MaxSnapshotBytes at realistic sizes.
	MaxPodSecurityContainers    = 32
	MaxCapabilitiesPerContainer = 64
)

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// versionPattern accepts Kubernetes x.y.z versions with an
// optional leading v and an optional provider suffix
// (for example v1.30.0+k3s1 or v1.31.2-eks-1234567). The upgrade
// readiness evaluator compares only major/minor/patch numbers.
var versionPattern = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)([-+][0-9A-Za-z][0-9A-Za-z._+-]*)?$`)

// IsValidVersionString reports whether value is an acceptable
// Kubernetes version string for the optional server_version and
// kubelet_version snapshot fields.
func IsValidVersionString(value string) bool {
	return len(value) <= MaxVersionLength && versionPattern.MatchString(value)
}

type Snapshot struct {
	SchemaVersion    int       `json:"schema_version"`
	CollectionID     string    `json:"collection_id"`
	CollectedAt      time.Time `json:"collected_at"`
	CollectorVersion string    `json:"collector_version"`
	// SecurityMetadata is the Phase 7 capability marker: true
	// only when the collector extracted per-pod security
	// metadata for every pod (see Pod.Security). The security
	// engine evaluates only marker-carrying snapshots; its
	// absence means "insufficient data", never "secure".
	// Additive within schema version 1, like ServerVersion.
	SecurityMetadata bool `json:"security_metadata,omitempty"`
	// ServerVersion is the kube-apiserver gitVersion reported by
	// the cluster's /version endpoint (empty when the collector
	// could not read it; upgrade readiness is then not assessed
	// for this snapshot). Additive within schema version 1:
	// snapshots from older collectors simply omit it.
	ServerVersion string       `json:"server_version,omitempty"`
	Nodes         []Node       `json:"nodes"`
	Pods          []Pod        `json:"pods"`
	Deployments   []Deployment `json:"deployments"`
	Events        []Event      `json:"events"`
}

type Node struct {
	Name  string `json:"name"`
	Ready bool   `json:"ready"`
	// KubeletVersion is the node's kubelet version from
	// status.nodeInfo.kubeletVersion (empty when the API does
	// not report it). Used only for upgrade version-skew checks.
	KubeletVersion string `json:"kubelet_version,omitempty"`
}

type Pod struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Phase     string `json:"phase"`
	Ready     bool   `json:"ready"`
	Reason    string `json:"reason,omitempty"`
	// ServiceAccount is the pod spec's serviceAccountName
	// (metadata only; empty when the API does not report it).
	ServiceAccount string `json:"service_account,omitempty"`
	// Security carries pod/container security metadata for the
	// Phase 7 checks. Nil means this collector did not extract
	// it (the snapshot then must not set SecurityMetadata).
	Security *PodSecurity `json:"security,omitempty"`
}

// PodSecurity is the non-sensitive pod-level security posture:
// host namespace requests, service-account token automount, and
// the pod-level securityContext identity fields. Pointer fields
// preserve the Kubernetes API's unset semantics (nil = not set).
type PodSecurity struct {
	HostNetwork      bool                   `json:"host_network"`
	HostPID          bool                   `json:"host_pid"`
	HostIPC          bool                   `json:"host_ipc"`
	AutomountSAToken *bool                  `json:"automount_sa_token,omitempty"`
	RunAsUser        *int64                 `json:"run_as_user,omitempty"`
	RunAsGroup       *int64                 `json:"run_as_group,omitempty"`
	RunAsNonRoot     *bool                  `json:"run_as_non_root,omitempty"`
	Containers       []PodContainerSecurity `json:"containers"`
}

// PodContainerSecurity is one regular pod container's security
// posture (init/ephemeral containers are not collected in v1).
// Only named securityContext fields, capability names, probe
// presence and cpu/memory resource presence are decoded from the API;
// args, commands, env values and volumes are never read.
type PodContainerSecurity struct {
	Name                     string   `json:"name"`
	Image                    string   `json:"image"`
	Privileged               *bool    `json:"privileged,omitempty"`
	RunAsUser                *int64   `json:"run_as_user,omitempty"`
	RunAsGroup               *int64   `json:"run_as_group,omitempty"`
	RunAsNonRoot             *bool    `json:"run_as_non_root,omitempty"`
	AllowPrivilegeEscalation *bool    `json:"allow_privilege_escalation,omitempty"`
	ReadOnlyRootFilesystem   *bool    `json:"read_only_root_filesystem,omitempty"`
	CapabilitiesAdd          []string `json:"capabilities_add,omitempty"`
	HasReadinessProbe        bool     `json:"has_readiness_probe"`
	HasLivenessProbe         bool     `json:"has_liveness_probe"`
	HasStartupProbe          bool     `json:"has_startup_probe"`
	HasRequests              bool     `json:"has_requests"`
	HasLimits                bool     `json:"has_limits"`
}

type Deployment struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Desired   int32  `json:"desired"`
	Ready     int32  `json:"ready"`
	Available int32  `json:"available"`
	Updated   int32  `json:"updated"`
	// Labels is the Deployment object's metadata.labels (nil when
	// the object has none). Labels are non-sensitive metadata.
	Labels map[string]string `json:"labels,omitempty"`
	// Containers carries each regular pod-template container's name,
	// image, and environment variable NAMES. Env values are never
	// collected: this struct has no value field by design, and the
	// collector does not decode env[].value/valueFrom from the
	// Kubernetes API. Init/ephemeral containers are not collected.
	Containers []Container `json:"containers,omitempty"`
}

// Container is the drift-relevant configuration of one Deployment
// pod-template container. See Deployment.Containers.
type Container struct {
	Name     string   `json:"name"`
	Image    string   `json:"image"`
	EnvNames []string `json:"env_names,omitempty"`
}

type Event struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Reason    string `json:"reason"`
	Type      string `json:"type"`
	Count     int32  `json:"count"`
	Message   string `json:"message"`
}

func (s Snapshot) Validate() error {
	if s.SchemaVersion != SchemaVersion {
		return errors.New("unsupported schema version")
	}
	if !uuidPattern.MatchString(s.CollectionID) {
		return errors.New("invalid collection id")
	}
	if s.CollectedAt.IsZero() {
		return errors.New("collection timestamp is required")
	}
	if !validText(s.CollectorVersion, MaxCollectorVersion) {
		return errors.New("invalid collector version")
	}
	if s.ServerVersion != "" && !IsValidVersionString(s.ServerVersion) {
		return errors.New("invalid server version")
	}
	if s.Nodes == nil || len(s.Nodes) > MaxNodes ||
		s.Pods == nil || len(s.Pods) > MaxPods ||
		s.Deployments == nil || len(s.Deployments) > MaxDeployments ||
		s.Events == nil || len(s.Events) > MaxEvents {
		return errors.New("snapshot resource limit exceeded")
	}
	for _, node := range s.Nodes {
		if !validText(node.Name, 253) {
			return errors.New("invalid node name")
		}
		if node.KubeletVersion != "" && !IsValidVersionString(node.KubeletVersion) {
			return errors.New("invalid node kubelet version")
		}
	}
	for _, pod := range s.Pods {
		if !validText(pod.Namespace, 253) || !validText(pod.Name, 253) ||
			!validOptionalText(pod.Phase, 32) || !validOptionalText(pod.Reason, 128) ||
			!validOptionalText(pod.ServiceAccount, 253) {
			return errors.New("invalid pod data")
		}
		// The capability marker and the per-pod payload must
		// agree: a marker-carrying snapshot documents every
		// pod (unevaluable pods are a contract violation, not
		// a silent skip), and security metadata without the
		// marker is ambiguous and rejected.
		if s.SecurityMetadata && pod.Security == nil {
			return errors.New("missing pod security metadata")
		}
		if !s.SecurityMetadata && pod.Security != nil {
			return errors.New("pod security metadata without capability marker")
		}
		if pod.Security != nil {
			if err := pod.Security.validate(); err != nil {
				return err
			}
		}
	}
	for _, deployment := range s.Deployments {
		if !validText(deployment.Namespace, 253) || !validText(deployment.Name, 253) ||
			deployment.Desired < 0 || deployment.Ready < 0 ||
			deployment.Available < 0 || deployment.Updated < 0 {
			return errors.New("invalid deployment data")
		}
		if len(deployment.Labels) > MaxLabelsPerDeployment {
			return errors.New("invalid deployment labels")
		}
		for key, value := range deployment.Labels {
			if !validText(key, 253) || !validOptionalText(value, 63) {
				return errors.New("invalid deployment labels")
			}
		}
		if len(deployment.Containers) > MaxContainersPerDeployment {
			return errors.New("invalid deployment containers")
		}
		containerNames := make(map[string]bool, len(deployment.Containers))
		for _, container := range deployment.Containers {
			if !validText(container.Name, 63) || !validText(container.Image, MaxImageLength) {
				return errors.New("invalid deployment containers")
			}
			if containerNames[container.Name] {
				return errors.New("duplicate deployment container")
			}
			containerNames[container.Name] = true
			if len(container.EnvNames) > MaxEnvNamesPerContainer {
				return errors.New("invalid deployment container environment")
			}
			envNames := make(map[string]bool, len(container.EnvNames))
			for _, envName := range container.EnvNames {
				if !validText(envName, 128) {
					return errors.New("invalid deployment container environment")
				}
				if envNames[envName] {
					return errors.New("duplicate deployment container environment name")
				}
				envNames[envName] = true
			}
		}
	}
	for _, event := range s.Events {
		if !validText(event.Namespace, 253) || !validText(event.Name, 253) ||
			!validOptionalText(event.Reason, 128) || !validText(event.Type, 32) ||
			event.Count < 0 || len(event.Message) > MaxEventMessage {
			return errors.New("invalid event data")
		}
	}
	return nil
}

func (ps *PodSecurity) validate() error {
	if len(ps.Containers) > MaxPodSecurityContainers {
		return errors.New("invalid pod security containers")
	}
	if (ps.RunAsUser != nil && *ps.RunAsUser < 0) ||
		(ps.RunAsGroup != nil && *ps.RunAsGroup < 0) {
		return errors.New("invalid pod run-as identity")
	}
	names := make(map[string]bool, len(ps.Containers))
	for _, container := range ps.Containers {
		if !validText(container.Name, 63) || !validText(container.Image, MaxImageLength) {
			return errors.New("invalid pod security container")
		}
		if names[container.Name] {
			return errors.New("duplicate pod security container")
		}
		names[container.Name] = true
		if (container.RunAsUser != nil && *container.RunAsUser < 0) ||
			(container.RunAsGroup != nil && *container.RunAsGroup < 0) {
			return errors.New("invalid container run-as identity")
		}
		if len(container.CapabilitiesAdd) > MaxCapabilitiesPerContainer {
			return errors.New("invalid container capabilities")
		}
		seen := make(map[string]bool, len(container.CapabilitiesAdd))
		for _, capability := range container.CapabilitiesAdd {
			if !validText(capability, 32) {
				return errors.New("invalid container capabilities")
			}
			key := strings.ToUpper(capability)
			if seen[key] {
				return errors.New("duplicate container capability")
			}
			seen[key] = true
		}
	}
	return nil
}

func HealthStatus(s Snapshot) string {
	if len(s.Nodes) == 0 {
		return "unknown"
	}
	for _, node := range s.Nodes {
		if !node.Ready {
			return "degraded"
		}
	}
	for _, pod := range s.Pods {
		if pod.Phase == "Failed" || (pod.Phase != "Succeeded" && !pod.Ready) {
			return "degraded"
		}
	}
	for _, deployment := range s.Deployments {
		if deployment.Available < deployment.Desired {
			return "degraded"
		}
	}
	for _, event := range s.Events {
		if strings.EqualFold(event.Type, "Warning") {
			return "degraded"
		}
	}
	return "healthy"
}

func validText(value string, maxLength int) bool {
	return value != "" && len(value) <= maxLength && strings.TrimSpace(value) == value
}

func validOptionalText(value string, maxLength int) bool {
	return value == "" || validText(value, maxLength)
}

func NewCollectionID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", fmt.Errorf("generate collection id: %w", err)
	}
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(id[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s",
		encoded[:8], encoded[8:12], encoded[12:16], encoded[16:20], encoded[20:]), nil
}

func IsUUID(value string) bool { return uuidPattern.MatchString(value) }
