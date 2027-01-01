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
)

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

type Snapshot struct {
	SchemaVersion    int          `json:"schema_version"`
	CollectionID     string       `json:"collection_id"`
	CollectedAt      time.Time    `json:"collected_at"`
	CollectorVersion string       `json:"collector_version"`
	Nodes            []Node       `json:"nodes"`
	Pods             []Pod        `json:"pods"`
	Deployments      []Deployment `json:"deployments"`
	Events           []Event      `json:"events"`
}

type Node struct {
	Name  string `json:"name"`
	Ready bool   `json:"ready"`
}

type Pod struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Phase     string `json:"phase"`
	Ready     bool   `json:"ready"`
	Reason    string `json:"reason,omitempty"`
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
	}
	for _, pod := range s.Pods {
		if !validText(pod.Namespace, 253) || !validText(pod.Name, 253) ||
			!validOptionalText(pod.Phase, 32) || !validOptionalText(pod.Reason, 128) {
			return errors.New("invalid pod data")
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
