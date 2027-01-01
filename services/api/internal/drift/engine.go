package drift

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/hamadalikhan8770/kubernets/services/collector/contract"
)

const MaxBaselineDeployments = contract.MaxDeployments

var (
	kubernetesLabelPattern     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	kubernetesSubdomainPattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
	labelNamePattern           = regexp.MustCompile(`^[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$`)
	envNamePattern             = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	severities                 = map[string]bool{"info": true, "warning": true, "critical": true}
)

// Baseline is the desired configuration for one cluster revision.
// The supported surface (documented in services/api/README.md) is
// the Deployment resource with these compared fields: replicas
// (always), container images, metadata labels, and per-container
// environment variable NAMES. A field left absent (nil) in a
// revision is unmanaged and produces no findings; a field present
// but empty is managed and expects the empty value. This keeps
// replica-only baselines stored before the surface expansion
// valid and comparable. Environment values, volumes, init
// containers, Secrets/ConfigMaps, and other resource kinds are
// deliberately not part of the surface.
type Baseline struct {
	Deployments []DeploymentBaseline `json:"deployments"`
}

type DeploymentBaseline struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Replicas  int32  `json:"replicas"`
	Severity  string `json:"severity,omitempty"`

	// Containers nil means images/environment are unmanaged for
	// this Deployment. Each listed container's image is compared,
	// and its EnvNames (when non-nil) are compared as a set.
	Containers []ContainerBaseline `json:"containers"`
	// Labels nil means object labels are unmanaged. When non-nil
	// (even empty), the exact label set is compared.
	Labels map[string]string `json:"labels"`
}

type ContainerBaseline struct {
	Name string `json:"name"`
	// Image is the full container image reference. It is
	// configuration metadata, never secret material.
	Image string `json:"image"`
	// EnvNames lists environment variable NAMES only. There is
	// deliberately no value field: baseline creation rejects
	// unknown fields, so a submitted env value cannot be stored.
	EnvNames []string `json:"env_names"`
}

type Finding struct {
	Key              string          `json:"finding_key"`
	ResourceKind     string          `json:"resource_kind"`
	Namespace        string          `json:"resource_namespace"`
	Name             string          `json:"resource_name"`
	Severity         string          `json:"severity"`
	Message          string          `json:"message"`
	BaselineRevision int64           `json:"baseline_revision"`
	Expected         json.RawMessage `json:"expected"`
	Observed         json.RawMessage `json:"observed"`
}

func NormalizeBaseline(baseline Baseline) (Baseline, error) {
	if baseline.Deployments == nil || len(baseline.Deployments) > MaxBaselineDeployments {
		return Baseline{}, errors.New("invalid baseline deployment count")
	}
	normalized := Baseline{Deployments: append([]DeploymentBaseline(nil), baseline.Deployments...)}
	for i := range normalized.Deployments {
		item := &normalized.Deployments[i]
		if !validNamespace(item.Namespace) || !validDeploymentName(item.Name) ||
			item.Replicas < 0 || (item.Severity != "" && !severities[item.Severity]) {
			return Baseline{}, errors.New("invalid deployment baseline")
		}
		if item.Severity == "" {
			item.Severity = "warning"
		}
		containers, err := normalizeContainers(item.Containers)
		if err != nil {
			return Baseline{}, err
		}
		item.Containers = containers
		labels, err := normalizeLabels(item.Labels)
		if err != nil {
			return Baseline{}, err
		}
		item.Labels = labels
	}
	sort.Slice(normalized.Deployments, func(i, j int) bool {
		left, right := normalized.Deployments[i], normalized.Deployments[j]
		if left.Namespace != right.Namespace {
			return left.Namespace < right.Namespace
		}
		return left.Name < right.Name
	})
	for i := 1; i < len(normalized.Deployments); i++ {
		previous, current := normalized.Deployments[i-1], normalized.Deployments[i]
		if previous.Namespace == current.Namespace && previous.Name == current.Name {
			return Baseline{}, errors.New("duplicate deployment baseline")
		}
	}
	return normalized, nil
}

func normalizeContainers(containers []ContainerBaseline) ([]ContainerBaseline, error) {
	if containers == nil {
		return nil, nil
	}
	if len(containers) > contract.MaxContainersPerDeployment {
		return nil, errors.New("invalid baseline container count")
	}
	normalized := make([]ContainerBaseline, 0, len(containers))
	for _, container := range containers {
		if !validContainerName(container.Name) || !validImage(container.Image) {
			return nil, errors.New("invalid baseline container")
		}
		envNames, err := normalizeEnvNames(container.EnvNames)
		if err != nil {
			return nil, err
		}
		normalized = append(normalized, ContainerBaseline{
			Name:     container.Name,
			Image:    container.Image,
			EnvNames: envNames,
		})
	}
	sort.Slice(normalized, func(i, j int) bool { return normalized[i].Name < normalized[j].Name })
	for i := 1; i < len(normalized); i++ {
		if normalized[i-1].Name == normalized[i].Name {
			return nil, errors.New("duplicate baseline container")
		}
	}
	return normalized, nil
}

func normalizeEnvNames(names []string) ([]string, error) {
	if names == nil {
		return nil, nil
	}
	if len(names) > contract.MaxEnvNamesPerContainer {
		return nil, errors.New("invalid baseline environment names")
	}
	normalized := make([]string, len(names))
	copy(normalized, names)
	for _, name := range normalized {
		if len(name) > 128 || !envNamePattern.MatchString(name) {
			return nil, errors.New("invalid baseline environment name")
		}
	}
	sort.Strings(normalized)
	for i := 1; i < len(normalized); i++ {
		if normalized[i-1] == normalized[i] {
			return nil, errors.New("duplicate baseline environment name")
		}
	}
	return normalized, nil
}

func normalizeLabels(labels map[string]string) (map[string]string, error) {
	if labels == nil {
		return nil, nil
	}
	if len(labels) > contract.MaxLabelsPerDeployment {
		return nil, errors.New("invalid baseline label count")
	}
	normalized := make(map[string]string, len(labels))
	for key, value := range labels {
		if !validLabelKey(key) || !validLabelValue(value) {
			return nil, errors.New("invalid baseline label")
		}
		normalized[key] = value
	}
	return normalized, nil
}

// observedDeployment is a snapshot Deployment reduced to the
// compared configuration surface, already normalized.
type observedDeployment struct {
	labels     map[string]string
	containers []ContainerBaseline
}

func Analyze(baseline Baseline, snapshot contract.Snapshot, revision int64) ([]Finding, error) {
	normalized, err := NormalizeBaseline(baseline)
	if err != nil {
		return nil, err
	}
	observed := make(map[string]contract.Deployment, len(snapshot.Deployments))
	observedConfig := make(map[string]observedDeployment, len(snapshot.Deployments))
	for _, deployment := range snapshot.Deployments {
		if !validNamespace(deployment.Namespace) || !validDeploymentName(deployment.Name) {
			return nil, errors.New("snapshot contains invalid deployment identity")
		}
		key := resourceKey(deployment.Namespace, deployment.Name)
		if _, exists := observed[key]; exists {
			return nil, errors.New("snapshot contains duplicate deployment identity")
		}
		config, err := normalizeObserved(deployment)
		if err != nil {
			return nil, err
		}
		observed[key] = deployment
		observedConfig[key] = config
	}

	findings := make([]Finding, 0)
	expectedKeys := make(map[string]bool, len(normalized.Deployments))
	for _, expected := range normalized.Deployments {
		resource := resourceKey(expected.Namespace, expected.Name)
		expectedKeys[resource] = true
		actual, exists := observed[resource]
		if !exists {
			findings = append(findings, newFinding(
				resource+"/missing", expected, revision,
				fmt.Sprintf("Deployment %s/%s is missing; the baseline expects %d replicas.", expected.Namespace, expected.Name, expected.Replicas),
				map[string]int32{"replicas": expected.Replicas},
				map[string]bool{"exists": false},
			))
			continue
		}
		actualConfig := observedConfig[resource]
		if actual.Desired != expected.Replicas {
			findings = append(findings, newFinding(
				resource+"/replicas", expected, revision,
				fmt.Sprintf("Deployment %s/%s requests %d replicas; the baseline expects %d.", expected.Namespace, expected.Name, actual.Desired, expected.Replicas),
				map[string]int32{"replicas": expected.Replicas},
				map[string]int32{"replicas": actual.Desired},
			))
		}
		if expected.Containers != nil {
			expectedImages := imageMap(expected.Containers)
			observedImages := imageMap(actualConfig.containers)
			if !stringMapsEqual(expectedImages, observedImages) {
				findings = append(findings, newFinding(
					resource+"/images", expected, revision,
					fmt.Sprintf("Deployment %s/%s container images differ from the baseline.", expected.Namespace, expected.Name),
					expectedImages,
					observedImages,
				))
			}
			if finding, ok := environmentFinding(resource, expected, actualConfig, revision); ok {
				findings = append(findings, finding)
			}
		}
		if expected.Labels != nil && !stringMapsEqual(expected.Labels, actualConfig.labels) {
			findings = append(findings, newFinding(
				resource+"/labels", expected, revision,
				fmt.Sprintf("Deployment %s/%s labels differ from the baseline.", expected.Namespace, expected.Name),
				expected.Labels,
				actualConfig.labels,
			))
		}
	}

	for _, actual := range snapshot.Deployments {
		resource := resourceKey(actual.Namespace, actual.Name)
		if expectedKeys[resource] {
			continue
		}
		expected := DeploymentBaseline{Namespace: actual.Namespace, Name: actual.Name, Severity: "warning"}
		findings = append(findings, newFinding(
			resource+"/unexpected", expected, revision,
			fmt.Sprintf("Deployment %s/%s is not present in the configuration baseline.", actual.Namespace, actual.Name),
			map[string]bool{"managed": true},
			map[string]int32{"replicas": actual.Desired},
		))
	}

	sort.Slice(findings, func(i, j int) bool { return findings[i].Key < findings[j].Key })
	return findings, nil
}

func normalizeObserved(deployment contract.Deployment) (observedDeployment, error) {
	labels, err := normalizeLabels(deployment.Labels)
	if err != nil {
		return observedDeployment{}, errors.New("snapshot contains invalid deployment labels")
	}
	if labels == nil {
		labels = map[string]string{}
	}
	containers := make([]ContainerBaseline, 0, len(deployment.Containers))
	for _, container := range deployment.Containers {
		containers = append(containers, ContainerBaseline{
			Name:     container.Name,
			Image:    container.Image,
			EnvNames: container.EnvNames,
		})
	}
	normalizedContainers, err := normalizeContainers(containers)
	if err != nil {
		return observedDeployment{}, errors.New("snapshot contains invalid deployment containers")
	}
	return observedDeployment{labels: labels, containers: normalizedContainers}, nil
}

// environmentFinding compares env var NAMES for containers managed
// in the baseline and present in both baseline and snapshot.
// Added/removed containers are covered by the images finding.
func environmentFinding(resource string, expected DeploymentBaseline, actual observedDeployment, revision int64) (Finding, bool) {
	observedByName := make(map[string]ContainerBaseline, len(actual.containers))
	for _, container := range actual.containers {
		observedByName[container.Name] = container
	}
	expectedEnv := make(map[string][]string)
	observedEnv := make(map[string][]string)
	for _, container := range expected.Containers {
		if container.EnvNames == nil {
			continue
		}
		actualContainer, exists := observedByName[container.Name]
		if !exists {
			continue
		}
		if !stringSlicesEqual(container.EnvNames, actualContainer.EnvNames) {
			expectedEnv[container.Name] = container.EnvNames
			observedNames := actualContainer.EnvNames
			if observedNames == nil {
				observedNames = []string{}
			}
			observedEnv[container.Name] = observedNames
		}
	}
	if len(expectedEnv) == 0 {
		return Finding{}, false
	}
	return newFinding(
		resource+"/environment", expected, revision,
		fmt.Sprintf("Deployment %s/%s environment variable names differ from the baseline.", expected.Namespace, expected.Name),
		expectedEnv,
		observedEnv,
	), true
}

func imageMap(containers []ContainerBaseline) map[string]string {
	images := make(map[string]string, len(containers))
	for _, container := range containers {
		images[container.Name] = container.Image
	}
	return images
}

func stringMapsEqual(left, right map[string]string) bool {
	if len(left) != len(right) {
		return false
	}
	for key, value := range left {
		if other, ok := right[key]; !ok || other != value {
			return false
		}
	}
	return true
}

func stringSlicesEqual(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func newFinding(key string, baseline DeploymentBaseline, revision int64, message string, expected, observed any) Finding {
	expectedJSON, _ := json.Marshal(expected)
	observedJSON, _ := json.Marshal(observed)
	return Finding{
		Key:              "Deployment/" + key,
		ResourceKind:     "Deployment",
		Namespace:        baseline.Namespace,
		Name:             baseline.Name,
		Severity:         baseline.Severity,
		Message:          message,
		BaselineRevision: revision,
		Expected:         expectedJSON,
		Observed:         observedJSON,
	}
}

func resourceKey(namespace, name string) string {
	return namespace + "/" + name
}

func validNamespace(value string) bool {
	return len(value) > 0 && len(value) <= 63 && kubernetesLabelPattern.MatchString(value)
}

func validDeploymentName(value string) bool {
	if len(value) == 0 || len(value) > 253 || !kubernetesSubdomainPattern.MatchString(value) {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) > 63 {
			return false
		}
	}
	return true
}

func validContainerName(value string) bool {
	return len(value) > 0 && len(value) <= 63 && kubernetesLabelPattern.MatchString(value)
}

func validImage(value string) bool {
	if len(value) == 0 || len(value) > contract.MaxImageLength {
		return false
	}
	for _, r := range value {
		if r <= 32 || r == 127 {
			return false
		}
	}
	return true
}

func validLabelKey(value string) bool {
	if len(value) == 0 || len(value) > 253 {
		return false
	}
	name := value
	if prefix, rest, found := strings.Cut(value, "/"); found {
		if !kubernetesSubdomainPattern.MatchString(prefix) {
			return false
		}
		name = rest
	}
	return len(name) > 0 && len(name) <= 63 && labelNamePattern.MatchString(name)
}

func validLabelValue(value string) bool {
	return len(value) <= 63 && (value == "" || labelNamePattern.MatchString(value))
}
