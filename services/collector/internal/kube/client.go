package kube

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/hamadalikhan8770/kubernets/services/collector/contract"
)

const maxKubernetesResponseBytes = 4 << 20

var namespacePattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

type Config struct {
	APIURL      string
	BearerToken string
	TokenFile   string
	CAFile      string
}

type Snapshot = contract.Snapshot
type Node = contract.Node
type Pod = contract.Pod
type Deployment = contract.Deployment
type Container = contract.Container
type Event = contract.Event

type Client struct {
	apiURL    string
	token     string
	tokenFile string
	http      *http.Client
}

func ConfigFromEnv() (Config, error) {
	cfg := Config{
		APIURL: strings.TrimRight(strings.TrimSpace(os.Getenv("KUBERNETES_API_URL")), "/"),
		CAFile: strings.TrimSpace(os.Getenv("KUBERNETES_CA_FILE")),
	}
	cfg.BearerToken = strings.TrimSpace(os.Getenv("KUBERNETES_BEARER_TOKEN"))
	if cfg.BearerToken == "" {
		cfg.TokenFile = strings.TrimSpace(os.Getenv("KUBERNETES_TOKEN_FILE"))
		if cfg.TokenFile == "" {
			cfg.TokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
		}
		if _, err := readServiceAccountToken(cfg.TokenFile); err != nil {
			return Config{}, err
		}
	}
	if cfg.CAFile == "" {
		defaultCA := "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
		if _, err := os.Stat(defaultCA); err == nil {
			cfg.CAFile = defaultCA
		} else if !errors.Is(err, os.ErrNotExist) {
			return Config{}, errors.New("unable to inspect Kubernetes service-account CA file")
		}
	}
	if cfg.APIURL == "" {
		return Config{}, errors.New("KUBERNETES_API_URL is required")
	}
	if cfg.BearerToken == "" && cfg.TokenFile == "" {
		return Config{}, errors.New("Kubernetes bearer token is required")
	}
	if _, err := parseAPIURL(cfg.APIURL); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func New(cfg Config) (*Client, error) {
	apiURL, err := parseAPIURL(cfg.APIURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.BearerToken) == "" && strings.TrimSpace(cfg.TokenFile) == "" {
		return nil, errors.New("Kubernetes bearer token is required")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CAFile != "" {
		caPEM, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, errors.New("unable to read Kubernetes CA file")
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("Kubernetes CA file contains no valid certificates")
		}
		tlsConfig.RootCAs = pool
	}
	return &Client{
		apiURL:    strings.TrimRight(apiURL.String(), "/"),
		token:     strings.TrimSpace(cfg.BearerToken),
		tokenFile: strings.TrimSpace(cfg.TokenFile),
		http: &http.Client{
			Timeout:   20 * time.Second,
			Transport: &http.Transport{TLSClientConfig: tlsConfig},
		},
	}, nil
}

func parseAPIURL(value string) (*url.URL, error) {
	parsed, err := url.ParseRequestURI(strings.TrimSpace(value))
	if err != nil || parsed.Host == "" || parsed.User != nil ||
		parsed.RawQuery != "" || parsed.Fragment != "" ||
		(parsed.Path != "" && parsed.Path != "/") {
		return nil, errors.New("invalid KUBERNETES_API_URL")
	}
	if parsed.Scheme != "https" &&
		!(parsed.Scheme == "http" && (parsed.Hostname() == "localhost" || parsed.Hostname() == "127.0.0.1")) {
		return nil, errors.New("KUBERNETES_API_URL must use HTTPS except for localhost testing")
	}
	return parsed, nil
}

func (c *Client) Collect(ctx context.Context, collectorVersion string) (Snapshot, error) {
	collectionID, err := contract.NewCollectionID()
	if err != nil {
		return Snapshot{}, errors.New("unable to generate collection identifier")
	}
	snapshot := Snapshot{
		SchemaVersion:    contract.SchemaVersion,
		CollectionID:     collectionID,
		CollectedAt:      time.Now().UTC(),
		CollectorVersion: collectorVersion,
		SecurityMetadata: true,
		Nodes:            []Node{},
		Pods:             []Pod{},
		Deployments:      []Deployment{},
		Events:           []Event{},
	}

	// The API server version (/version gitVersion) is collected
	// best-effort for upgrade readiness: a failure or a provider
	// version format this collector does not recognise leaves the
	// field empty instead of failing the whole collection, so
	// health/drift collection keeps working on older clusters.
	var serverVersion struct {
		GitVersion string `json:"gitVersion"`
	}
	if err := c.get(ctx, "/version", &serverVersion); err == nil {
		if version := strings.TrimSpace(serverVersion.GitVersion); contract.IsValidVersionString(version) {
			snapshot.ServerVersion = version
		}
	}

	var nodeList struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Status struct {
				Conditions []struct {
					Type   string `json:"type"`
					Status string `json:"status"`
				} `json:"conditions"`
				NodeInfo struct {
					KubeletVersion string `json:"kubeletVersion"`
				} `json:"nodeInfo"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := c.get(ctx, "/api/v1/nodes", &nodeList); err != nil {
		return Snapshot{}, err
	}
	if len(nodeList.Items) > contract.MaxNodes {
		return Snapshot{}, errors.New("Kubernetes node count exceeds collection limit")
	}
	for _, item := range nodeList.Items {
		ready := false
		for _, condition := range item.Status.Conditions {
			if condition.Type == "Ready" {
				ready = condition.Status == "True"
				break
			}
		}
		kubeletVersion := strings.TrimSpace(item.Status.NodeInfo.KubeletVersion)
		if !contract.IsValidVersionString(kubeletVersion) {
			kubeletVersion = ""
		}
		snapshot.Nodes = append(snapshot.Nodes, Node{
			Name: item.Metadata.Name, Ready: ready, KubeletVersion: kubeletVersion,
		})
	}

	var namespaceList struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := c.get(ctx, "/api/v1/namespaces", &namespaceList); err != nil {
		return Snapshot{}, err
	}
	if len(namespaceList.Items) > 250 {
		return Snapshot{}, errors.New("Kubernetes namespace count exceeds collection limit")
	}
	for _, namespace := range namespaceList.Items {
		name := namespace.Metadata.Name
		if len(name) > 63 || !namespacePattern.MatchString(name) {
			return Snapshot{}, errors.New("Kubernetes returned an invalid namespace name")
		}
		namespacePath := url.PathEscape(name)

		var podList struct {
			Items []struct {
				Metadata struct {
					Name string `json:"name"`
				} `json:"metadata"`
				Spec   kubePodSpec `json:"spec"`
				Status struct {
					Phase      string `json:"phase"`
					Reason     string `json:"reason"`
					Conditions []struct {
						Type   string `json:"type"`
						Status string `json:"status"`
					} `json:"conditions"`
				} `json:"status"`
			} `json:"items"`
		}
		if err := c.get(ctx, "/api/v1/namespaces/"+namespacePath+"/pods", &podList); err != nil {
			return Snapshot{}, err
		}
		if len(snapshot.Pods)+len(podList.Items) > contract.MaxPods {
			return Snapshot{}, errors.New("Kubernetes pod count exceeds collection limit")
		}
		for _, item := range podList.Items {
			ready := false
			for _, condition := range item.Status.Conditions {
				if condition.Type == "Ready" {
					ready = condition.Status == "True"
					break
				}
			}
			serviceAccount, security := podSecurity(item.Spec)
			snapshot.Pods = append(snapshot.Pods, Pod{
				Namespace:      name,
				Name:           item.Metadata.Name,
				Phase:          item.Status.Phase,
				Ready:          ready,
				Reason:         item.Status.Reason,
				ServiceAccount: serviceAccount,
				Security:       security,
			})
		}

		var deploymentList struct {
			Items []struct {
				Metadata struct {
					Name   string            `json:"name"`
					Labels map[string]string `json:"labels"`
				} `json:"metadata"`
				Spec struct {
					Replicas *int32 `json:"replicas"`
					Template struct {
						Spec struct {
							// Only name/image/env names are decoded.
							// Env values and valueFrom are deliberately
							// never read from the API response: they can
							// carry Secret data, which this collector
							// must never collect (see contract.Container).
							// Init containers are likewise not decoded.
							Containers []struct {
								Name  string `json:"name"`
								Image string `json:"image"`
								Env   []struct {
									Name string `json:"name"`
								} `json:"env"`
							} `json:"containers"`
						} `json:"spec"`
					} `json:"template"`
				} `json:"spec"`
				Status struct {
					ReadyReplicas     int32 `json:"readyReplicas"`
					AvailableReplicas int32 `json:"availableReplicas"`
					UpdatedReplicas   int32 `json:"updatedReplicas"`
				} `json:"status"`
			} `json:"items"`
		}
		if err := c.get(ctx, "/apis/apps/v1/namespaces/"+namespacePath+"/deployments", &deploymentList); err != nil {
			return Snapshot{}, err
		}
		if len(snapshot.Deployments)+len(deploymentList.Items) > contract.MaxDeployments {
			return Snapshot{}, errors.New("Kubernetes deployment count exceeds collection limit")
		}
		for _, item := range deploymentList.Items {
			desired := int32(1)
			if item.Spec.Replicas != nil {
				desired = *item.Spec.Replicas
			}
			if len(item.Spec.Template.Spec.Containers) > contract.MaxContainersPerDeployment ||
				len(item.Metadata.Labels) > contract.MaxLabelsPerDeployment {
				return Snapshot{}, errors.New("Kubernetes deployment configuration exceeds collection limits")
			}
			var labels map[string]string
			if len(item.Metadata.Labels) > 0 {
				labels = make(map[string]string, len(item.Metadata.Labels))
				for key, value := range item.Metadata.Labels {
					labels[key] = value
				}
			}
			var containers []Container
			if len(item.Spec.Template.Spec.Containers) > 0 {
				containers = make([]Container, 0, len(item.Spec.Template.Spec.Containers))
				for _, container := range item.Spec.Template.Spec.Containers {
					seen := make(map[string]bool, len(container.Env))
					var envNames []string
					for _, env := range container.Env {
						if env.Name == "" || seen[env.Name] {
							continue
						}
						seen[env.Name] = true
						envNames = append(envNames, env.Name)
					}
					sort.Strings(envNames)
					if len(envNames) > contract.MaxEnvNamesPerContainer {
						return Snapshot{}, errors.New("Kubernetes deployment environment configuration exceeds collection limits")
					}
					containers = append(containers, Container{
						Name:     container.Name,
						Image:    container.Image,
						EnvNames: envNames,
					})
				}
				sort.Slice(containers, func(i, j int) bool {
					return containers[i].Name < containers[j].Name
				})
			}
			snapshot.Deployments = append(snapshot.Deployments, Deployment{
				Namespace:  name,
				Name:       item.Metadata.Name,
				Desired:    desired,
				Ready:      item.Status.ReadyReplicas,
				Available:  item.Status.AvailableReplicas,
				Updated:    item.Status.UpdatedReplicas,
				Labels:     labels,
				Containers: containers,
			})
		}

		var eventList struct {
			Items []struct {
				Metadata struct {
					Name string `json:"name"`
				} `json:"metadata"`
				Reason  string `json:"reason"`
				Type    string `json:"type"`
				Count   int32  `json:"count"`
				Message string `json:"message"`
			} `json:"items"`
		}
		if err := c.get(ctx, "/api/v1/namespaces/"+namespacePath+"/events", &eventList); err != nil {
			return Snapshot{}, err
		}
		if len(snapshot.Events)+len(eventList.Items) > contract.MaxEvents {
			return Snapshot{}, errors.New("Kubernetes event count exceeds collection limit")
		}
		for _, item := range eventList.Items {
			snapshot.Events = append(snapshot.Events, Event{
				Namespace: name,
				Name:      item.Metadata.Name,
				Reason:    item.Reason,
				Type:      item.Type,
				Count:     item.Count,
				Message:   item.Message,
			})
		}
	}
	if err := snapshot.Validate(); err != nil {
		return Snapshot{}, fmt.Errorf("Kubernetes snapshot validation failed: %w", err)
	}
	encoded, err := json.Marshal(snapshot)
	if err != nil || len(encoded) > contract.MaxSnapshotBytes {
		return Snapshot{}, errors.New("Kubernetes snapshot exceeds delivery size limit")
	}
	return snapshot, nil
}

func (c *Client) get(ctx context.Context, path string, dst any) error {
	if !allowedReadPath(path) {
		return errors.New("Kubernetes resource is not approved for collection")
	}
	token, err := c.bearerToken()
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.apiURL+path, nil)
	if err != nil {
		return errors.New("unable to create Kubernetes request")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return errors.New("Kubernetes API request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("Kubernetes API %s returned HTTP %d", path, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxKubernetesResponseBytes+1))
	if err != nil || len(body) > maxKubernetesResponseBytes {
		return errors.New("Kubernetes API response exceeds size limit")
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("decode Kubernetes API %s response: %w", path, err)
	}
	return nil
}

func (c *Client) bearerToken() (string, error) {
	if c.token != "" {
		return c.token, nil
	}
	if c.tokenFile == "" {
		return "", errors.New("Kubernetes bearer token is required")
	}
	return readServiceAccountToken(c.tokenFile)
}

func readServiceAccountToken(path string) (string, error) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return "", errors.New("unable to read Kubernetes service-account token")
	}
	token := strings.TrimSpace(string(contents))
	if token == "" {
		return "", errors.New("Kubernetes service-account token is empty")
	}
	return token, nil
}

func allowedReadPath(path string) bool {
	if path == "/api/v1/nodes" || path == "/api/v1/namespaces" || path == "/version" {
		return true
	}
	for _, candidate := range []struct {
		prefix string
		suffix string
	}{
		{prefix: "/api/v1/namespaces/", suffix: "/pods"},
		{prefix: "/api/v1/namespaces/", suffix: "/events"},
		{prefix: "/apis/apps/v1/namespaces/", suffix: "/deployments"},
	} {
		if strings.HasPrefix(path, candidate.prefix) && strings.HasSuffix(path, candidate.suffix) {
			namespace := strings.TrimSuffix(strings.TrimPrefix(path, candidate.prefix), candidate.suffix)
			return len(namespace) > 0 && !strings.Contains(namespace, "/") &&
				namespacePattern.MatchString(namespace)
		}
	}
	return false
}
