package security

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/hamadalikhan8770/kubernets/services/collector/contract"
)

// Finding is one evaluated check hit against a pod (or one of
// its containers). Key is the stable dedupe identity:
// <check_id>|Pod|<namespace>/<name>[/<container>].
type Finding struct {
	Key               string
	CheckID           string
	Category          string
	Severity          string
	Title             string
	ResourceKind      string
	ResourceNamespace string
	ResourceName      string
	Details           json.RawMessage
}

// dangerousCapabilitySet holds capability names whose addition
// materially weakens container isolation (normalised to upper
// case; matching is case-insensitive on the collected names).
var dangerousCapabilitySet = map[string]bool{
	"ALL":        true,
	"BPF":        true,
	"NET_ADMIN":  true,
	"SYS_ADMIN":  true,
	"SYS_MODULE": true,
	"SYS_PTRACE": true,
}

// Evaluate runs the v1 catalogue over a snapshot and returns
// the deterministic, key-sorted finding set. Snapshots without
// the security capability marker are unevaluable and return
// nil: the caller must not persist or resolve anything for
// them, and the UI must never present that as a pass.
func Evaluate(snapshot contract.Snapshot) []Finding {
	if !snapshot.SecurityMetadata {
		return nil
	}
	findings := []Finding{}
	for _, pod := range snapshot.Pods {
		if pod.Security == nil {
			continue
		}
		findings = append(findings, evaluatePod(pod)...)
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].Key < findings[j].Key })
	return findings
}

func evaluatePod(pod contract.Pod) []Finding {
	sec := pod.Security
	findings := []Finding{}
	add := func(checkID, container string, evidence map[string]any) {
		check, ok := Checks[checkID]
		if !ok {
			return
		}
		key := checkID + "|Pod|" + pod.Namespace + "/" + pod.Name
		if container != "" {
			key += "/" + container
		}
		details, err := json.Marshal(map[string]any{
			"check_id":          checkID,
			"catalogue_version": CatalogueVersion,
			"explanation":       check.Explanation,
			"guidance":          check.Guidance,
			"evidence":          evidence,
		})
		if err != nil {
			return
		}
		findings = append(findings, Finding{
			Key:               key,
			CheckID:           checkID,
			Category:          check.Category,
			Severity:          check.Severity,
			Title:             check.Title,
			ResourceKind:      "Pod",
			ResourceNamespace: pod.Namespace,
			ResourceName:      pod.Name,
			Details:           json.RawMessage(details),
		})
	}

	// KSR-HOST-001: host namespaces (pod level).
	hostFlags := []string{}
	if sec.HostNetwork {
		hostFlags = append(hostFlags, "hostNetwork")
	}
	if sec.HostPID {
		hostFlags = append(hostFlags, "hostPID")
	}
	if sec.HostIPC {
		hostFlags = append(hostFlags, "hostIPC")
	}
	if len(hostFlags) > 0 {
		add("KSR-HOST-001", "", map[string]any{"host_namespaces": hostFlags})
	}

	// KSR-SA-001: service-account token automount (pod level).
	// Fires unless automount is explicitly false.
	if sec.AutomountSAToken == nil || *sec.AutomountSAToken {
		add("KSR-SA-001", "", map[string]any{
			"service_account":    pod.ServiceAccount,
			"automount_sa_token": describeBool(sec.AutomountSAToken),
		})
	}

	for _, container := range sec.Containers {
		// KSR-PRIV-001: privileged container.
		if container.Privileged != nil && *container.Privileged {
			add("KSR-PRIV-001", container.Name, map[string]any{
				"container":                  container.Name,
				"privileged":                 true,
				"allow_privilege_escalation": describeBool(container.AllowPrivilegeEscalation),
			})
		}

		// KSR-CAP-001: dangerous capabilities added.
		if dangerous := dangerousCapabilities(container.CapabilitiesAdd); len(dangerous) > 0 {
			add("KSR-CAP-001", container.Name, map[string]any{
				"container":        container.Name,
				"capabilities_add": dangerous,
			})
		}

		// KSR-ROOT-001: no explicit non-root constraint.
		// Effective values fall back container -> pod,
		// matching Kubernetes precedence.
		effectiveNonRoot, nonRootSource := effectiveBool(container.RunAsNonRoot, sec.RunAsNonRoot)
		effectiveUser, userSource := effectiveInt(container.RunAsUser, sec.RunAsUser)
		nonRootConstrained := effectiveNonRoot != nil && *effectiveNonRoot
		userConstrained := effectiveUser != nil && *effectiveUser != 0
		if !nonRootConstrained && !userConstrained {
			add("KSR-ROOT-001", container.Name, map[string]any{
				"container":              container.Name,
				"run_as_non_root":        describeBool(effectiveNonRoot),
				"run_as_non_root_source": nonRootSource,
				"run_as_user":            describeInt(effectiveUser),
				"run_as_user_source":     userSource,
			})
		}

		// KSR-ESC-001: privilege escalation not disallowed.
		if container.AllowPrivilegeEscalation == nil || *container.AllowPrivilegeEscalation {
			add("KSR-ESC-001", container.Name, map[string]any{
				"container":                  container.Name,
				"allow_privilege_escalation": describeBool(container.AllowPrivilegeEscalation),
			})
		}

		// KSR-IMG-001: image not pinned by digest.
		if imageUnpinned(container.Image) {
			add("KSR-IMG-001", container.Name, map[string]any{
				"container": container.Name,
				"image":     container.Image,
			})
		}

		// KSR-PROBE-001/002: missing probes.
		if !container.HasReadinessProbe {
			add("KSR-PROBE-001", container.Name, map[string]any{"container": container.Name})
		}
		if !container.HasLivenessProbe {
			add("KSR-PROBE-002", container.Name, map[string]any{
				"container":         container.Name,
				"has_startup_probe": container.HasStartupProbe,
			})
		}

		// KSR-RES-001: missing requests or limits.
		if !container.HasRequests || !container.HasLimits {
			add("KSR-RES-001", container.Name, map[string]any{
				"container":    container.Name,
				"has_requests": container.HasRequests,
				"has_limits":   container.HasLimits,
			})
		}

		// KSR-ROFS-001: writable root filesystem.
		if container.ReadOnlyRootFilesystem == nil || !*container.ReadOnlyRootFilesystem {
			add("KSR-ROFS-001", container.Name, map[string]any{
				"container":                 container.Name,
				"read_only_root_filesystem": describeBool(container.ReadOnlyRootFilesystem),
			})
		}
	}
	return findings
}

// EvaluateSnapshot persists the evaluated findings for one
// freshly ingested, security-capable snapshot inside the
// ingestion transaction, mirroring the drift evaluator:
// upsert by (cluster_id, finding_key) with reopen counting,
// then resolve open pod findings that are no longer present.
// detected_at is preserved across re-detections; lifecycle
// timestamps come from the snapshot's collection time.
func EvaluateSnapshot(ctx context.Context, tx *sql.Tx, providerID, customerID, clusterID string, snapshot contract.Snapshot) error {
	if !snapshot.SecurityMetadata {
		return nil
	}
	findings := Evaluate(snapshot)
	activeKeys := make([]string, 0, len(findings))
	for _, finding := range findings {
		activeKeys = append(activeKeys, finding.Key)
	}
	activeJSON, err := json.Marshal(activeKeys)
	if err != nil {
		return fmt.Errorf("encode active security findings: %w", err)
	}

	for _, finding := range findings {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO security_findings
				(provider_id, customer_id, cluster_id, detected_at, category,
				 severity, title, details, finding_key, check_id,
				 resource_kind, resource_namespace, resource_name, status,
				 last_seen_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, $10,
			        $11, $12, $13, 'open', $4)
			ON CONFLICT (cluster_id, finding_key) DO UPDATE
			   SET category = EXCLUDED.category,
			       severity = EXCLUDED.severity,
			       title = EXCLUDED.title,
			       details = EXCLUDED.details,
			       check_id = EXCLUDED.check_id,
			       resource_kind = EXCLUDED.resource_kind,
			       resource_namespace = EXCLUDED.resource_namespace,
			       resource_name = EXCLUDED.resource_name,
			       status = 'open',
			       resolved_at = NULL,
			       reopen_count = security_findings.reopen_count
			           + CASE WHEN security_findings.status = 'resolved' THEN 1 ELSE 0 END,
			       last_seen_at = EXCLUDED.last_seen_at`,
			providerID, customerID, clusterID, snapshot.CollectedAt,
			finding.Category, finding.Severity, finding.Title,
			string(finding.Details), finding.Key, finding.CheckID,
			finding.ResourceKind, finding.ResourceNamespace,
			finding.ResourceName)
		if err != nil {
			return fmt.Errorf("upsert security finding: %w", err)
		}
	}

	_, err = tx.ExecContext(ctx, `
		UPDATE security_findings
		   SET status = 'resolved', resolved_at = $4
		 WHERE provider_id = $1 AND customer_id = $2 AND cluster_id = $3
		   AND resource_kind = 'Pod' AND status = 'open'
		   AND NOT EXISTS (
		       SELECT 1
		         FROM jsonb_array_elements_text($5::jsonb) AS active(key)
		        WHERE active.key = security_findings.finding_key
		   )`, providerID, customerID, clusterID,
		snapshot.CollectedAt, string(activeJSON))
	if err != nil {
		return fmt.Errorf("resolve cleared security findings: %w", err)
	}
	return nil
}

func dangerousCapabilities(added []string) []string {
	found := []string{}
	seen := map[string]bool{}
	for _, capability := range added {
		normalized := strings.ToUpper(capability)
		if dangerousCapabilitySet[normalized] && !seen[normalized] {
			seen[normalized] = true
			found = append(found, normalized)
		}
	}
	sort.Strings(found)
	return found
}

// imageUnpinned reports whether an image reference is not
// pinned by digest and uses an implicit or "latest" tag.
// A registry port (host:5000/image) is not mistaken for a tag.
func imageUnpinned(image string) bool {
	if strings.Contains(image, "@") {
		return false
	}
	name := image
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	i := strings.Index(name, ":")
	if i < 0 {
		return true
	}
	return name[i+1:] == "latest"
}

func describeBool(value *bool) string {
	if value == nil {
		return "unset"
	}
	if *value {
		return "true"
	}
	return "false"
}

func describeInt(value *int64) any {
	if value == nil {
		return "unset"
	}
	return *value
}

func effectiveBool(container, pod *bool) (*bool, string) {
	if container != nil {
		return container, "container"
	}
	if pod != nil {
		return pod, "pod"
	}
	return nil, "unset"
}

func effectiveInt(container, pod *int64) (*int64, string) {
	if container != nil {
		return container, "container"
	}
	if pod != nil {
		return pod, "pod"
	}
	return nil, "unset"
}
