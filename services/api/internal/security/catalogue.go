package security

// CatalogueVersion identifies this exact set of checks. It is
// stamped into every finding's details so results stay
// reproducible against the rules that produced them. Bump it
// whenever a check's identity, severity, explanation or
// guidance changes; append new checks without reusing IDs.
const CatalogueVersion = "2027-01-02.1"

// Check is one deterministic security/reliability rule over
// pod spec metadata. Checks never inspect Secret contents,
// env values, or any workload data beyond the contract's
// named security fields.
type Check struct {
	ID          string
	Category    string
	Title       string
	Severity    string
	Explanation string
	Guidance    string
}

// Checks is the v1 catalogue, keyed by stable check ID.
var Checks = map[string]Check{
	"KSR-PRIV-001": {
		ID:          "KSR-PRIV-001",
		Category:    "privilege",
		Title:       "Privileged container",
		Severity:    "critical",
		Explanation: "The container runs in privileged mode, which grants root-equivalent access to the host and effectively removes container isolation.",
		Guidance:    "Set privileged: false in the container securityContext and request only the specific capabilities the workload needs.",
	},
	"KSR-HOST-001": {
		ID:          "KSR-HOST-001",
		Category:    "host-access",
		Title:       "Host namespaces requested",
		Severity:    "high",
		Explanation: "The pod shares the host network, PID, or IPC namespace, weakening isolation from the node and other workloads.",
		Guidance:    "Remove hostNetwork/hostPID/hostIPC unless this is a dedicated node-level system workload; document the justification if it is required.",
	},
	"KSR-CAP-001": {
		ID:          "KSR-CAP-001",
		Category:    "capabilities",
		Title:       "Dangerous Linux capabilities added",
		Severity:    "high",
		Explanation: "The container adds powerful Linux capabilities (such as SYS_ADMIN or NET_ADMIN) that can be used to escape container restrictions.",
		Guidance:    "Drop ALL capabilities and add back only the minimum the workload requires.",
	},
	"KSR-ROOT-001": {
		ID:          "KSR-ROOT-001",
		Category:    "identity",
		Title:       "No explicit non-root user constraint",
		Severity:    "medium",
		Explanation: "Neither the pod nor the container explicitly requires a non-root user (runAsNonRoot) or a non-zero runAsUser, so the process identity depends on the image default and may be root.",
		Guidance:    "Set runAsNonRoot: true and an explicit non-zero runAsUser at pod or container level. This records a missing explicit constraint; it does not prove the container runs as root.",
	},
	"KSR-ESC-001": {
		ID:          "KSR-ESC-001",
		Category:    "privilege",
		Title:       "Privilege escalation not explicitly disallowed",
		Severity:    "medium",
		Explanation: "allowPrivilegeEscalation is not explicitly set to false, so processes may gain root privileges inside the container via setuid binaries.",
		Guidance:    "Set allowPrivilegeEscalation: false in the container securityContext. Privileged containers ignore this setting and must be fixed separately.",
	},
	"KSR-SA-001": {
		ID:          "KSR-SA-001",
		Category:    "service-account",
		Title:       "Service-account token automount not explicitly disabled",
		Severity:    "low",
		Explanation: "automountServiceAccountToken is not explicitly false, so the pod receives a Kubernetes API token by default (subject to cluster defaults).",
		Guidance:    "Set automountServiceAccountToken: false unless the workload calls the Kubernetes API, and bind its service account with least-privilege RBAC.",
	},
	"KSR-IMG-001": {
		ID:          "KSR-IMG-001",
		Category:    "supply-chain",
		Title:       "Container image not pinned by digest",
		Severity:    "low",
		Explanation: "The image reference uses a mutable tag (or no tag), so the exact code that will run can change without any manifest change.",
		Guidance:    "Pin images by digest (image@sha256:...) in addition to a version tag, especially for production workloads.",
	},
	"KSR-PROBE-001": {
		ID:          "KSR-PROBE-001",
		Category:    "probes",
		Title:       "Missing readiness probe",
		Severity:    "medium",
		Explanation: "The container defines no readiness probe, so it can receive traffic before it is actually able to serve requests.",
		Guidance:    "Add a readiness probe that reflects the container's ability to serve traffic.",
	},
	"KSR-PROBE-002": {
		ID:          "KSR-PROBE-002",
		Category:    "probes",
		Title:       "Missing liveness probe",
		Severity:    "low",
		Explanation: "The container defines no liveness probe, so a wedged or deadlocked process may never be restarted by Kubernetes.",
		Guidance:    "Add a liveness probe; keep a separate startup probe if the application is slow to start.",
	},
	"KSR-RES-001": {
		ID:          "KSR-RES-001",
		Category:    "resources",
		Title:       "Missing resource requests or limits",
		Severity:    "low",
		Explanation: "The container does not define resource requests and/or limits (cpu/memory), so scheduling and noisy-neighbour protection rely on cluster defaults.",
		Guidance:    "Set cpu/memory requests for scheduling and limits for protection; this check records presence only, not value adequacy.",
	},
	"KSR-ROFS-001": {
		ID:          "KSR-ROFS-001",
		Category:    "filesystem",
		Title:       "Writable root filesystem not prevented",
		Severity:    "info",
		Explanation: "readOnlyRootFilesystem is not explicitly true, so the container root filesystem is writable unless mounted otherwise.",
		Guidance:    "Set readOnlyRootFilesystem: true and mount emptyDir or tmpfs volumes for the paths the workload must write.",
	},
}

// Lookup returns the catalogue entry for a check ID.
func Lookup(id string) (Check, bool) {
	check, ok := Checks[id]
	return check, ok
}
