# KubeService cluster-health collector

The collector performs read-only Kubernetes API requests for the
API server version (`/version`), nodes, namespaces, pods,
deployments, and events. It never requests Secret objects
or performs Kubernetes writes. It creates a bounded versioned health
snapshot and sends it to the KubeService ingestion endpoint.
Deployment entries include the requested replica count (`spec.replicas`),
container images and environment variable **names** from the pod template,
and metadata labels, used by the configuration-drift evaluator. Env values
(inline or via `valueFrom`) are never decoded from API responses and are
absent from the snapshot contract by design; init/ephemeral containers and
volumes are not collected. Collection remains get/list only under the
existing RBAC — no Secret or ConfigMap access was added.

For upgrade readiness (Phase 6) the snapshot also carries the API
server `gitVersion` from `/version` (`server_version`, best-effort:
an unreadable or unrecognised version leaves it empty rather than
failing collection) and each node's `kubeletVersion` from
`status.nodeInfo` (`kubelet_version`). The Helm ClusterRole grants
exactly one non-resource URL for this, `get` on `/version`; no new
resource permissions were added.

For security & reliability checks (Phase 7) each pod entry also
carries only the named non-sensitive pod spec fields used by the
catalogue: service-account name, `hostNetwork`/`hostPID`/`hostIPC`,
token automount, pod/container `securityContext` identity and
privilege booleans/ids (unset-vs-set preserved), capability `add`
names, probe presence, resource request/limit presence, and the
container image reference. Args, commands, env values/`valueFrom`,
volumes and mounts are never decoded; init/ephemeral containers are
not collected in v1. Snapshots set `security_metadata: true` only
when every pod carries this metadata; the API rejects mixed
snapshots. These fields ride the already-permitted pods list
response — **no new RBAC permissions** (ClusterRole unchanged except
the chart `appVersion` bump to 0.3.0). Upgrade order: deploy the API
first (older APIs reject unknown fields), then the collector.

## Runtime configuration

In-cluster deployments use the projected service-account token and CA at
Kubernetes' standard paths. The projected token file is re-read for every
Kubernetes API request, so token rotation takes effect without restarting the
collector. `KUBERNETES_BEARER_TOKEN` remains supported for controlled local
development and tests; when set, it takes precedence over the token file.
The Helm chart grants only `get` and `list` on nodes, namespaces, pods,
deployments, and events, plus `get` on the non-resource `/version`
endpoint. The KubeService machine
credential must be provisioned separately and referenced as an existing
Kubernetes Secret; the chart never contains credential contents.

| Variable | Required | Default | Description |
|---|---:|---|---|
| `KUBERNETES_API_URL` | Yes | — | HTTPS Kubernetes API origin |
| `KUBERNETES_BEARER_TOKEN` | No | — | Direct token for controlled local use; prefer a token file |
| `KUBERNETES_TOKEN_FILE` | No | Service-account token path | Kubernetes bearer token file |
| `KUBERNETES_CA_FILE` | No | Service-account CA when present | Trusted CA bundle for Kubernetes API TLS |
| `KUBESERVICE_API_URL` | Yes | — | HTTPS API origin; local Compose uses its internal `api` service |
| `KUBESERVICE_COLLECTOR_TOKEN` | No | — | Direct machine credential; prefer a token file |
| `KUBESERVICE_COLLECTOR_TOKEN_FILE` | No | — | File containing the cluster credential |
| `KUBESERVICE_API_CA_FILE` | No | System trust store | Optional KubeService API CA bundle |
| `KUBESERVICE_ALLOW_INSECURE_HTTP` | No | `false` | Explicit opt-in for the local Compose service only |
| `COLLECTOR_INTERVAL` | No | `5m` | Periodic collection interval (`10s`–`24h`) |
| `COLLECTOR_TIMEOUT` | No | `4m` | Maximum duration of one collection (`1s`–`10m`) |
| `COLLECTOR_RETRY_ATTEMPTS` | No | `5` | Total delivery attempts (`1`–`8`) |
| `COLLECTOR_RETRY_BASE_DELAY` | No | `1s` | Initial retry backoff |
| `COLLECTOR_RETRY_MAX_DELAY` | No | `30s` | Maximum exponential backoff |
| `COLLECTOR_VERSION` | No | `dev` | Collector build version, at most 64 bytes |

Collection begins immediately, then runs serially on the configured interval.
Retryable transport, 429, and server failures reuse the same snapshot and
collection ID; permanent 4xx responses are not retried. SIGINT/SIGTERM
cancels active requests and stops the scheduler. Logs contain only generic
stage messages; credentials, authorization headers, and snapshot bodies are
not logged.

## Machine credentials and ingestion

Create credentials as a provider administrator for an active cluster:

```text
POST /api/v1/clusters/{clusterID}/collector-credentials
DELETE /api/v1/clusters/{clusterID}/collector-credentials/{credentialID}
```

The generated format is `ksc_<credential UUID>.<base64url 256-bit secret>`.
The raw credential is returned once at creation. PostgreSQL stores only the
SHA-256 digest; credentials expire after 90 days by default (maximum one
year) and can be revoked immediately. The dedicated machine endpoint is
`POST /api/v1/collector/snapshots`; it is not protected by human OIDC
middleware. Provider/customer/cluster scope comes only from the verified
credential record and database relationships, never from snapshot input.
An identical retry is accepted without creating another row; a changed
snapshot using the same collection ID returns 409.

## Local profile

The collector is opt-in and does not start with the regular local stack.
Create the three secret files referenced by `.env` under the gitignored
`.local/collector/` directory: a least-privilege Kubernetes token, its
trusted cluster CA certificate, and a one-time-issued KubeService collector
credential. Then start only when those files and the API are configured:

```powershell
docker compose --profile collector up -d --build
```

Never use an administrator kubeconfig token, commit these files, put raw
credentials in Compose values, or enable the insecure HTTP option outside
the local Compose network. The local AWS emulator does not mint the tenant
claims required for collector-credential administration; it does not bypass
API authorization. Configure an approved OIDC issuer and provisioned
provider-admin identity before issuing a local machine credential.

## Verification status

Unit, race, delivery, credential, and PostgreSQL integration tests exercise
the collector pipeline. Live disposable-cluster verification completed in
PR #56 (CI job `Phase 4 live Kind e2e`, run 53216623152) via
`scripts/tests/phase4-kind-e2e.mjs`: a fresh Kind cluster with the Helm
chart's RBAC verified by `kubectl auth can-i` and live HTTP checks, real
collection by both an in-cluster Helm pod (HTTPS to a throwaway local CA/TLS
proxy) and a host binary (immediate + scheduled), delivery to the Go
ingestion API, PostgreSQL persistence/RLS/idempotency checks, dashboard
visibility as `provider_admin`, and credential revocation with cleanup.
Scope limits: CI-runner evidence only — running the same harness on a local
Docker Desktop machine remains the reproduction step (see
`docs/local-development.md` §12); it is not yet recorded as done anywhere.
