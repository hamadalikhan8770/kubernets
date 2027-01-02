package collector

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/hamadalikhan8770/kubernets/services/api/internal/drift"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/security"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/tenanttx"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/upgrade"
	"github.com/hamadalikhan8770/kubernets/services/collector/contract"
)

const (
	maxSnapshotAge  = 24 * time.Hour
	maxFutureSkew   = 5 * time.Minute
	snapshotStaleAt = 15 * time.Minute
)

type Handler struct {
	db *sql.DB
}

func NewHandler(db *sql.DB) *Handler {
	return &Handler{db: db}
}

type credentialProof struct {
	id         string
	secretHash [sha256.Size]byte
}

type credentialProofKey struct{}

// MachineAuth parses the dedicated collector credential format. Database
// verification happens inside the ingestion transaction so credential scope,
// revocation and the snapshot write share one atomic transaction.
func MachineAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		if r.URL.RawQuery != "" {
			writeError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		authorization := r.Header.Values("Authorization")
		if len(authorization) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		fields := strings.Fields(authorization[0])
		if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		proof, ok := parseCredential(fields[1])
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		ctx := context.WithValue(r.Context(), credentialProofKey{}, proof)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (h *Handler) Ingest(w http.ResponseWriter, r *http.Request) {
	proof, ok := r.Context().Value(credentialProofKey{}).(credentialProof)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if h.db == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable")
		return
	}
	if !isJSON(r.Header.Get("Content-Type")) {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, contract.MaxSnapshotBytes+1))
	if err != nil || len(body) > contract.MaxSnapshotBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large")
		return
	}
	var snapshot contract.Snapshot
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&snapshot); err != nil || decoder.Decode(new(any)) != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid_snapshot")
		return
	}
	if err := snapshot.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_snapshot")
		return
	}
	now := time.Now().UTC()
	if snapshot.CollectedAt.After(now.Add(maxFutureSkew)) || snapshot.CollectedAt.Before(now.Add(-maxSnapshotAge)) {
		writeError(w, http.StatusBadRequest, "invalid_snapshot")
		return
	}
	summary, err := json.Marshal(snapshot)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_snapshot")
		return
	}

	status := contract.HealthStatus(snapshot)
	result := http.StatusCreated
	err = tenanttx.WithCollectorTx(r.Context(), h.db, proof.id, proof.secretHash[:],
		func(tx *sql.Tx, scope tenanttx.CollectorScope) error {
			if err := drift.LockCluster(r.Context(), tx, scope.ClusterID); err != nil {
				return err
			}
			inserted, err := tx.ExecContext(r.Context(), `
				INSERT INTO cluster_health_snapshots
					(provider_id, customer_id, cluster_id, collection_id, collected_at,
					 status, summary, schema_version, collector_version)
				VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9)
				ON CONFLICT (cluster_id, collection_id) DO NOTHING`,
				scope.ProviderID, scope.CustomerID, scope.ClusterID, snapshot.CollectionID,
				snapshot.CollectedAt, status, string(summary), snapshot.SchemaVersion,
				snapshot.CollectorVersion)
			if err != nil {
				return err
			}
			rows, err := inserted.RowsAffected()
			if err != nil {
				return err
			}
			if rows == 1 {
				var latestCollectionID string
				if err := tx.QueryRowContext(r.Context(), `
					SELECT collection_id::text
					  FROM cluster_health_snapshots
					 WHERE cluster_id = $1
					ORDER BY collected_at DESC, ingest_sequence DESC
					 LIMIT 1`, scope.ClusterID).Scan(&latestCollectionID); err != nil {
					return err
				}
				if !strings.EqualFold(latestCollectionID, snapshot.CollectionID) {
					return nil
				}
				if err := drift.EvaluateSnapshot(r.Context(), tx, scope.ProviderID,
					scope.CustomerID, scope.ClusterID, snapshot); err != nil {
					return err
				}
				// Upgrade readiness for the default next-minor
				// candidate, in the same transaction. Snapshots
				// without a server version are skipped by the
				// evaluator.
				_, _, _, err = upgrade.EvaluateSnapshot(r.Context(), tx, scope.ProviderID,
					scope.CustomerID, scope.ClusterID, snapshot)
				if err != nil {
					return err
				}
				// Security & reliability checks (Phase 7) run
				// only for snapshots whose collector reported
				// pod security metadata; the evaluator skips
				// incapable snapshots without side effects.
				return security.EvaluateSnapshot(r.Context(), tx, scope.ProviderID,
					scope.CustomerID, scope.ClusterID, snapshot)
			}

			var same bool
			err = tx.QueryRowContext(r.Context(), `
				SELECT status = $3
				   AND collected_at = $4
				   AND summary = $5::jsonb
				   AND schema_version = $6
				   AND collector_version = $7
				FROM cluster_health_snapshots
				WHERE cluster_id = $1 AND collection_id = $2`,
				scope.ClusterID, snapshot.CollectionID, status, snapshot.CollectedAt,
				string(summary), snapshot.SchemaVersion, snapshot.CollectorVersion).Scan(&same)
			if errors.Is(err, sql.ErrNoRows) {
				return errors.New("snapshot conflict row disappeared")
			}
			if err != nil {
				return err
			}
			if !same {
				return errIdempotencyConflict
			}
			result = http.StatusNoContent
			return nil
		})
	if err != nil {
		if errors.Is(err, tenanttx.ErrInvalidCollectorCredential) {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if errors.Is(err, errIdempotencyConflict) {
			writeError(w, http.StatusConflict, "collection_id_conflict")
			return
		}
		if r.Context().Err() != nil {
			return
		}
		log.Printf("collector snapshot ingestion failed: %v", err)
		writeError(w, http.StatusServiceUnavailable, "service_unavailable")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if result == http.StatusCreated {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(result)
		_ = json.NewEncoder(w).Encode(map[string]bool{"accepted": true})
		return
	}
	w.WriteHeader(result)
}

var errIdempotencyConflict = errors.New("collector snapshot id conflicts with existing data")

func parseCredential(token string) (credentialProof, bool) {
	const prefix = "ksc_"
	if !strings.HasPrefix(token, prefix) || len(token) > 128 {
		return credentialProof{}, false
	}
	value := strings.TrimPrefix(token, prefix)
	id, secret, ok := strings.Cut(value, ".")
	if !ok || !contract.IsUUID(id) || strings.Contains(secret, ".") {
		return credentialProof{}, false
	}
	decoded, err := decodeSecret(secret)
	if err != nil || len(decoded) != sha256.Size {
		return credentialProof{}, false
	}
	return credentialProof{id: strings.ToLower(id), secretHash: sha256.Sum256(decoded)}, true
}

func decodeSecret(value string) ([]byte, error) {
	if value == "" || strings.ContainsAny(value, "=+/") {
		return nil, errors.New("invalid credential secret encoding")
	}
	decoded, err := rawURLBase64.DecodeString(value)
	if err != nil || rawURLBase64.EncodeToString(decoded) != value {
		return nil, errors.New("invalid credential secret encoding")
	}
	return decoded, nil
}

func isJSON(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	return err == nil && mediaType == "application/json"
}

func writeError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}
