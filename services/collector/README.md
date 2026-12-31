# services/collector/ — Go collector (not yet built)
Per-cluster READ-ONLY collector: least-privilege RBAC, never reads Secret
contents by default. Implemented after API/DB foundation (Module 1).
Structure: `cmd/collector/` (entrypoint), `internal/` (packages).
