#!/usr/bin/env bash
# KUB-5 structure test: required dirs/files exist and secrets are ignored.
set -u
fail=0
need_dir() { [ -d "$1" ] || { echo "MISSING DIR: $1"; fail=1; }; }
need_file() { [ -f "$1" ] || { echo "MISSING FILE: $1"; fail=1; }; }
for d in app app/app app/components app/lib services/api services/api/cmd/server services/api/internal services/collector services/collector/cmd/collector services/collector/internal deploy/helm deploy/docker .github/workflows docs scripts db db/migrations db/tests; do need_dir "$d"; done
for f in README.md AGENTS.md MASTER_AGENT_PROMPT.md SECURITY.md .gitignore .env.example docs/PROJECT_STATE.md app/README.md services/api/README.md services/collector/README.md deploy/helm/README.md deploy/docker/README.md scripts/check-structure.sh db/migrations/000001_initial_schema.up.sql db/migrations/000001_initial_schema.down.sql db/tests/tenant_isolation.sql db/README.md db/migrations/000002_audit_actor_fk.up.sql db/migrations/000002_audit_actor_fk.down.sql db/migrations/000003_customers_with_check.up.sql db/migrations/000003_customers_with_check.down.sql db/migrations/000004_viewer_role.up.sql db/migrations/000004_viewer_role.down.sql db/migrations/000005_viewer_membership.up.sql db/migrations/000005_viewer_membership.down.sql db/migrations/000006_audit_trigger_id.up.sql db/migrations/000006_audit_trigger_id.down.sql db/migrations/000007_audit_visibility.up.sql db/migrations/000007_audit_visibility.down.sql db/migrations/000008_audit_actor_restrict.up.sql db/migrations/000008_audit_actor_restrict.down.sql docs/security-tenant-context-evaluation.md compose.local.yml .env.local.example docs/local-development.md scripts/dev.ps1 scripts/stop.ps1 scripts/dev.sh scripts/stop.sh deploy/docker/aws-emulator/Dockerfile app/package.json app/app/page.tsx app/app/layout.tsx; do need_file "$f"; done
# .gitignore must cover secrets/env/kubeconfig and node/go artifacts
for pat in '.env' 'kubeconfig' 'node_modules/' '*.pem'; do
  grep -q -- "$pat" .gitignore || { echo "GITIGNORE MISSING: $pat"; fail=1; }
done
# git must actually ignore a probe .env and kubeconfig
git check-ignore -q .env || { echo "NOT IGNORED: .env"; fail=1; }
git check-ignore -q kubeconfig || { echo "NOT IGNORED: kubeconfig"; fail=1; }
# No tracked secret-like files
if git ls-files | grep -Ei '(^|/)\.env$|kubeconfig|\.pem$|\.key$' | grep -qv '.env.example'; then echo "TRACKED SECRET-LIKE FILE"; fail=1; fi
if [ "$fail" -eq 0 ]; then echo "check-structure: PASS"; else echo "check-structure: FAIL"; exit 1; fi
