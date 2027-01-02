#!/usr/bin/env bash
# One-command local development startup (Linux/macOS; Windows users
# should use scripts/dev.ps1). Zero cost: PostgreSQL + Go API +
# opt-in collector profile + AWS Emulator in Docker, Next.js dev
# server on the host. See docs/local-development.md for the full
# guide, the local Keycloak login setup, the emulator
# custom-claims limitation (aws/aws-emulator #324) and the safe
# auth testing strategy.
#
# Usage:
#   ./scripts/dev.sh                # Docker API (verifies local
#                                   # Keycloak tokens, compose.local.yml)
#   ./scripts/dev.sh --host-api     # Go API on host vs local Keycloak OIDC
#   ./scripts/dev.sh --skip-frontend --skip-emulator --skip-migrations
set -u

cd "$(dirname "$0")/.." || exit 1
ROOT="$PWD"

HOST_API=0; SKIP_FRONTEND=0; SKIP_EMULATOR=0; SKIP_MIGRATIONS=0
for arg in "$@"; do
  case "$arg" in
    --host-api) HOST_API=1 ;;
    --skip-frontend) SKIP_FRONTEND=1 ;;
    --skip-emulator) SKIP_EMULATOR=1 ;;
    --skip-migrations) SKIP_MIGRATIONS=1 ;;
    *) echo "Unknown argument: $arg" >&2; exit 2 ;;
  esac
done
EMULATOR_PORT="${EMULATOR_PORT:-9297}"
REGION="${REGION:-us-east-1}"

FATAL=0; WARN_COUNT=0
step() { printf '\n==> %s\n' "$*"; }
ok()   { printf '    [OK] %s\n' "$*"; }
warn() { printf '    [WARN] %s\n' "$*" >&2; WARN_COUNT=$((WARN_COUNT+1)); }
fatal() { printf '    [FAIL] %s\n' "$*" >&2; FATAL=1; }

command -v docker >/dev/null 2>&1 || fatal "docker not found. Install Docker: https://docs.docker.com/get-docker/"
if ! docker info >/dev/null 2>&1; then fatal "Docker daemon not reachable. Start Docker and rerun."; fi
[ "$FATAL" -eq 0 ] && ok "docker: $(docker --version 2>/dev/null | head -1)"
command -v curl >/dev/null 2>&1 || warn "curl not found (health checks will be limited)."

if [ "$SKIP_FRONTEND" -eq 0 ]; then
  command -v node >/dev/null 2>&1 && ok "node: $(node --version 2>/dev/null)" \
    || fatal "node not found. Install Node.js 20+ LTS: https://nodejs.org/"
  command -v npm >/dev/null 2>&1 || fatal "npm not found (ships with Node.js)."
fi
if [ "$HOST_API" -eq 1 ]; then
  command -v go >/dev/null 2>&1 && ok "go: $(go version 2>/dev/null)" \
    || fatal "go not found (required for --host-api; see go.mod). Install: https://go.dev/dl/"
fi
AWS_OK=0
if command -v aws >/dev/null 2>&1; then AWS_OK=1; ok "aws: $(aws --version 2>&1 | head -1)"
else warn "aws CLI not found: emulator starts but Cognito pool/user will not be seeded."; fi
command -v python3 >/dev/null 2>&1 || warn "python3 not found (used to parse AWS/emulator JSON when seeding)."

if [ "$FATAL" -ne 0 ]; then echo "Fix the tool problems above, then rerun ./scripts/dev.sh" >&2; exit 1; fi

# --- local .env with generated local-only passwords -------------------------
step "Ensuring local .env (gitignored)"
[ -f .env ] || { cp .env.example .env; ok "Created .env from .env.example"; }
gen_pw() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24; }
env_value() { grep -E "^$1=" .env 2>/dev/null | head -1 | cut -d= -f2-; }
ensure_pw() {
  if [ -z "$(env_value "$1")" ]; then
    grep -v -E "^$1=" .env > .env.tmp && mv .env.tmp .env
    printf '%s=%s\n' "$1" "$(gen_pw)" >> .env
    ok "Generated a local-only $1 in .env"
  fi
}
ensure_pw POSTGRES_PASSWORD
ensure_pw KUBESERVICE_APP_PASSWORD
ensure_pw KEYCLOAK_ADMIN_PASSWORD
ensure_pw KEYCLOAK_DEMO_PROVIDER_ADMIN_PASSWORD
ensure_pw KEYCLOAK_DEMO_PROVIDER_OPERATOR_PASSWORD
ensure_pw KEYCLOAK_DEMO_CUSTOMER_VIEWER_PASSWORD
APP_PW="$(env_value KUBESERVICE_APP_PASSWORD)"
PG_HOST_PORT="$(env_value POSTGRES_HOST_PORT)"
[ -n "$PG_HOST_PORT" ] || PG_HOST_PORT=55000

# --- Docker stack ------------------------------------------------------------
COMPOSE="docker compose -f docker-compose.yml -f compose.local.yml"
[ "$SKIP_EMULATOR" -eq 0 ] && COMPOSE="$COMPOSE --profile emulator"
step "Starting Docker services (first run builds images)"
if [ "$HOST_API" -eq 1 ]; then
  # shellcheck disable=SC2086
  docker $COMPOSE up -d postgres keycloak $([ "$SKIP_EMULATOR" -eq 0 ] && echo aws-emulator) \
    || { fatal "docker compose up failed (see above)."; exit 1; }
else
  # shellcheck disable=SC2086
  docker $COMPOSE up -d --build || { fatal "docker compose up failed (see above)."; exit 1; }
fi
PG_READY=0
for _ in $(seq 1 30); do
  # shellcheck disable=SC2086
  docker $COMPOSE exec -T postgres pg_isready -U kubeservice -d kubeservice >/dev/null 2>&1 \
    && { PG_READY=1; break; }
  sleep 2
done
[ "$PG_READY" -eq 1 ] && ok "PostgreSQL is accepting connections" \
  || fatal "PostgreSQL not ready in 60s. Logs: docker compose -f docker-compose.yml -f compose.local.yml logs postgres"

# --- Local Keycloak readiness + OIDC config -----------------------------------
step "Waiting for local Keycloak realm kubeservice-local"
KC_DISCOVERY="http://localhost:8180/realms/kubeservice-local/.well-known/openid-configuration"
KEYCLOAK_READY=0
for _ in $(seq 1 60); do
  if curl -s --max-time 5 "$KC_DISCOVERY" 2>/dev/null | grep -q 'kubeservice-local'; then KEYCLOAK_READY=1; break; fi
  sleep 3
done
[ "$KEYCLOAK_READY" -eq 1 ] && ok "Keycloak discovery endpoint is serving realm kubeservice-local" \
  || warn "Keycloak did not become ready within 180s. Logs: docker compose -f docker-compose.yml -f compose.local.yml logs keycloak"

set_env_file() { # $1 file, $2 key, $3 value (upsert; creates file if needed)
  [ -f "$1" ] || printf '# Local development only -- generated by scripts/dev.sh. Gitignored; never commit.\n' > "$1"
  grep -v -E "^$2=" "$1" > "$1.tmp" || true
  mv "$1.tmp" "$1"
  printf '%s=%s\n' "$2" "$3" >> "$1"
}
set_env_file .env.local OIDC_ISSUER "http://localhost:8180/realms/kubeservice-local"
set_env_file .env.local OIDC_AUDIENCE "kubeservice-api"
set_env_file .env.local OIDC_JWKS_URL "http://localhost:8180/realms/kubeservice-local/protocol/openid-connect/certs"
set_env_file .env.local OIDC_ALLOWED_ALGS "RS256"
ok "Wrote local Keycloak OIDC_* values to gitignored .env.local (host API mode)"

psql_admin() { # $1 = SQL; prints trimmed stdout, fails loudly
  local out
  # shellcheck disable=SC2086
  out=$(printf '%s' "$1" | docker $COMPOSE exec -T postgres \
        psql -U kubeservice -d kubeservice -v ON_ERROR_STOP=1 -q -t -A 2>&1) \
    || { printf '%s\n' "$out" >&2; return 1; }
  printf '%s' "$out" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//'
}

# --- Frontend process preflight (parity with dev.ps1) -------------------------
stop_managed_frontend() {
  [ -f .local/frontend.pid ] || return 0
  local pid cmd
  pid="$(tr -d '[:space:]' < .local/frontend.pid)"
  case "$pid" in
    ''|*[!0-9]*) rm -f .local/frontend.pid; return 0 ;;
  esac
  if kill -0 "$pid" 2>/dev/null; then
    cmd="$(ps -o command= -p "$pid" 2>/dev/null || true)"
    case "$cmd" in
      *npm*run*dev*|*next*dev*)
        pkill -TERM -P "$pid" 2>/dev/null || true
        kill -TERM "$pid" 2>/dev/null || true
        sleep 1
        kill -KILL "$pid" 2>/dev/null || true
        ok "Stopped previous managed frontend (PID $pid) so fresh settings are loaded"
        ;;
      *) fatal "PID file .local/frontend.pid points to PID $pid ('$cmd'), which does not look like this project's frontend; refusing to kill it. Inspect and remove the stale PID file if needed."
         rm -f .local/frontend.pid
         return 1 ;;
    esac
  fi
  rm -f .local/frontend.pid
  sleep 1
  return 0
}
port_3000_listener_pid() {
  if command -v lsof >/dev/null 2>&1; then
    lsof -nP -iTCP:3000 -sTCP:LISTEN -t 2>/dev/null | head -1
    return 0
  fi
  if command -v ss >/dev/null 2>&1; then
    ss -ltnp 2>/dev/null | grep ':3000 ' | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -1
    return 0
  fi
  return 0
}
check_port_3000() {
  # The frontend must listen on 3000 exactly (auth redirects are
  # built for that origin); never silently let Next pick another port
  # while a stale process keeps serving old settings on 3000.
  local n=0 pid=""
  while [ $n -lt 6 ]; do
    pid="$(port_3000_listener_pid)"
    [ -z "$pid" ] && return 0
    n=$((n+1)); sleep 2
  done
  fatal "Port 3000 is already in use by PID $pid, which this script did not stop. Stop that process (or run ./scripts/stop.sh if it is a previous dev.sh frontend) and rerun; the frontend is never silently moved to another port."
  return 1
}
verify_frontend_oidc() {
  local loc
  loc="$(curl -s -o /dev/null -w '%{redirect_url}' --max-time 10 http://localhost:3000/api/auth/login 2>/dev/null || true)"
  case "$loc" in
    *8180/realms/kubeservice-local/protocol/openid-connect/auth*) ok "Frontend OIDC configuration loaded (login redirects to local Keycloak)" ;;
    *not-configured*) fatal "Frontend is up but login still reports not-configured: the running process did not load app/.env.local. Ensure no other frontend owns port 3000 and rerun." ;;
    *) warn "Could not confirm frontend OIDC configuration from the login redirect (probe: '$loc'). If sign-in says not-configured, check app/.env.local and .local/logs/frontend.*.log" ;;
  esac
}

# --- Migrations (tracked locally; files unchanged) ---------------------------
if [ "$SKIP_MIGRATIONS" -eq 0 ] && [ "$PG_READY" -eq 1 ]; then
  step "Applying pending database migrations (tracked locally)"
  if psql_admin "CREATE TABLE IF NOT EXISTS public.local_dev_schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now());" >/dev/null; then
    TRACKED="$(psql_admin "SELECT count(*) FROM public.local_dev_schema_migrations;")"
    PROVIDERS="$(psql_admin "SELECT CASE WHEN to_regclass('public.providers') IS NULL THEN 'no' ELSE 'yes' END;")"
    if [ "$TRACKED" = "0" ] && [ "$PROVIDERS" = "yes" ]; then
      BASELINE="$(psql_admin "SELECT CASE WHEN EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = to_regclass('public.audit_log') AND conname = 'audit_log_actor_user_id_provider_id_fkey' AND confdeltype = 'r') THEN 'yes' ELSE 'no' END;")"
      if [ "$BASELINE" != "yes" ]; then
        fatal "Existing DB has no migration tracking and does not match known 000008 schema baseline. Preserving it; inspect db/README.md before retrying."
        exit 1
      fi
      warn "Untracked DB matches verified 000008 baseline; recording only those known migrations and applying later migrations."
      for f in db/migrations/*.up.sql; do
        v="$(basename "$f" .up.sql)"
        if [[ "$v" < "000009" ]]; then
          psql_admin "INSERT INTO public.local_dev_schema_migrations (version) VALUES ('$v') ON CONFLICT (version) DO NOTHING;" >/dev/null
        fi
      done
      MODULE_TABLES="$(psql_admin "SELECT CASE WHEN to_regclass('public.cluster_health_snapshots') IS NOT NULL AND to_regclass('public.configuration_drift') IS NOT NULL AND to_regclass('public.upgrade_readiness') IS NOT NULL AND to_regclass('public.security_findings') IS NOT NULL AND to_regclass('public.remediation_items') IS NOT NULL THEN 'yes' ELSE 'no' END;")"
      if [ "$MODULE_TABLES" = "yes" ] && [ -f db/migrations/000009_module_data.up.sql ]; then
        psql_admin "INSERT INTO public.local_dev_schema_migrations (version) VALUES ('000009_module_data') ON CONFLICT (version) DO NOTHING;" >/dev/null
      fi
      COLLECTOR_SCHEMA="$(psql_admin "SELECT CASE WHEN to_regclass('public.collector_credentials') IS NOT NULL AND to_regclass('public.collector_credential_secrets') IS NOT NULL AND (SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'cluster_health_snapshots' AND column_name IN ('collection_id', 'schema_version', 'collector_version')) = 3 AND EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'authenticate_collector_credential') THEN 'yes' ELSE 'no' END;")"
      if [ "$COLLECTOR_SCHEMA" = "yes" ] && [ -f db/migrations/000010_collector_persistence.up.sql ]; then
        psql_admin "INSERT INTO public.local_dev_schema_migrations (version) VALUES ('000010_collector_persistence') ON CONFLICT (version) DO NOTHING;" >/dev/null
      fi
      DRIFT_SCHEMA="$(psql_admin "SELECT CASE WHEN to_regclass('public.configuration_baselines') IS NOT NULL AND (SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'configuration_drift' AND column_name IN ('finding_key', 'baseline_revision', 'expected', 'observed', 'status', 'last_seen_at', 'reopen_count')) = 7 THEN 'yes' ELSE 'no' END;")"
      if [ "$DRIFT_SCHEMA" = "yes" ] && [ -f db/migrations/000011_configuration_drift.up.sql ]; then
        psql_admin "INSERT INTO public.local_dev_schema_migrations (version) VALUES ('000011_configuration_drift') ON CONFLICT (version) DO NOTHING;" >/dev/null
      fi
      UPGRADE_SCHEMA="$(psql_admin "SELECT CASE WHEN (SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'upgrade_readiness' AND column_name IN ('current_version', 'dataset_version', 'snapshot_collection_id', 'snapshot_collected_at', 'findings', 'evidence')) = 6 THEN 'yes' ELSE 'no' END;")"
      if [ "$UPGRADE_SCHEMA" = "yes" ] && [ -f db/migrations/000012_upgrade_readiness.up.sql ]; then
        psql_admin "INSERT INTO public.local_dev_schema_migrations (version) VALUES ('000012_upgrade_readiness') ON CONFLICT (version) DO NOTHING;" >/dev/null
      fi
      SECURITY_SCHEMA="$(psql_admin "SELECT CASE WHEN (SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'security_findings' AND column_name IN ('finding_key', 'check_id', 'resource_kind', 'resource_namespace', 'resource_name', 'status', 'last_seen_at', 'reopen_count')) = 8 THEN 'yes' ELSE 'no' END;")"
      if [ "$SECURITY_SCHEMA" = "yes" ] && [ -f db/migrations/000013_security_findings_lifecycle.up.sql ]; then
        psql_admin "INSERT INTO public.local_dev_schema_migrations (version) VALUES ('000013_security_findings_lifecycle') ON CONFLICT (version) DO NOTHING;" >/dev/null
      fi
      REPORTS_SCHEMA="$(psql_admin "SELECT CASE WHEN to_regclass('public.reports') IS NOT NULL AND to_regclass('public.remediation_events') IS NOT NULL AND to_regclass('public.report_schedules') IS NOT NULL AND to_regclass('public.notification_outbox') IS NOT NULL AND (SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'remediation_items' AND column_name IN ('created_by_user_id', 'assignee_user_id', 'due_at')) = 3 THEN 'yes' ELSE 'no' END;")"
      if [ "$REPORTS_SCHEMA" = "yes" ] && [ -f db/migrations/000014_reports_remediation.up.sql ]; then
        psql_admin "INSERT INTO public.local_dev_schema_migrations (version) VALUES ('000014_reports_remediation') ON CONFLICT (version) DO NOTHING;" >/dev/null
      fi
    fi
    APPLIED=0; SKIPPED=0
    for f in $(ls db/migrations/*.up.sql | sort); do
      v="$(basename "$f" .up.sql)"
      SEEN="$(psql_admin "SELECT 1 FROM public.local_dev_schema_migrations WHERE version = '$v';")"
      if [ "$SEEN" = "1" ]; then SKIPPED=$((SKIPPED+1)); continue; fi
      # shellcheck disable=SC2086
      if docker $COMPOSE exec -T postgres psql -U kubeservice -d kubeservice -v ON_ERROR_STOP=1 -q < "$f" >/dev/null 2>&1; then
        psql_admin "INSERT INTO public.local_dev_schema_migrations (version) VALUES ('$v') ON CONFLICT (version) DO NOTHING;" >/dev/null
        APPLIED=$((APPLIED+1)); ok "Applied $v"
      else
        fatal "Migration $v failed. Reset locally: ./scripts/stop.sh --volumes, then rerun ./scripts/dev.sh"
        break
      fi
    done
    ok "Migrations done ($APPLIED applied, $SKIPPED already recorded)"
  else
    fatal "Could not initialise migration tracking table."
  fi
fi

# --- Local demo tenant seed ----------------------------------------------------
if [ "$PG_READY" -eq 1 ]; then
  step "Seeding local demo tenant (synthetic only; repeatable)"
  if docker $COMPOSE exec -T postgres psql -U kubeservice -d kubeservice -v ON_ERROR_STOP=1 -q < db/seeds/local_demo_tenant.sql >/dev/null 2>&1; then
    ok "Local demo tenant present (synthetic provider/customer + 3 demo users; no clusters seeded)"
  else
    warn "Demo tenant seed failed (if migrations were skipped, rerun without --skip-migrations once). See docs/local-development.md."
  fi
fi

# --- AWS Emulator seed ---------------------------------------------------------
EMU_CA=".aws-emulator/$EMULATOR_PORT/ca.pem"
EMU_CREDS=".aws-emulator/$EMULATOR_PORT/emulator_credentials"
EMU_CFG=".aws-emulator/$EMULATOR_PORT/config"
ENDPOINT="https://127.0.0.1:$EMULATOR_PORT"
SEEDED=0

aws_cog() { # $@ = cognito-idp args; stdout JSON or empty on error
  aws --endpoint-url "$ENDPOINT" cognito-idp "$@" 2>/dev/null
}
if [ "$SKIP_EMULATOR" -eq 0 ]; then
  step "Waiting for AWS Emulator health ($ENDPOINT/__admin/health)"
  for _ in $(seq 1 30); do [ -f "$EMU_CA" ] && break; sleep 2; done
  if [ -f "$EMU_CA" ]; then
    if curl -s --cacert "$EMU_CA" --max-time 5 "$ENDPOINT/__admin/health" 2>/dev/null | grep -q ok; then
      ok "AWS Emulator health endpoint returned ok"
    else warn "Emulator health did not return ok yet. Logs: docker compose -f docker-compose.yml -f compose.local.yml --profile emulator logs aws-emulator"; fi
  else
    warn "Emulator CA file not found yet; seeding skipped this run -- rerun the script."
  fi

  if [ "$AWS_OK" -eq 1 ] && [ -f "$EMU_CREDS" ] && [ -f "$EMU_CFG" ] && command -v python3 >/dev/null 2>&1; then
    step "Seeding local Cognito pool in the AWS Emulator (idempotent; no AWS account)"
    export AWS_SHARED_CREDENTIALS_FILE="$PWD/$EMU_CREDS"
    export AWS_CONFIG_FILE="$PWD/$EMU_CFG"
    export AWS_CA_BUNDLE="$PWD/$EMU_CA"
    export AWS_EC2_METADATA_DISABLED=true
    export AWS_DISABLE_HOST_PREFIX_INJECTION=true
    export AWS_REGION="$REGION" AWS_DEFAULT_REGION="$REGION"
    unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_PROFILE

    POOL_ID="$(aws_cog list-user-pools --max-results 60 | python3 -c "import sys,json; d=json.load(sys.stdin); m=[p['Id'] for p in d.get('UserPools',[]) if p.get('Name')=='kubeservice-local']; print(m[0] if m else '')" 2>/dev/null)"
    if [ -z "$POOL_ID" ]; then
      POOL_ID="$(aws_cog create-user-pool --pool-name kubeservice-local | python3 -c "import sys,json; print(json.load(sys.stdin).get('UserPool',{}).get('Id',''))" 2>/dev/null)"
    fi
    CLIENT_ID=""
    if [ -n "$POOL_ID" ]; then
      CLIENT_ID="$(aws_cog list-user-pool-clients --user-pool-id "$POOL_ID" --max-results 60 | python3 -c "import sys,json; d=json.load(sys.stdin); c=d.get('UserPoolClients',[]); print(c[0]['ClientId'] if c else '')" 2>/dev/null)"
      if [ -z "$CLIENT_ID" ]; then
        CLIENT_ID="$(aws_cog create-user-pool-client --user-pool-id "$POOL_ID" --client-name kubeservice-local-api --explicit-auth-flows USER_PASSWORD_AUTH | python3 -c "import sys,json; print(json.load(sys.stdin).get('UserPoolClient',{}).get('ClientId',''))" 2>/dev/null)"
      fi
    fi
    DEV_USER="$(grep -E '^EMULATOR_DEV_USERNAME=' .env.local 2>/dev/null | head -1 | cut -d= -f2-)"
    [ -n "$DEV_USER" ] || DEV_USER="dev-operator@example.test"
    DEV_PASS="$(grep -E '^EMULATOR_DEV_PASSWORD=' .env.local 2>/dev/null | head -1 | cut -d= -f2-)"
    if [ -z "$DEV_PASS" ]; then DEV_PASS="KubeLocal1!$(gen_pw | head -c 14)"; fi
    if [ -n "$POOL_ID" ] && [ -n "$CLIENT_ID" ]; then
      aws_cog admin-get-user --user-pool-id "$POOL_ID" --username "$DEV_USER" >/dev/null \
        || aws_cog admin-create-user --user-pool-id "$POOL_ID" --username "$DEV_USER" --message-action SUPPRESS >/dev/null
      if aws_cog admin-set-user-password --user-pool-id "$POOL_ID" --username "$DEV_USER" --password "$DEV_PASS" --permanent >/dev/null; then
        # Emulator values only; OIDC_* belongs to local Keycloak
        # (written above) and must not be overwritten here.
        set_env_file .env.local EMULATOR_DEV_USERNAME "$DEV_USER"
        set_env_file .env.local EMULATOR_DEV_PASSWORD "$DEV_PASS"
        set_env_file .env.local EMULATOR_REGION "$REGION"
        SEEDED=1; ok "Seeded pool $POOL_ID, client $CLIENT_ID, user $DEV_USER (gitignored .env.local)"
        TOKEN="$(aws_cog initiate-auth --client-id "$CLIENT_ID" --auth-flow USER_PASSWORD_AUTH --auth-parameters "USERNAME=$DEV_USER,PASSWORD=$DEV_PASS" | python3 -c "import sys,json; print(json.load(sys.stdin).get('AuthenticationResult',{}).get('AccessToken',''))" 2>/dev/null)"
        if [ -n "$TOKEN" ]; then
          ok "Emulator sign-in smoke test returned an access token"
          warn "Emulator tokens lack provider_id/role/customer_id custom claims (aws/aws-emulator#324); the API correctly fails closed. See docs/local-development.md."
        else
          warn "Emulator sign-in smoke test returned no access token. See docs/local-development.md troubleshooting."
        fi
      else
        warn "admin-set-user-password failed in the emulator; seeding incomplete."
      fi
    else
      warn "Could not create/find the local Cognito pool/client in the emulator."
    fi
  elif [ "$AWS_OK" -eq 1 ]; then
    warn "AWS CLI present but emulator credential files/python3 unavailable; seeding skipped this run."
  fi
fi

# --- API -----------------------------------------------------------------------
mkdir -p .local/logs
wait_http() { # $1 url, $2 seconds
  local deadline=$(( $(date +%s) + $2 ))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    curl -s -o /dev/null --max-time 5 "$1" 2>/dev/null && return 0
    sleep 2
  done
  return 1
}

if [ "$HOST_API" -eq 1 ]; then
  step "Starting Go API on the host (local Keycloak OIDC) via go run"
  export DATABASE_URL="postgres://kubeservice_app:$APP_PW@localhost:$PG_HOST_PORT/kubeservice?sslmode=disable"
  export API_PORT=8080
  if [ "$KEYCLOAK_READY" -eq 1 ]; then
    for k in OIDC_ISSUER OIDC_AUDIENCE OIDC_JWKS_URL OIDC_ALLOWED_ALGS; do
      v="$(grep -E "^$k=" .env.local 2>/dev/null | head -1 | cut -d= -f2-)"; export "$k=$v"
    done
    ok "Host API will verify local Keycloak tokens (JWKS http://localhost:8180)"
  else
    warn "Local Keycloak did not become ready: host API starts without OIDC_* and fails closed (401) by design."
    unset OIDC_ISSUER OIDC_AUDIENCE OIDC_JWKS_URL OIDC_ALLOWED_ALGS
  fi
  nohup go run ./services/api/cmd/server >.local/logs/api-host.out.log 2>.local/logs/api-host.err.log &
  echo $! > .local/api-host.pid
  ok "Host API starting (PID $(cat .local/api-host.pid), logs in .local/logs/api-host.*.log)"
else
  step "API runs in Docker (verifies local Keycloak tokens via compose.local.yml OIDC_*)"
fi

step "Verifying API health endpoint http://localhost:8080/healthz"
if wait_http http://localhost:8080/healthz 45; then ok "GET /healthz responded"
else fatal "API /healthz did not respond in 45s. Logs: docker compose -f docker-compose.yml -f compose.local.yml logs api"; fi

# --- Frontend --------------------------------------------------------------------
if [ "$SKIP_FRONTEND" -eq 0 ]; then
  step "Starting Next.js frontend dev server (http://localhost:3000)"
  if [ ! -d app/node_modules ]; then
    (cd app && npm install) && ok "npm install completed in app/" || fatal "npm install failed in app/"
  fi
  if [ ! -f app/.env.local ]; then
    printf 'API_BASE_URL=http://localhost:8080\n' > app/.env.local
    ok "Created app/.env.local (gitignored)"
  elif grep -q '^NEXT_PUBLIC_API_BASE_URL=' app/.env.local; then
    if grep -q '^API_BASE_URL=' app/.env.local; then
      sed -i '/^NEXT_PUBLIC_API_BASE_URL=/d' app/.env.local
    else
      sed -i 's/^NEXT_PUBLIC_API_BASE_URL=/API_BASE_URL=/' app/.env.local
    fi
    ok "Migrated app/.env.local to server-only API_BASE_URL"
  elif ! grep -q '^API_BASE_URL=' app/.env.local; then
    printf '\nAPI_BASE_URL=http://localhost:8080\n' >> app/.env.local
    ok "Added server-only API_BASE_URL to app/.env.local; existing settings were preserved"
  fi
  set_env_file app/.env.local APP_BASE_URL "http://localhost:3000"
  set_env_file app/.env.local OIDC_AUTHORIZATION_ENDPOINT "http://localhost:8180/realms/kubeservice-local/protocol/openid-connect/auth"
  set_env_file app/.env.local OIDC_TOKEN_ENDPOINT "http://localhost:8180/realms/kubeservice-local/protocol/openid-connect/token"
  set_env_file app/.env.local OIDC_ISSUER "http://localhost:8180/realms/kubeservice-local"
  set_env_file app/.env.local OIDC_JWKS_URI "http://localhost:8180/realms/kubeservice-local/protocol/openid-connect/certs"
  set_env_file app/.env.local OIDC_CLIENT_ID "kubeservice-local-app"
  ok "Configured app/.env.local for local Keycloak login (server-only OIDC settings; public client, no secret)"
  if [ "$FATAL" -eq 0 ] && stop_managed_frontend && check_port_3000; then
    (cd app && nohup npm run dev >"$ROOT/.local/logs/frontend.out.log" 2>"$ROOT/.local/logs/frontend.err.log" & echo $! > "$ROOT/.local/frontend.pid")
    ok "Frontend starting (PID $(cat .local/frontend.pid 2>/dev/null), logs in .local/logs/frontend.*.log)"
    if wait_http http://localhost:3000 90; then ok "Frontend responded at http://localhost:3000"; verify_frontend_oidc
    else fatal "Frontend did not respond in 90s. Check .local/logs/frontend.err.log"; fi
  fi
fi

echo
echo "Local stack summary"
echo "  Frontend : http://localhost:3000   (sign in with a local Keycloak demo user)"
echo "  Keycloak : http://localhost:8180/realms/kubeservice-local/   (admin console: http://localhost:8180/admin/)"
echo "             demo users: admin@kubeservice.local (provider_admin), operator@kubeservice.local (provider_operator),"
echo "             viewer@kubeservice.local (customer_viewer); passwords in gitignored .env (KEYCLOAK_DEMO_*)"
echo "  API      : http://localhost:8080/healthz"
[ "$HOST_API" -eq 1 ] && echo "  API auth : host go run + local Keycloak verification (JWKS http://localhost:8180)" || echo "  API auth : Docker + local Keycloak verification (JWKS internal keycloak:8080)"
echo "  Postgres : localhost:$PG_HOST_PORT (passwords in gitignored .env)"
[ "$SKIP_EMULATOR" -eq 0 ] && echo "  Emulator : https://127.0.0.1:$EMULATOR_PORT/__admin/health (optional; not used for login; state resets on stop)"
echo "Stop everything:  ./scripts/stop.sh"
echo "Full guide:       docs/local-development.md"
[ "$WARN_COUNT" -gt 0 ] && echo "Completed with $WARN_COUNT warning(s) -- see [WARN] lines above."
if [ "$FATAL" -ne 0 ]; then echo "FAILED -- see [FAIL] lines above and docs/local-development.md" >&2; exit 1; fi
exit 0
