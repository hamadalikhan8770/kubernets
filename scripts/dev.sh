#!/usr/bin/env bash
# One-command local development startup (Linux/macOS; Windows users
# should use scripts/dev.ps1). Zero cost: PostgreSQL + Go API +
# collector (groundwork) + AWS Emulator in Docker, Next.js dev
# server on the host. See docs/local-development.md for the full
# guide, the emulator custom-claims limitation (aws/aws-emulator
# #324) and the safe auth testing strategy.
#
# Usage:
#   ./scripts/dev.sh                # Docker API (fail-closed 401
#                                   # on protected routes, by design)
#   ./scripts/dev.sh --host-api     # Go API on host vs emulator OIDC
#   ./scripts/dev.sh --skip-frontend --skip-emulator --skip-migrations
set -u

cd "$(dirname "$0")/.." || exit 1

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
APP_PW="$(env_value KUBESERVICE_APP_PASSWORD)"

# --- Docker stack ------------------------------------------------------------
COMPOSE="docker compose -f docker-compose.yml -f compose.local.yml"
[ "$SKIP_EMULATOR" -eq 0 ] && COMPOSE="$COMPOSE --profile emulator"
step "Starting Docker services (first run builds images)"
if [ "$HOST_API" -eq 1 ]; then
  # shellcheck disable=SC2086
  docker $COMPOSE up -d postgres $([ "$SKIP_EMULATOR" -eq 0 ] && echo aws-emulator) \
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

psql_admin() { # $1 = SQL; prints trimmed stdout, fails loudly
  local out
  # shellcheck disable=SC2086
  out=$(printf '%s' "$1" | docker $COMPOSE exec -T postgres \
        psql -U kubeservice -d kubeservice -v ON_ERROR_STOP=1 -q -t -A 2>&1) \
    || { printf '%s\n' "$out" >&2; return 1; }
  printf '%s' "$out" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//'
}

# --- Migrations (tracked locally; files unchanged) ---------------------------
if [ "$SKIP_MIGRATIONS" -eq 0 ] && [ "$PG_READY" -eq 1 ]; then
  step "Applying database migrations (000001-000008, tracked locally)"
  if psql_admin "CREATE TABLE IF NOT EXISTS public.local_dev_schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now());" >/dev/null; then
    TRACKED="$(psql_admin "SELECT count(*) FROM public.local_dev_schema_migrations;")"
    PROVIDERS="$(psql_admin "SELECT CASE WHEN to_regclass('public.providers') IS NULL THEN 'no' ELSE 'yes' END;")"
    if [ "$TRACKED" = "0" ] && [ "$PROVIDERS" = "yes" ]; then
      warn "Existing schema without tracking rows (migrations applied manually?). Recording all as applied; if PARTIAL, reset: ./scripts/stop.sh --volumes"
      for f in db/migrations/*.up.sql; do
        v="$(basename "$f" .up.sql)"
        psql_admin "INSERT INTO public.local_dev_schema_migrations (version) VALUES ('$v') ON CONFLICT (version) DO NOTHING;" >/dev/null
      done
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

# --- AWS Emulator seed ---------------------------------------------------------
EMU_CA=".aws-emulator/$EMULATOR_PORT/ca.pem"
EMU_CREDS=".aws-emulator/$EMULATOR_PORT/emulator_credentials"
EMU_CFG=".aws-emulator/$EMULATOR_PORT/config"
ENDPOINT="https://127.0.0.1:$EMULATOR_PORT"
SEEDED=0

aws_cog() { # $@ = cognito-idp args; stdout JSON or empty on error
  aws --endpoint-url "$ENDPOINT" cognito-idp "$@" 2>/dev/null
}
json_get() { # $1 = JSON on stdin, $2... = python expression over variable d
  python3 -c "import sys,json; d=json.load(sys.stdin); print($2)" 2>/dev/null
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

    POOL_ID="$(aws_cog list-user-pools --max-results 60 | json_get x "[p['Id'] for p in d.get('UserPools',[]) if p.get('Name')=='kubeservice-local'][:1] or ['']" 2>/dev/null | tr -d "()[]' ") || true=$(aws_cog list-user-pools --max-results 60 | python3 -c "import sys,json; d=json.load(sys.stdin); m=[p['Id'] for p in d.get('UserPools',[]) if p.get('Name')=='kubeservice-local']; print(m[0] if m else '')" 2>/dev/null)"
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
        {
          echo '# Local development only -- generated by scripts/dev.sh. Gitignored; never commit.'
          echo "EMULATOR_DEV_USERNAME=$DEV_USER"
          echo "EMULATOR_DEV_PASSWORD=$DEV_PASS"
          echo "EMULATOR_REGION=$REGION"
          echo "OIDC_ISSUER=https://cognito-idp.$REGION.amazonaws.com/$POOL_ID"
          echo "OIDC_AUDIENCE=$CLIENT_ID"
          echo "OIDC_JWKS_URL=https://127.0.0.1:$EMULATOR_PORT/$POOL_ID/.well-known/jwks.json"
          echo "OIDC_ALLOWED_ALGS=RS256,ES256"
        } > .env.local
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
  step "Starting Go API on the host (emulator OIDC) via go run"
  export DATABASE_URL="postgres://kubeservice_app:$APP_PW@localhost:5432/kubeservice?sslmode=disable"
  export API_PORT=8080
  if [ "$SEEDED" -eq 1 ]; then
    for k in OIDC_ISSUER OIDC_AUDIENCE OIDC_JWKS_URL OIDC_ALLOWED_ALGS; do
      v="$(grep -E "^$k=" .env.local 2>/dev/null | head -1 | cut -d= -f2-)"; export "$k=$v"
    done
    export SSL_CERT_FILE="$PWD/$EMU_CA"
  else
    warn "Emulator not seeded: host API starts without OIDC_* and fails closed (401) by design."
    unset OIDC_ISSUER OIDC_AUDIENCE OIDC_JWKS_URL
  fi
  nohup go run ./services/api/cmd/server >.local/logs/api-host.out.log 2>.local/logs/api-host.err.log &
  echo $! > .local/api-host.pid
  ok "Host API starting (PID $(cat .local/api-host.pid), logs in .local/logs/api-host.*.log)"
else
  step "API runs in Docker (OIDC unset there by design: protected routes fail closed with 401)"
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
    printf 'NEXT_PUBLIC_API_BASE_URL=http://localhost:8080\n' > app/.env.local
    ok "Created app/.env.local (gitignored)"
  fi
  if [ "$FATAL" -eq 0 ]; then
    (cd app && nohup npm run dev >"$ROOT/.local/logs/frontend.out.log" 2>"$ROOT/.local/logs/frontend.err.log" & echo $! > "$ROOT/.local/frontend.pid")
    ok "Frontend starting (logs in .local/logs/frontend.*.log)"
    if wait_http http://localhost:3000 90; then ok "Frontend responded at http://localhost:3000"
    else fatal "Frontend did not respond in 90s. Check .local/logs/frontend.err.log"; fi
  fi
fi

echo
echo "Local stack summary"
echo "  Frontend : http://localhost:3000   (dev shell only -- no login/features yet, Phase 2)"
echo "  API      : http://localhost:8080/healthz"
echo "  Postgres : localhost:5432 (passwords in gitignored .env)"
[ "$SKIP_EMULATOR" -eq 0 ] && echo "  Emulator : https://127.0.0.1:$EMULATOR_PORT/__admin/health (localhost only; state resets on stop)"
echo "Stop everything:  ./scripts/stop.sh"
echo "Full guide:       docs/local-development.md"
[ "$WARN_COUNT" -gt 0 ] && echo "Completed with $WARN_COUNT warning(s) -- see [WARN] lines above."
if [ "$FATAL" -ne 0 ]; then echo "FAILED -- see [FAIL] lines above and docs/local-development.md" >&2; exit 1; fi
exit 0
