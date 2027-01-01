#!/usr/bin/env bash
# Stop the local development stack (Linux/macOS; Windows: stop.ps1).
# Usage:
#   ./scripts/stop.sh              # stop processes + containers (DB data kept)
#   ./scripts/stop.sh --volumes    # also delete PostgreSQL+Keycloak volumes (DATA LOSS)
#   ./scripts/stop.sh --volumes --force
set -u
cd "$(dirname "$0")/.." || exit 1

VOLUMES=0; FORCE=0
for arg in "$@"; do
  case "$arg" in
    --volumes) VOLUMES=1 ;;
    --force) FORCE=1 ;;
    *) echo "Unknown argument: $arg" >&2; exit 2 ;;
  esac
done

stop_pid_file() { # $1 pidfile $2 label $3 expected-pattern (ERE matched against ps command)
  [ -f "$1" ] || return 0
  pid="$(tr -d '[:space:]' < "$1")"
  case "$pid" in
    ''|*[!0-9]*) ;;
    *) if kill -0 "$pid" 2>/dev/null; then
         cmd="$(ps -o command= -p "$pid" 2>/dev/null || true)"
         if [ -n "${3:-}" ] && ! printf '%s' "$cmd" | grep -Eq "$3"; then
           echo "$2 PID $pid ('$cmd') does not look like this stack; refusing to stop it. Remove the stale PID file manually if needed: $1" >&2
           rm -f "$1"; return 0
         fi
         # Kill the process group children too where possible (npm/node).
         pkill -TERM -P "$pid" 2>/dev/null || true
         kill -TERM "$pid" 2>/dev/null || true
         sleep 1
         kill -KILL "$pid" 2>/dev/null || true
         echo "Stopped $2 (PID $pid)"
       else
         echo "$2 process $pid not running (already stopped)"
       fi ;;
  esac
  rm -f "$1"
}

stop_pid_file .local/frontend.pid "Frontend dev server" 'npm.*run.*dev|next.*dev' 
stop_pid_file .local/api-host.pid "Host API (go run)" 'services/api/cmd/server|go run' 

if [ "$VOLUMES" -eq 1 ] && [ "$FORCE" -eq 0 ]; then
  printf 'Delete the local PostgreSQL and Keycloak volumes? This DESTROYS local database data and resets the Keycloak realm. Type YES to continue: '
  read -r answer
  [ "$answer" = "YES" ] || { echo "Aborting volume deletion; stopping containers only."; VOLUMES=0; }
fi

if command -v docker >/dev/null 2>&1; then
  echo "Stopping Docker services..."
  if [ "$VOLUMES" -eq 1 ]; then
    docker compose -f docker-compose.yml -f compose.local.yml --profile emulator down -v
  else
    docker compose -f docker-compose.yml -f compose.local.yml --profile emulator down
  fi
else
  echo "docker not found; skipped container shutdown." >&2
fi

echo "Local stack stopped."
echo "  - PostgreSQL volume: $([ "$VOLUMES" -eq 1 ] && echo DELETED || echo kept)"
echo "  - Keycloak volume: $([ "$VOLUMES" -eq 1 ] && echo 'DELETED (realm re-imported on next start)' || echo kept)"
echo "  - AWS Emulator resources: always lost on stop (in-memory upstream); dev.sh reseeds on start."
echo "Restart anytime: ./scripts/dev.sh"
