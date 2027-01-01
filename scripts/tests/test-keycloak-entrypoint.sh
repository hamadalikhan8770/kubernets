#!/usr/bin/env bash
# Tests deploy/keycloak/entrypoint.sh host-side (no Docker, no
# Keycloak): first boot substitutes the generated demo passwords
# into a copy of the realm template and renders valid JSON without
# placeholders; a second boot with an existing H2 database file
# skips the import; a missing password env var fails closed.
#
# Run from the repo root: ./scripts/tests/test-keycloak-entrypoint.sh
set -u

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/import" "$TMP/h2"
PASS=0; FAIL=0
check() { # $1 description, $2 expected, $3 actual
  if [ "$2" = "$3" ]; then PASS=$((PASS+1)); printf 'PASS: %s\n' "$1";
  else FAIL=$((FAIL+1)); printf 'FAIL: %s - expected [%s], got [%s]\n' "$1" "$2" "$3" >&2; fi
}

export KEYCLOAK_TEMPLATE_PATH="$ROOT/deploy/keycloak/realm-template.json"
export KEYCLOAK_IMPORT_DIR="$TMP/import"
export KEYCLOAK_DB_DIR="$TMP/h2"
export KEYCLOAK_KC_SH="/bin/true"
export KEYCLOAK_DEMO_PROVIDER_ADMIN_PASSWORD="TestAdminPw0000000001"
export KEYCLOAK_DEMO_PROVIDER_OPERATOR_PASSWORD="TestOperPw0000000002"
export KEYCLOAK_DEMO_CUSTOMER_VIEWER_PASSWORD="TestViewPw0000000003"

bash "$ROOT/deploy/keycloak/entrypoint.sh" start >/dev/null 2>&1
check "first boot exit code" "0" "$?"

rendered="$TMP/import/realm.json"
if [ -f "$rendered" ]; then
  check "realm file rendered" "yes" "yes"
  if grep -q '__KEYCLOAK_DEMO_' "$rendered"; then
    check "no placeholders remain" "none" "found"
  else
    check "no placeholders remain" "none" "none"
  fi
  verdict="$(python3 - "$rendered" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
client = doc["clients"][0]
pw = {u["username"]: u["credentials"][0]["value"] for u in doc["users"]}
ok = (
    doc["realm"] == "kubeservice-local"
    and client["clientId"] == "kubeservice-local-app"
    and client["publicClient"] is True
    and client["attributes"]["pkce.code.challenge.method"] == "S256"
    and pw["admin@kubeservice.local"] == "TestAdminPw0000000001"
    and pw["operator@kubeservice.local"] == "TestOperPw0000000002"
    and pw["viewer@kubeservice.local"] == "TestViewPw0000000003"
    and len(doc["users"]) == 3
)
print("ok" if ok else "mismatch")
PY
)"
  check "rendered realm JSON valid with substituted passwords" "ok" "$verdict"
else
  check "realm file rendered" "yes" "missing"
fi

# Second boot: existing DB file -> import skipped (dir emptied first).
rm -f "$rendered"
: > "$TMP/h2/keycloak.mv.db"
bash "$ROOT/deploy/keycloak/entrypoint.sh" start >/dev/null 2>&1
check "second boot exit code" "0" "$?"
if [ -f "$rendered" ]; then
  check "second boot skips import" "skipped" "rewritten"
else
  check "second boot skips import" "skipped" "skipped"
fi

# Missing password: fail closed, no realm file.
rm -f "$TMP/h2/keycloak.mv.db"
( unset KEYCLOAK_DEMO_PROVIDER_ADMIN_PASSWORD
  bash "$ROOT/deploy/keycloak/entrypoint.sh" start >/dev/null 2>&1 )
check "missing password env fails closed" "1" "$?"
if [ -f "$rendered" ]; then
  check "no realm file on failure" "absent" "present"
else
  check "no realm file on failure" "absent" "absent"
fi

printf 'keycloak entrypoint tests: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
