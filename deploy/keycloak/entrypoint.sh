#!/bin/bash
# Local Keycloak entrypoint (development only).
#
# The committed realm-template.json contains NO passwords: the three
# demo-user password placeholders are substituted at container start
# from environment variables that scripts/dev.ps1 / dev.sh generate
# into the gitignored .env (never committed). The rendered realm file
# is written only into the container-local import directory.
#
# Realm import runs ONLY on first boot (no H2 database file in the
# persistent keycloak-data volume yet). Re-importing over an existing
# realm is not idempotent in Keycloak, so later boots skip it and
# start from the persisted data volume. To re-import from scratch:
# stop the stack and delete the keycloak-data volume (see
# docs/local-development.md).
#
# Paths can be overridden for testing (scripts/tests/
# test-keycloak-entrypoint.sh); the defaults are the container paths.
set -eu

TEMPLATE="${KEYCLOAK_TEMPLATE_PATH:-/opt/keycloak-import-templates/realm-template.json}"
IMPORT_DIR="${KEYCLOAK_IMPORT_DIR:-/opt/keycloak/data/import}"
DB_DIR="${KEYCLOAK_DB_DIR:-/opt/keycloak/data/h2}"
KC_SH="${KEYCLOAK_KC_SH:-/opt/keycloak/bin/kc.sh}"

db_exists=0
for f in "$DB_DIR"/*.mv.db; do
    if [ -e "$f" ]; then
        db_exists=1
    fi
done

if [ "$db_exists" -eq 1 ]; then
    echo "keycloak-local: existing data volume found; skipping realm import."
    exec "$KC_SH" "$@"
fi

: "${KEYCLOAK_DEMO_PROVIDER_ADMIN_PASSWORD:?KEYCLOAK_DEMO_PROVIDER_ADMIN_PASSWORD must be set (see .env.example; scripts/dev.ps1 generates it)}"
: "${KEYCLOAK_DEMO_PROVIDER_OPERATOR_PASSWORD:?KEYCLOAK_DEMO_PROVIDER_OPERATOR_PASSWORD must be set (see .env.example; scripts/dev.ps1 generates it)}"
: "${KEYCLOAK_DEMO_CUSTOMER_VIEWER_PASSWORD:?KEYCLOAK_DEMO_CUSTOMER_VIEWER_PASSWORD must be set (see .env.example; scripts/dev.ps1 generates it)}"

content=$(cat "$TEMPLATE")
content=${content//__KEYCLOAK_DEMO_PROVIDER_ADMIN_PASSWORD__/$KEYCLOAK_DEMO_PROVIDER_ADMIN_PASSWORD}
content=${content//__KEYCLOAK_DEMO_PROVIDER_OPERATOR_PASSWORD__/$KEYCLOAK_DEMO_PROVIDER_OPERATOR_PASSWORD}
content=${content//__KEYCLOAK_DEMO_CUSTOMER_VIEWER_PASSWORD__/$KEYCLOAK_DEMO_CUSTOMER_VIEWER_PASSWORD}

case "$content" in
    *__KEYCLOAK_DEMO_*)
        echo "keycloak-local: ERROR unsubstituted password placeholder remains in realm template; refusing to start." >&2
        exit 1
        ;;
esac

mkdir -p "$IMPORT_DIR"
printf '%s\n' "$content" > "$IMPORT_DIR/realm.json"
echo "keycloak-local: first boot; importing realm kubeservice-local (demo passwords substituted from environment)."
exec "$KC_SH" "$@" --import-realm
