#!/bin/sh
# Runs once on first database init (docker-entrypoint-initdb.d).
# Provisions the restricted runtime LOGIN role kubeservice_app
# with the password supplied via KUBESERVICE_APP_PASSWORD (from
# your environment / local .env — never committed). The admin
# POSTGRES_USER runs this script; the API itself must only ever
# connect as kubeservice_app (tenanttx.WithTx enforces this).
# Migration 000001 creates the role NOLOGIN if absent and grants
# the schema privileges either way, so order is safe.
set -eu

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v app_password="$KUBESERVICE_APP_PASSWORD" <<'SQL'
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kubeservice_app') THEN
        CREATE ROLE kubeservice_app NOLOGIN;
    END IF;
END $$;
ALTER ROLE kubeservice_app WITH LOGIN PASSWORD :'app_password';
SQL
