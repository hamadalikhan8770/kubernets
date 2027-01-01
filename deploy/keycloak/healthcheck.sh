#!/bin/bash
# Container healthcheck for the local Keycloak service.
#
# The pinned Keycloak image (ubi9-micro + bash/coreutils) has no
# curl/wget, so this uses a bash /dev/tcp probe against the Keycloak
# management interface (port 9000, enabled by KC_HEALTH_ENABLED=true
# in compose.local.yml). Exit 0 only on an HTTP 200 response.
exec 3<>/dev/tcp/127.0.0.1/9000 || exit 1
printf 'GET /health/ready HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n' >&3
IFS= read -r status <&3 || exit 1
case "$status" in
    *" 200 "*) exit 0 ;;
    *) exit 1 ;;
esac
