#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/docker-lib.sh"

payload=$(lifecycle_payload)
name=$(resource_name "$payload")
docker container inspect "$name" >/dev/null 2>&1 || { log "$name is already gone"; exit 0; }
# A resume changes the port, so forget both the recorded and the current one.
ports="$(jq -r '.recipeResult.userData.port // empty' <<<"${payload:-null}")
$(docker port "$name" 22/tcp 2>/dev/null | head -1 | sed 's/.*://' || true)"
docker rm -f -v "$name" >&2
for port in $ports; do forget_host 127.0.0.1 "$port"; done
