#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/docker-lib.sh"

payload=$(lifecycle_payload)
name=$(resource_name "$payload")
docker container inspect "$name" >/dev/null 2>&1 || { log "$name is already gone"; exit 0; }
port=$(jq -r '.recipeResult.userData.port // empty' <<<"${payload:-null}")
[ -n "$port" ] || port=$(docker port "$name" 22/tcp 2>/dev/null | head -1 | sed 's/.*://')
docker rm -f -v "$name" >&2
[ -z "$port" ] || forget_host 127.0.0.1 "$port"
