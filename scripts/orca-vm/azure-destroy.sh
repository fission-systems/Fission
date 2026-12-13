#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/azure-lib.sh"

payload=$(lifecycle_payload)
name=$(resource_name "$payload")
rg_exists "$name" || { log "$name is already gone"; exit 0; }
delete_rg "$name"
host=$(jq -r '.recipeResult.userData.host // empty' <<<"${payload:-null}")
[ -z "$host" ] || forget_host "$host" 22
