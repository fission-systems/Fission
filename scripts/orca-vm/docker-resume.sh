#!/usr/bin/env bash
# A restarted container gets a new published port, so print a fresh result.
set -euo pipefail
. "$(dirname "$0")/docker-lib.sh"

name=$(resource_name "$(lifecycle_payload)")
ensure_key
docker start "$name" >/dev/null
publish_container "$name"
emit_result "Fission Docker ${name#orca-fission-}" orca-fission-docker \
  127.0.0.1 "$PUBLISHED_PORT" "$name"
