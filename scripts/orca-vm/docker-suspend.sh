#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/docker-lib.sh"

name=$(resource_name "$(lifecycle_payload)")
docker stop "$name" >&2
