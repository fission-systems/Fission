#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/docker-lib.sh"

image=${FISSION_ENV_IMAGE:-$AUTH_IMAGE}
docker image inspect "$image" >/dev/null 2>&1 ||
  die "no image $image; build it: scripts/orca-vm/docker-image.sh (see scripts/orca-vm/README.md)"
name=$(resource_name)
ensure_key

created=""
cleanup() { [ -z "$created" ] || docker rm -f "$name" >/dev/null 2>&1 || true; }
trap cleanup EXIT

if docker container inspect "$name" >/dev/null 2>&1; then
  docker start "$name" >/dev/null
else
  created=1
  docker run -d --name "$name" --label owner=orca-fission \
    --cpus "${FISSION_ENV_CPUS:-6}" --memory "${FISSION_ENV_MEMORY:-10g}" \
    -p 127.0.0.1::22 -e "ORCA_SSH_PUBLIC_KEY=$(cat "$SSH_KEY.pub")" "$image" >/dev/null
fi

publish_container "$name"
sync_repo 127.0.0.1 "$PUBLISHED_PORT"
created=""
emit_result "Fission Docker ${name#orca-fission-}" orca-fission-docker \
  127.0.0.1 "$PUBLISHED_PORT" "$name"
