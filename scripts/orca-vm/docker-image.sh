#!/usr/bin/env bash
# Run by hand, not by orca.yaml:
#   docker-image.sh build        build the base image (toolchain, agent CLIs)
#   docker-image.sh auth-start   start a container to sign the agents in
#   docker-image.sh auth-commit  verify the sign-ins and save the auth image
set -euo pipefail
. "$(dirname "$0")/docker-lib.sh"

here=$(cd "$(dirname "$0")" && pwd)
auth=orca-fission-auth-setup

as_user() { docker exec -u orca -e HOME=/home/orca -w /home/orca "$auth" "$@"; }

case "${1:-}" in
  build)
    docker build --pull -t "$BASE_IMAGE" -f "$here/docker/Dockerfile" "$here" >&2
    ;;
  auth-start)
    docker image inspect "$BASE_IMAGE" >/dev/null 2>&1 || die "build the base image first"
    docker run -d --name "$auth" --label owner=orca-fission "$BASE_IMAGE" >/dev/null
    log "sign in from your own terminal, then run: $0 auth-commit"
    log "  docker exec -it -u orca -e HOME=/home/orca -w /home/orca $auth claude auth login"
    log "  docker exec -it -u orca -e HOME=/home/orca -w /home/orca $auth codex login --device-auth"
    ;;
  auth-commit)
    as_user claude auth status >/dev/null 2>&1 || die "claude is not signed in; not committing"
    as_user codex login status >/dev/null 2>&1 || die "codex is not signed in; not committing"
    docker exec "$auth" sh -c 'rm -f /etc/ssh/ssh_host_* /home/orca/.ssh/authorized_keys'
    docker commit --change='ENTRYPOINT ["/usr/local/bin/orca-docker-ssh-entrypoint"]' \
      "$auth" "$AUTH_IMAGE" >&2
    docker rm -f "$auth" >/dev/null
    log "saved $AUTH_IMAGE (it holds your agent sign-ins: never push it)"
    ;;
  *) die "usage: $0 build|auth-start|auth-commit" ;;
esac
