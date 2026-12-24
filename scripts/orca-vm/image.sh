#!/usr/bin/env bash
# Run by hand, never by orca.yaml: build the images workspaces boot from. On a
# cloud provider every step creates billed resources.
#   image.sh PROVIDER build        toolchain image (provision.sh)
#   image.sh PROVIDER auth-start   boot it so that you can sign Claude Code in
#   image.sh PROVIDER auth-commit  verify the sign-in and save the image
#   image.sh PROVIDER status       which images exist
#   image.sh PROVIDER abort        delete a half-done builder or sign-in machine
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=scripts/orca-vm/common.sh
. "$SCRIPT_DIR/common.sh"

usage="usage: $0 docker|azure|gcp|vultr build|auth-start|auth-commit|status|abort"
[ $# -eq 2 ] || die "$usage"

# A cloud provider builds the base image on a temporary VM; docker.sh replaces
# this function.
p_build_base() {
  ! p_exists "$BUILD_NAME" || die "$BUILD_NAME exists; delete it: $0 $PROVIDER abort"
  trap 'p_delete "$BUILD_NAME" || log "could not delete $BUILD_NAME; delete it by hand"' EXIT
  p_create "$BUILD_NAME" ubuntu
  p_connect "$BUILD_NAME"
  remote_ssh "$ENV_HOST" "$ENV_PORT" 'mkdir -p /tmp/orca-provision'
  scp -q -i "$SSH_KEY" -P "$ENV_PORT" -o IdentitiesOnly=yes -o BatchMode=yes \
    -o StrictHostKeyChecking=yes "$SCRIPT_DIR/provision.sh" "$SCRIPT_DIR/orca-git-ssh" \
    "$ENV_USER@$ENV_HOST:/tmp/orca-provision/"
  remote_ssh "$ENV_HOST" "$ENV_PORT" "sudo bash /tmp/orca-provision/provision.sh $ENV_USER vm"
  p_capture "$BUILD_NAME" base
  p_delete "$BUILD_NAME"
  trap - EXIT
  forget_host "$ENV_HOST" "$ENV_PORT"
}

load_provider "$1"
need jq
need ssh
need curl

case "$2" in
  build)
    p_preflight
    ensure_key
    p_build_base
    log "saved the base image; next: $0 $PROVIDER auth-start"
    ;;
  auth-start)
    p_preflight
    ensure_key
    p_image_exists base || die "no base image; run: $0 $PROVIDER build"
    ! p_exists "$AUTH_NAME" || die "$AUTH_NAME exists; run auth-commit, or abort"
    trap 'p_delete "$AUTH_NAME" || log "could not delete $AUTH_NAME; delete it by hand"' EXIT
    p_create "$AUTH_NAME" base
    p_connect "$AUTH_NAME"
    trap - EXIT
    log "sign in from your own terminal, finish Claude Code's first-run questions, then run: $0 $PROVIDER auth-commit"
    log "  ssh -t -i $SSH_KEY -o IdentitiesOnly=yes -p $ENV_PORT $ENV_USER@$ENV_HOST 'claude auth login && claude'"
    [ "$PROVIDER" = docker ] || log "the machine is billed until auth-commit deletes it"
    ;;
  auth-commit)
    p_preflight
    p_exists "$AUTH_NAME" || die "run auth-start first"
    p_connect "$AUTH_NAME"
    remote_ssh "$ENV_HOST" "$ENV_PORT" 'claude auth status >/dev/null' ||
      die "claude is not signed in; not saving an image"
    p_capture "$AUTH_NAME" auth
    p_delete "$AUTH_NAME"
    forget_host "$ENV_HOST" "$ENV_PORT"
    log "saved the signed-in image (it holds your Claude sign-in: never share it)"
    ;;
  status)
    p_preflight
    for kind in base auth; do
      if p_image_exists "$kind"; then echo "$kind image: present"; else echo "$kind image: missing"; fi
    done
    ;;
  abort)
    p_preflight
    for name in "$BUILD_NAME" "$AUTH_NAME"; do
      if p_exists "$name"; then
        p_delete "$name"
        log "deleted $name"
      fi
    done
    ;;
  *) die "$usage" ;;
esac
