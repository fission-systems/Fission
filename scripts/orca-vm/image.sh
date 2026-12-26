#!/usr/bin/env bash
# Run by hand, never by orca.yaml: build the image workspaces boot from. It
# holds no credential. On a cloud provider, building creates billed resources.
#   image.sh PROVIDER build   toolchain image (provision.sh)
#   image.sh PROVIDER status  whether the image exists
#   image.sh PROVIDER abort   delete a half-done builder
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=scripts/orca-vm/common.sh
. "$SCRIPT_DIR/common.sh"

usage="usage: $0 docker|azure|gcp|vultr build|status|abort"
[ $# -eq 2 ] || die "$usage"

# A cloud provider builds the base image on a temporary VM; docker.sh replaces
# this function.
p_build_base() {
  ! p_exists "$BUILD_NAME" || die "$BUILD_NAME exists; delete it: $0 $PROVIDER abort"
  trap '(p_delete "$BUILD_NAME") || log "could not delete $BUILD_NAME; delete it by hand"' EXIT
  p_create "$BUILD_NAME" ubuntu
  p_connect "$BUILD_NAME"
  remote_ssh "$ENV_HOST" "$ENV_PORT" 'mkdir -p /tmp/orca-provision'
  scp -q -i "$SSH_KEY" -P "$ENV_PORT" -o IdentitiesOnly=yes -o BatchMode=yes \
    -o StrictHostKeyChecking=yes "$SCRIPT_DIR/provision.sh" "$SCRIPT_DIR/orca-git-ssh" \
    "$ENV_USER@$ENV_HOST:/tmp/orca-provision/"
  remote_ssh "$ENV_HOST" "$ENV_PORT" "sudo bash /tmp/orca-provision/provision.sh $ENV_USER vm"
  p_capture "$BUILD_NAME"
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
    log "saved the image"
    ;;
  status)
    p_preflight
    if p_image_exists; then echo "image: present"; else echo "image: missing"; fi
    ;;
  abort)
    p_preflight
    if p_exists "$BUILD_NAME"; then
      p_delete "$BUILD_NAME"
      log "deleted $BUILD_NAME"
    fi
    ;;
  *) die "$usage" ;;
esac
