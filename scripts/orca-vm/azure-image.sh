#!/usr/bin/env bash
# Run by hand, not by orca.yaml. Every step creates billed Azure resources.
#   azure-image.sh build-base   provision a builder VM and capture it as an image
#   azure-image.sh auth-start   boot that image to sign the agents in
#   azure-image.sh auth-commit  verify the sign-ins and capture the auth image
set -euo pipefail
. "$(dirname "$0")/azure-lib.sh"

here=$(cd "$(dirname "$0")" && pwd)
build=orca-fission-build
auth=orca-fission-auth-setup

# Generalize VM $1 (its own resource group) into image $2.
capture() {
  local ip=$3 id
  remote_ssh "$ip" 22 'sudo cloud-init clean --logs && sudo waagent -deprovision -force' >&2
  az vm deallocate -g "$1" -n "$1" -o none
  az vm generalize -g "$1" -n "$1" -o none
  id=$(az vm show -g "$1" -n "$1" --query id -o tsv)
  az group create -n "$IMAGE_RG" -l "$LOCATION" --tags owner=orca-fission -o none
  ours "$IMAGE_RG"
  az image delete -g "$IMAGE_RG" -n "$2" -o none
  az image create -g "$IMAGE_RG" -n "$2" -l "$LOCATION" --source "$id" \
    --hyper-v-generation V2 -o none
}

case "${1:-}" in
  build-base)
    ensure_key
    rg_exists "$build" && die "$build already exists; delete it first"
    trap 'delete_rg "$build" || true' EXIT
    new_vm "$build" "$UBUNTU_IMAGE"
    connect_vm "$build"
    remote_ssh "$VM_IP" 22 'mkdir -p /tmp/orca-provision' >&2
    scp -q -i "$SSH_KEY" -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes \
      "$here/provision.sh" "$here/orca-git-ssh" "$ENV_USER@$VM_IP:/tmp/orca-provision/"
    remote_ssh "$VM_IP" 22 "sudo bash /tmp/orca-provision/provision.sh $ENV_USER" >&2
    capture "$build" "$BASE_IMAGE" "$VM_IP"
    log "saved image $BASE_IMAGE; next: $0 auth-start"
    ;;
  auth-start)
    ensure_key
    rg_exists "$auth" && die "$auth already exists; run auth-commit, or delete it"
    image=$(az image show -g "$IMAGE_RG" -n "$BASE_IMAGE" --query id -o tsv)
    trap 'delete_rg "$auth" || true' EXIT
    new_vm "$auth" "$image"
    connect_vm "$auth"
    trap - EXIT
    log "sign in from your own terminal, then run: $0 auth-commit"
    log "  ssh -t -i $SSH_KEY $ENV_USER@$VM_IP claude auth login"
    log "  ssh -t -i $SSH_KEY $ENV_USER@$VM_IP codex login --device-auth"
    log "the VM bills until auth-commit deletes it"
    ;;
  auth-commit)
    rg_exists "$auth" || die "run auth-start first"
    connect_vm "$auth"
    remote_ssh "$VM_IP" 22 'claude auth status >/dev/null' || die "claude is not signed in; not capturing"
    remote_ssh "$VM_IP" 22 'codex login status >/dev/null' || die "codex is not signed in; not capturing"
    capture "$auth" "$AUTH_IMAGE" "$VM_IP"
    delete_rg "$auth"
    forget_host "$VM_IP" 22
    log "saved image $AUTH_IMAGE (it holds your agent sign-ins)"
    ;;
  *) die "usage: $0 build-base|auth-start|auth-commit" ;;
esac
