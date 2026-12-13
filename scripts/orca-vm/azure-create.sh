#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/azure-lib.sh"

image=${FISSION_ENV_AZURE_IMAGE:-$(az image show -g "$IMAGE_RG" -n "$AUTH_IMAGE" --query id -o tsv 2>/dev/null || true)}
[ -n "$image" ] ||
  die "no image $AUTH_IMAGE; build it: scripts/orca-vm/azure-image.sh (see scripts/orca-vm/README.md)"
name=$(resource_name)
ensure_key

created=""
cleanup() { [ -z "$created" ] || delete_rg "$name" || true; }
trap cleanup EXIT

if rg_exists "$name"; then
  ours "$name"
  az vm start -g "$name" -n "$name" -o none
else
  created=1
  new_vm "$name" "$image"
fi

connect_vm "$name"
sync_repo "$VM_IP" 22
created=""
emit_result "Fission Azure ${name#orca-fission-}" orca-fission-azure "$VM_IP" 22 "$name"
