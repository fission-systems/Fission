# shellcheck shell=bash
# shellcheck disable=SC2154 # common.sh defines the shared variables
# An Azure VM in its own resource group. Billed while it exists: deallocating
# stops the compute charge, not the disk and public IP.

LOCATION=${FISSION_ENV_AZURE_LOCATION:-japanwest}
SIZE=${FISSION_ENV_AZURE_SIZE:-Standard_B4s_v2}
IMAGE_RG=orca-fission-images
UBUNTU_IMAGE=Canonical:ubuntu-24_04-lts:server:latest
SHUTDOWN_UTC=${FISSION_ENV_AZURE_SHUTDOWN_UTC:-1700} # safety net if a VM is forgotten

p_preflight() {
  need az
  az account show -o none >/dev/null 2>&1 || die "az is not signed in (run: az login)"
}

image_id() { az image show -g "$IMAGE_RG" -n "$NAME_PREFIX-$1" --query id -o tsv 2>/dev/null; }

p_image_exists() { image_id "$1" >/dev/null; }

p_exists() {
  local found
  found=$(az group exists -n "$1") || die "cannot query resource group $1"
  [ "$found" = true ]
}

# Only resource groups this recipe tagged are ever stopped or deleted.
ours() {
  local owner
  owner=$(az group show -n "$1" --query tags.owner -o tsv) || die "cannot read resource group $1"
  [ "$owner" = orca-fission ] || die "resource group $1 is not tagged owner=orca-fission; leaving it alone"
}

p_create() { # NAME base|auth|ubuntu
  local image=$UBUNTU_IMAGE
  if [ "$2" != ubuntu ]; then
    image=$(image_id "$2") || die "no $2 image"
  fi
  az group create -n "$1" -l "$LOCATION" --tags owner=orca-fission -o none
  # Standard security type: a Trusted Launch VM cannot be captured as a
  # managed image, and Trusted Launch is the default.
  az vm create -g "$1" -n "$1" -l "$LOCATION" --image "$image" --size "$SIZE" \
    --security-type Standard --storage-sku StandardSSD_LRS --os-disk-size-gb 128 \
    --nsg "$1NSG" --nsg-rule NONE --public-ip-sku Standard \
    --admin-username "$ENV_USER" --ssh-key-values "$SSH_KEY.pub" --authentication-type ssh -o none
  az vm auto-shutdown -g "$1" -n "$1" --time "$SHUTDOWN_UTC" -o none
}

p_start() { ours "$1" && az vm start -g "$1" -n "$1" -o none; }

p_stop() { ours "$1" && az vm deallocate -g "$1" -n "$1" -o none; }

p_delete() {
  p_exists "$1" || return 0
  ours "$1"
  az group delete -n "$1" --yes -o none
}

# Open SSH to this machine only, and trust the host key read through the Azure
# control plane.
p_connect() {
  local ip hostkey
  ip=$(my_ip)
  az network nsg rule create -g "$1" --nsg-name "$1NSG" -n allow-ssh --priority 1000 \
    --access Allow --direction Inbound --protocol Tcp --destination-port-ranges 22 \
    --source-address-prefixes "$ip/32" -o none
  ENV_HOST=$(az vm show -d -g "$1" -n "$1" --query publicIps -o tsv)
  ENV_PORT=22
  [ -n "$ENV_HOST" ] || die "$1 has no public IP"
  hostkey=$(az vm run-command invoke -g "$1" -n "$1" --command-id RunShellScript \
    --scripts 'cat /etc/ssh/ssh_host_ed25519_key.pub' --query 'value[0].message' -o tsv |
    grep -o 'ssh-ed25519 [A-Za-z0-9+/=]*' | head -n1 || true)
  [ -n "$hostkey" ] || die "could not read the host key of $1"
  trust_host "$ENV_HOST" "$ENV_PORT" "$hostkey"
  wait_for_ssh "$ENV_HOST" "$ENV_PORT"
}

# Generalize VM NAME into the managed image orca-fission-KIND.
p_capture() { # NAME KIND
  local id
  remote_ssh "$ENV_HOST" "$ENV_PORT" \
    'rm -f ~/.ssh/authorized_keys && sudo cloud-init clean --logs && sudo waagent -deprovision -force'
  az vm deallocate -g "$1" -n "$1" -o none
  az vm generalize -g "$1" -n "$1" -o none
  id=$(az vm show -g "$1" -n "$1" --query id -o tsv)
  az group create -n "$IMAGE_RG" -l "$LOCATION" --tags owner=orca-fission -o none
  ours "$IMAGE_RG"
  if p_image_exists "$2"; then
    az image delete -g "$IMAGE_RG" -n "$NAME_PREFIX-$2" -o none
  fi
  az image create -g "$IMAGE_RG" -n "$NAME_PREFIX-$2" -l "$LOCATION" --source "$id" \
    --hyper-v-generation V2 -o none
}
