# shellcheck shell=bash
# shellcheck disable=SC2034 # variables are read by the sourcing scripts
# Azure side of the azure-vm-ssh recipe. Everything it creates is billed.
# shellcheck source=scripts/orca-vm/common.sh
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

LOCATION=${FISSION_ENV_AZURE_LOCATION:-eastasia}
SIZE=${FISSION_ENV_AZURE_SIZE:-Standard_D4as_v4}
IMAGE_RG=orca-fission-images
BASE_IMAGE=orca-fission-base
AUTH_IMAGE=orca-fission-auth
UBUNTU_IMAGE=Canonical:ubuntu-24_04-lts:server:latest
SHUTDOWN_UTC=1700  # safety net if a VM is forgotten: 02:00 KST

need az
need curl

az account show -o none >/dev/null 2>&1 || die "az is not signed in (run: az login)"

my_ip() {
  local ip
  ip=$(curl -fsS --max-time 10 https://api.ipify.org) || die "cannot look up this machine's public IP"
  [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "unexpected public IP answer"
  printf '%s\n' "$ip"
}

rg_exists() { [ "$(az group exists -n "$1")" = true ]; }

# Only resource groups this recipe tagged are ever stopped or deleted.
ours() {
  [ "$(az group show -n "$1" --query tags.owner -o tsv)" = orca-fission ] ||
    die "resource group $1 is not tagged owner=orca-fission; leaving it alone"
}

delete_rg() { ours "$1" && az group delete -n "$1" --yes --no-wait >&2; }

allow_ssh() {  # NAME (resource group and VM share it)
  az network nsg rule create -g "$1" --nsg-name "$1NSG" -n allow-ssh --priority 1000 \
    --access Allow --direction Inbound --protocol Tcp --destination-port-ranges 22 \
    --source-address-prefixes "$(my_ip)/32" -o none
}

new_vm() {  # NAME IMAGE
  az group create -n "$1" -l "$LOCATION" --tags owner=orca-fission -o none
  az vm create -g "$1" -n "$1" -l "$LOCATION" --image "$2" --size "$SIZE" \
    --storage-sku StandardSSD_LRS --os-disk-size-gb 128 --nsg "$1NSG" \
    --admin-username "$ENV_USER" --ssh-key-values "$SSH_KEY.pub" --authentication-type ssh \
    --public-ip-sku Standard --nsg-rule NONE -o none
  az vm auto-shutdown -g "$1" -n "$1" --time "$SHUTDOWN_UTC" -o none
}

# Open SSH to this machine and trust the VM's host key, read through the Azure
# control plane rather than over the connection it is meant to authenticate.
connect_vm() {  # NAME; sets VM_IP
  local hostkey
  allow_ssh "$1"
  VM_IP=$(az vm show -d -g "$1" -n "$1" --query publicIps -o tsv)
  [ -n "$VM_IP" ] || die "$1 has no public IP"
  hostkey=$(az vm run-command invoke -g "$1" -n "$1" --command-id RunShellScript \
    --scripts 'cat /etc/ssh/ssh_host_ed25519_key.pub' --query 'value[0].message' -o tsv |
    grep -o '^ssh-ed25519 [A-Za-z0-9+/=]*' | head -1 || true)
  [ -n "$hostkey" ] || die "could not read the host key of $1"
  trust_host "$VM_IP" 22 "$hostkey"
  wait_for_ssh "$VM_IP" 22
}
