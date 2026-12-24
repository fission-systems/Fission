# shellcheck shell=bash
# shellcheck disable=SC2154 # common.sh defines the shared variables
# A Compute Engine VM on its own VPC network. Billed while it exists: a stopped
# VM still bills its disk.

GCP_PROJECT=${FISSION_ENV_GCP_PROJECT:-}
ZONE=${FISSION_ENV_GCP_ZONE:-asia-northeast3-a}
MACHINE=${FISSION_ENV_GCP_MACHINE:-e2-standard-4}
NETWORK=orca-fission
MAX_RUN=${FISSION_ENV_GCP_MAX_RUN:-12h} # safety net if a VM is forgotten

gce() { gcloud --project "$GCP_PROJECT" --quiet "$@"; }

p_preflight() {
  need gcloud
  [ -n "$GCP_PROJECT" ] || GCP_PROJECT=$(gcloud config get-value project 2>/dev/null)
  if [ -z "$GCP_PROJECT" ] || [ "$GCP_PROJECT" = "(unset)" ]; then
    die "no project: set FISSION_ENV_GCP_PROJECT in $CONFIG_DIR/env"
  fi
  gce compute zones describe "$ZONE" >/dev/null 2>&1 ||
    die "cannot use Compute Engine in $GCP_PROJECT (signed in? compute.googleapis.com enabled?)"
}

p_image_exists() { gce compute images describe "$NAME_PREFIX-$1" >/dev/null 2>&1; }

p_exists() {
  local found
  found=$(gce compute instances list --filter="name=$1" --zones="$ZONE" --format='value(name)') ||
    die "cannot list instances"
  [ -n "$found" ]
}

# Only instances this recipe labelled are ever stopped or deleted.
ours() {
  local owner
  owner=$(gce compute instances describe "$1" --zone "$ZONE" --format='value(labels.owner)') ||
    die "cannot read instance $1"
  [ "$owner" = orca-fission ] || die "instance $1 is not labelled owner=orca-fission; leaving it alone"
}

# A network of our own: the default one lets SSH in from anywhere.
ensure_network() {
  gce compute networks describe "$NETWORK" >/dev/null 2>&1 ||
    gce compute networks create "$NETWORK" --subnet-mode=auto >/dev/null
}

p_create() { # NAME base|auth|ubuntu
  local source
  if [ "$2" = ubuntu ]; then
    source=(--image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud)
  else
    source=(--image "$NAME_PREFIX-$2")
  fi
  ensure_network
  gce compute instances create "$1" --zone "$ZONE" --machine-type "$MACHINE" \
    --network "$NETWORK" --tags "$NAME_PREFIX" --labels owner=orca-fission \
    --boot-disk-size 100GB --boot-disk-type pd-balanced "${source[@]}" \
    --metadata "ssh-keys=$ENV_USER:$(cat "$SSH_KEY.pub"),enable-guest-attributes=TRUE,enable-oslogin=FALSE,block-project-ssh-keys=TRUE" \
    --no-service-account --no-scopes \
    --max-run-duration "$MAX_RUN" --instance-termination-action STOP >/dev/null
}

p_start() { ours "$1" && gce compute instances start "$1" --zone "$ZONE" >/dev/null; }

p_stop() { ours "$1" && gce compute instances stop "$1" --zone "$ZONE" >/dev/null; }

p_delete() {
  p_exists "$1" || return 0
  ours "$1"
  gce compute instances delete "$1" --zone "$ZONE" --delete-disks=all >/dev/null
}

# Let this machine's address in, and trust the host key the guest publishes as a
# guest attribute, read through the Compute API.
p_connect() {
  local ip hostkey="" i=0
  ip=$(my_ip)
  if gce compute firewall-rules describe "$NETWORK-ssh" >/dev/null 2>&1; then
    gce compute firewall-rules update "$NETWORK-ssh" --source-ranges "$ip/32" >/dev/null
  else
    gce compute firewall-rules create "$NETWORK-ssh" --network "$NETWORK" --allow tcp:22 \
      --source-ranges "$ip/32" --target-tags "$NAME_PREFIX" >/dev/null
  fi
  ENV_HOST=$(gce compute instances describe "$1" --zone "$ZONE" \
    --format='value(networkInterfaces[0].accessConfigs[0].natIP)')
  ENV_PORT=22
  [ -n "$ENV_HOST" ] || die "$1 has no public IP"
  while [ -z "$hostkey" ]; do
    [ "$i" -lt 60 ] || die "$1 never published its host key"
    hostkey=$(gce compute instances get-guest-attributes "$1" --zone "$ZONE" \
      --query-path=hostkeys/ssh-ed25519 --format='value(value)' 2>/dev/null || true)
    [ -n "$hostkey" ] || sleep 3
    i=$((i + 1))
  done
  case "$hostkey" in
    "ssh-ed25519 "*) ;;
    *) hostkey="ssh-ed25519 $hostkey" ;;
  esac
  trust_host "$ENV_HOST" "$ENV_PORT" "$hostkey"
  wait_for_ssh "$ENV_HOST" "$ENV_PORT"
}

# Save VM NAME's disk as the image orca-fission-KIND.
p_capture() { # NAME KIND
  remote_ssh "$ENV_HOST" "$ENV_PORT" \
    'rm -f ~/.ssh/authorized_keys && sudo cloud-init clean --logs && sudo rm -f /etc/ssh/ssh_host_* && sudo truncate -s 0 /etc/machine-id'
  gce compute instances stop "$1" --zone "$ZONE" >/dev/null
  if p_image_exists "$2"; then
    gce compute images delete "$NAME_PREFIX-$2" >/dev/null
  fi
  gce compute images create "$NAME_PREFIX-$2" --source-disk "$1" --source-disk-zone "$ZONE" \
    --labels owner=orca-fission >/dev/null
}
