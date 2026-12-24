# shellcheck shell=bash
# shellcheck disable=SC2154 # common.sh defines the shared variables
# A Vultr Cloud Compute instance, through API v2. Billed while it exists,
# halted or not: only destroy stops the charge. The image is a snapshot whose
# description is orca-fission-base.

VULTR_API=https://api.vultr.com/v2
REGION=${FISSION_ENV_VULTR_REGION:-icn}
PLAN=${FISSION_ENV_VULTR_PLAN:-vc2-4c-8gb}
UBUNTU_OS_ID=2284 # Ubuntu 24.04 LTS x64
HOSTKEY_DIR="$CONFIG_DIR/vultr-hosts"

# vultr METHOD PATH [JSON_FILE]: prints the response body. The key reaches curl
# through its config on stdin, never through argv. IPv4 only, like the firewall:
# a key's allow list names one address, and IPv6 ones change.
vultr() {
  local method=$1 path=$2 body=${3:-}
  set -- -4 -sS --fail-with-body --max-time 60 -X "$method"
  [ -z "$body" ] || set -- "$@" -H 'Content-Type: application/json' --data-binary "@$body"
  printf 'header = "Authorization: Bearer %s"\n' "$VULTR_KEY" | curl "$@" -K - "$VULTR_API$path"
}

# vultr_post PATH JSON: POST a body from a private temporary file.
vultr_post() {
  local tmp status=0
  tmp=$(mktemp "${TMPDIR:-/tmp}/orca-vultr.XXXXXX") || return 1
  printf '%s' "$2" >"$tmp"
  vultr POST "$1" "$tmp" || status=$?
  rm -f "$tmp"
  return "$status"
}

p_preflight() {
  need curl
  VULTR_KEY=${VULTR_API_KEY:-}
  if [ -z "$VULTR_KEY" ] && [ -f "$HOME/.vultr-cli.yaml" ]; then
    VULTR_KEY=$(sed -n 's/^api-key:[[:space:]]*//p' "$HOME/.vultr-cli.yaml" | tr -d "\"'" | head -n1)
  fi
  [ -n "$VULTR_KEY" ] ||
    die "no Vultr API key: set VULTR_API_KEY in $CONFIG_DIR/env, or api-key in ~/.vultr-cli.yaml"
  vultr GET /account >/dev/null ||
    die "the Vultr API refused the key (is this machine's address on the key's allow list?)"
}

# The id of our instance with this label, or nothing.
instance_id() {
  local out
  out=$(vultr GET "/instances?label=$1&per_page=100") || die "cannot list Vultr instances: $out"
  jq -r --arg n "$1" \
    '[.instances[] | select(.label == $n and (.tags | index("orca-fission")))][0].id // empty' <<<"$out"
}

# Ids of our image snapshots, oldest first.
snapshot_ids() { # [STATUS]
  local out
  out=$(vultr GET "/snapshots?per_page=500") || die "cannot list Vultr snapshots: $out"
  jq -r --arg d "$NAME_PREFIX-base" --arg s "${1:-}" \
    '[.snapshots[] | select(.description == $d and ($s == "" or .status == $s))]
     | sort_by(.date_created) | .[].id' <<<"$out"
}

p_image_exists() {
  local ids
  ids=$(snapshot_ids complete) || exit 1
  [ -n "$ids" ]
}

p_exists() {
  local id
  id=$(instance_id "$1") || exit 1
  [ -n "$id" ]
}

# Wait until the jq filter is true for the instance.
wait_instance() { # ID FILTER WHAT
  local out i=0
  while [ "$i" -lt 120 ]; do
    out=$(vultr GET "/instances/$1") || die "cannot read instance $1"
    jq -e ".instance | $2" <<<"$out" >/dev/null && return 0
    i=$((i + 1))
    sleep 5
  done
  die "instance $1 did not become $3"
}

# The firewall group shared by our instances.
firewall_group() {
  local out id
  out=$(vultr GET "/firewalls?per_page=500") || die "cannot list firewall groups: $out"
  id=$(jq -r --arg d "$NAME_PREFIX" '[.firewall_groups[] | select(.description == $d)][0].id // empty' <<<"$out")
  if [ -z "$id" ]; then
    out=$(vultr_post /firewalls "{\"description\":\"$NAME_PREFIX\"}") || die "cannot create a firewall group: $out"
    id=$(jq -r '.firewall_group.id' <<<"$out")
  fi
  printf '%s\n' "$id"
}

# Allow SSH from this machine only, replacing the rule of an earlier address.
allow_ssh() {
  local group ip rules rule
  group=$(firewall_group) || exit 1
  ip=$(my_ip) || exit 1
  rules=$(vultr GET "/firewalls/$group/rules?per_page=100") || die "cannot list firewall rules: $rules"
  if jq -e --arg ip "$ip" \
    '[.firewall_rules[] | select(.port == "22" and .subnet == $ip and .subnet_size == 32)] | length > 0' \
    <<<"$rules" >/dev/null; then
    return 0
  fi
  for rule in $(jq -r '.firewall_rules[] | select(.port == "22") | .id' <<<"$rules"); do
    vultr DELETE "/firewalls/$group/rules/$rule" >/dev/null || die "cannot delete firewall rule $rule"
  done
  vultr_post "/firewalls/$group/rules" \
    "{\"ip_type\":\"v4\",\"protocol\":\"tcp\",\"port\":\"22\",\"subnet\":\"$ip\",\"subnet_size\":32}" \
    >/dev/null || die "cannot add the firewall rule"
}

p_create() { # NAME base|ubuntu
  local group dir user_data body out id
  if [ "$2" = ubuntu ]; then
    body=$(jq -cn --argjson os "$UBUNTU_OS_ID" '{os_id: $os}')
  else
    out=$(snapshot_ids complete) || exit 1
    id=$(printf '%s\n' "$out" | tail -n1)
    [ -n "$id" ] || die "no image snapshot"
    body=$(jq -cn --arg s "$id" '{snapshot_id: $s}')
  fi
  group=$(firewall_group) || exit 1

  # A host key made here and handed over in the user data is one this machine
  # can trust without trusting the first connection.
  mkdir -p "$HOSTKEY_DIR"
  chmod 700 "$CONFIG_DIR" "$HOSTKEY_DIR"
  dir=$(mktemp -d "${TMPDIR:-/tmp}/orca-vultr.XXXXXX")
  ssh-keygen -q -t ed25519 -N '' -C "$1" -f "$dir/host"
  cut -d' ' -f1,2 "$dir/host.pub" >"$HOSTKEY_DIR/$1.pub"
  user_data=$(
    {
      echo '#cloud-config'
      echo 'ssh_deletekeys: true'
      echo 'ssh_keys:'
      echo '  ed25519_private: |'
      sed 's/^/    /' "$dir/host"
      echo "  ed25519_public: $(cat "$dir/host.pub")"
      echo 'users:'
      echo '  - default'
      echo "  - name: $ENV_USER"
      echo '    shell: /bin/bash'
      echo '    sudo: "ALL=(ALL) NOPASSWD:ALL"'
      echo '    ssh_authorized_keys:'
      echo "      - $(cat "$SSH_KEY.pub")"
    } | base64 | tr -d '\n'
  )
  rm -rf "$dir"

  body=$(jq -c --arg region "$REGION" --arg plan "$PLAN" --arg name "$1" --arg fw "$group" \
    --arg ud "$user_data" \
    '. + {region: $region, plan: $plan, label: $name, hostname: $name, tags: ["orca-fission"],
          firewall_group_id: $fw, user_data: $ud}' <<<"$body")
  out=$(vultr_post /instances "$body") || die "could not create instance $1: $out"
}

p_start() {
  local id
  id=$(instance_id "$1") || exit 1
  vultr POST "/instances/$id/start" >/dev/null
}

# Vultr's halt cuts the power, and what the guest has not written to disk by
# then is lost. So run COMMAND, flush and shut the guest down over SSH first.
# Vultr still reports "running" after that: wait, then halt to record it.
shut_down_guest() { # [COMMAND]
  local out
  out=$(remote_ssh "$ENV_HOST" "$ENV_PORT" \
    "${1:-true} && sync && echo flushed && sudo systemctl poweroff") || true
  case "$out" in
    *flushed*) ;;
    *) die "could not flush the disk of $ENV_HOST, so it was not halted" ;;
  esac
  sleep 30
}

p_stop() {
  local id out
  id=$(instance_id "$1") || exit 1
  out=$(vultr GET "/instances/$id") || die "cannot read instance $id"
  if [ "$(jq -r '.instance.power_status' <<<"$out")" != stopped ]; then
    p_connect "$1"
    shut_down_guest
    vultr POST "/instances/$id/halt" >/dev/null || die "cannot halt $1"
    wait_instance "$id" '.power_status == "stopped"' stopped
  fi
  log "note: Vultr bills a halted instance like a running one; destroy it to stop the charge"
}

p_delete() {
  local id
  id=$(instance_id "$1") || exit 1
  [ -n "$id" ] || return 0
  # An explicit return: errexit is off when the caller tests this function.
  vultr DELETE "/instances/$id" >/dev/null || return 1
  rm -f "$HOSTKEY_DIR/$1.pub"
}

p_connect() {
  local id out
  id=$(instance_id "$1") || exit 1
  [ -n "$id" ] || die "$1 does not exist"
  [ -f "$HOSTKEY_DIR/$1.pub" ] || die "no recorded host key for $1"
  allow_ssh
  wait_instance "$id" \
    '.status == "active" and .power_status == "running" and .main_ip != "0.0.0.0"' running
  out=$(vultr GET "/instances/$id") || die "cannot read instance $id"
  ENV_HOST=$(jq -r '.instance.main_ip' <<<"$out")
  ENV_PORT=22
  trust_host "$ENV_HOST" "$ENV_PORT" "$(cat "$HOSTKEY_DIR/$1.pub")"
  wait_for_ssh "$ENV_HOST" "$ENV_PORT"
  remote_ssh "$ENV_HOST" "$ENV_PORT" 'cloud-init status --wait >/dev/null 2>&1 || true'
}

# Snapshot instance NAME as orca-fission-base, then drop older ones.
p_capture() { # NAME
  local id out new old i=0
  id=$(instance_id "$1") || exit 1
  shut_down_guest 'rm -f ~/.ssh/authorized_keys && sudo cloud-init clean --logs && sudo rm -f /etc/ssh/ssh_host_* && sudo truncate -s 0 /etc/machine-id'
  vultr POST "/instances/$id/halt" >/dev/null
  wait_instance "$id" '.power_status == "stopped"' stopped
  old=$(snapshot_ids) || exit 1
  out=$(vultr_post /snapshots "{\"instance_id\":\"$id\",\"description\":\"$NAME_PREFIX-base\"}") ||
    die "could not start the snapshot: $out"
  new=$(jq -r '.snapshot.id' <<<"$out")
  log "waiting for snapshot $new (this can take tens of minutes)"
  while :; do
    out=$(vultr GET "/snapshots/$new") || die "cannot read snapshot $new"
    [ "$(jq -r '.snapshot.status' <<<"$out")" != complete ] || break
    [ "$i" -lt 360 ] || die "snapshot $new did not complete"
    i=$((i + 1))
    sleep 10
  done
  for id in $old; do
    vultr DELETE "/snapshots/$id" >/dev/null || log "could not delete old snapshot $id"
  done
}
