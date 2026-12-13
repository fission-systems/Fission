# shellcheck shell=bash
# shellcheck disable=SC2034 # variables are read by the sourcing scripts
# Shared by the local-side lifecycle scripts. Sourced, not executed.
# stdout is reserved for the recipe result JSON; everything else goes to stderr.

CONFIG_DIR="$HOME/.config/orca-fission"
SSH_KEY="$CONFIG_DIR/id_ed25519"
REPO_URL=https://github.com/fission-systems/Fission
REPO_REF=${FISSION_ENV_REF:-main}
ENV_USER=orca
PROJECT_ROOT=/home/orca/Fission

log() { echo "orca-vm: $*" >&2; }
# set -e exits silently; say where.
set -E
trap 'log "failed at ${BASH_SOURCE[0]##*/}:$LINENO"' ERR
die() { log "$*"; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "$1 is not on PATH"; }

need jq
need ssh

ensure_key() {
  [ -f "$SSH_KEY" ] && return 0
  mkdir -p "$CONFIG_DIR"
  chmod 700 "$CONFIG_DIR"
  ssh-keygen -q -t ed25519 -N '' -C orca-fission-env -f "$SSH_KEY"
}

# Name of this workspace's resource: from the lifecycle payload on stdin when
# there is one, else from the instance id (create, or destroy after a failure).
resource_name() {
  local payload=${1:-} name="" instance=${ORCA_VM_INSTANCE_ID:-}
  if [ -n "$payload" ]; then
    name=$(jq -r '.recipeResult.userData.resourceId // empty' <<<"$payload")
    [ -n "$instance" ] || instance=$(jq -r '.instanceId // empty' <<<"$payload")
  fi
  if [ -z "$name" ]; then
    [ -n "$instance" ] || die "no resource id and no instance id"
    name="orca-fission-$(printf %s "$instance" | tr -c 'A-Za-z0-9' '-' | cut -c1-40)"
  fi
  case "$name" in
    orca-fission-*[!A-Za-z0-9-]*) die "unsafe resource name" ;;
    orca-fission-*) printf '%s\n' "$name" ;;
    *) die "resource name $name is not one of ours" ;;
  esac
}

# A short tag for the SSH target's label.
short_id() { local id=${1#orca-fission-}; id=${id#orca-}; printf %s "${id:0:8}"; }

lifecycle_payload() { if [ -t 0 ]; then :; else cat; fi; }

# trust_host HOST PORT PUBKEY: record a host key read over a trusted channel.
trust_host() {
  local entry=$1
  [ "$2" = 22 ] || entry="[$1]:$2"
  mkdir -p "$HOME/.ssh"
  touch "$HOME/.ssh/known_hosts"
  ssh-keygen -R "$entry" -f "$HOME/.ssh/known_hosts" >/dev/null 2>&1 || true
  printf '%s %s\n' "$entry" "$3" >> "$HOME/.ssh/known_hosts"
}

forget_host() {
  local entry=$1
  [ "$2" = 22 ] || entry="[$1]:$2"
  ssh-keygen -R "$entry" -f "$HOME/.ssh/known_hosts" >/dev/null 2>&1 || true
}

remote_ssh() {  # HOST PORT COMMAND...
  local host=$1 port=$2
  shift 2
  ssh -i "$SSH_KEY" -p "$port" -o IdentitiesOnly=yes -o BatchMode=yes \
    -o StrictHostKeyChecking=yes -o ConnectTimeout=10 "$ENV_USER@$host" "$@"
}

wait_for_ssh() {  # HOST PORT
  for _ in $(seq 1 60); do
    remote_ssh "$1" "$2" true >/dev/null 2>&1 && return 0
    sleep 2
  done
  die "ssh to $1:$2 did not come up"
}

# Check out the requested ref in the environment's clone and give it the
# desktop's Git identity (name and email only; no credential).
sync_repo() {  # HOST PORT
  local name email script
  name=$(git config user.name || true)
  email=$(git config user.email || true)
  # shellcheck disable=SC2016 # expands in the remote shell
  script='set -euo pipefail
    export GIT_TERMINAL_PROMPT=0
    [ -z "$name" ] || git config --global user.name "$name"
    [ -z "$email" ] || git config --global user.email "$email"
    cd "$root"
    git fetch --quiet origin "$ref"
    git checkout --quiet -B "$ref" FETCH_HEAD
    git branch --quiet --set-upstream-to "origin/$ref"'
  remote_ssh "$1" "$2" "$(printf 'name=%q email=%q root=%q ref=%q bash -c %q' \
    "$name" "$email" "$PROJECT_ROOT" "$REPO_REF" "$script")" >&2
}

# emit_result LABEL CONFIG_HOST HOST PORT RESOURCE_ID
# configHost lets Orca read ForwardAgent for this target from ~/.ssh/config.
emit_result() {
  jq -cn --arg label "$1" --arg config "$2" --arg host "$3" --argjson port "$4" \
    --arg id "$5" --arg user "$ENV_USER" --arg key "$SSH_KEY" --arg root "$PROJECT_ROOT" \
    '{schemaVersion: 1,
      connection: {type: "ssh", projectRoot: $root,
        target: {label: $label, configHost: $config, host: $host, port: $port,
                 username: $user, identityFile: $key, identitiesOnly: true}},
      userData: {resourceId: $id, host: $host, port: $port}}'
}
