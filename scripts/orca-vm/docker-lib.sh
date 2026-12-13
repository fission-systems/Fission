# shellcheck shell=bash
# shellcheck disable=SC2034 # variables are read by the sourcing scripts
# shellcheck source=scripts/orca-vm/common.sh
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

BASE_IMAGE=orca-fission-base
AUTH_IMAGE=orca-fission-auth
need docker

docker info >/dev/null 2>&1 || die "Docker is not running (start OrbStack: orbctl start)"

# Publish the container's SSH endpoint: trust its host key, sync, print JSON.
publish_container() {  # NAME
  local name=$1 port hostkey
  port=$(docker port "$name" 22/tcp | head -1 | sed 's/.*://')
  [ -n "$port" ] || die "$name publishes no SSH port"
  for _ in $(seq 1 30); do
    hostkey=$(docker exec "$name" cat /etc/ssh/ssh_host_ed25519_key.pub 2>/dev/null | cut -d' ' -f1,2 || true)
    [ -n "$hostkey" ] && break
    sleep 1
  done
  [ -n "$hostkey" ] || die "$name has no host key; see: docker logs $name"
  trust_host 127.0.0.1 "$port" "$hostkey"
  wait_for_ssh 127.0.0.1 "$port"
  PUBLISHED_PORT=$port
}
