#!/usr/bin/env bash
# Turn an Ubuntu 24.04 machine into a Fission workspace environment. Run as root;
# the Docker image and the Azure base image both use it, so the toolchain is
# defined once. Expects orca-git-ssh next to this file.
set -euo pipefail

ENV_USER=${1:?usage: provision.sh USER}
NODE_VERSION=24.24.0
CLAUDE_VERSION=2.1.346
CODEX_VERSION=0.177.4
ORCA_VERSION=1.4.304
REPO_URL=https://github.com/fission-systems/Fission
here=$(cd "$(dirname "$0")" && pwd)

case "$(uname -m)" in
  x86_64)
    node_arch=x64 orca_arch=x64 nextest_platform=linux
    orca_sha=575ae9ba9e9cd4e9099000146a9082e8e7e9bbe5f150f230b824f13571e7f68c ;;
  aarch64)
    node_arch=arm64 orca_arch=arm64 nextest_platform=linux-arm
    orca_sha=4721e0df4a32d0e59c3642f5fa60192753d20598269ef2e1b05f6d666f78150e ;;
  *) echo "provision: unsupported machine $(uname -m)" >&2; exit 1 ;;
esac

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
  openssh-server openssh-client git curl ca-certificates sudo \
  build-essential pkg-config libssl-dev file python3 jq ripgrep xz-utils unzip less

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Node (agent CLIs and Orca's SSH relay), checked against the release's sums.
node_tar="node-v$NODE_VERSION-linux-$node_arch.tar.xz"
curl -fsSL -o "$work/$node_tar" "https://nodejs.org/dist/v$NODE_VERSION/$node_tar"
curl -fsSL -o "$work/SHASUMS256.txt" "https://nodejs.org/dist/v$NODE_VERSION/SHASUMS256.txt"
(cd "$work" && grep " $node_tar\$" SHASUMS256.txt | sha256sum -c -)
tar -xJf "$work/$node_tar" -C /usr/local --strip-components=1 --no-same-owner
npm install -g "@anthropic-ai/claude-code@$CLAUDE_VERSION" "@openai/codex@$CODEX_VERSION"

# Headless Orca, for the `orca` CLI inside the environment (`orca vm env doctor`).
orca_tar="orca-server-linux-$orca_arch.tar.gz"
curl -fsSL -o "$work/$orca_tar" \
  "https://github.com/stablyai/orca/releases/download/v$ORCA_VERSION/$orca_tar"
echo "$orca_sha  $work/$orca_tar" | sha256sum -c -
mkdir -p /opt/orca-server
tar -xzf "$work/$orca_tar" -C /opt/orca-server --strip-components=1 --no-same-owner
ln -sf /opt/orca-server/bin/orca-ide /usr/local/bin/orca

id "$ENV_USER" >/dev/null 2>&1 || useradd --create-home --shell /bin/bash "$ENV_USER"
home=$(getent passwd "$ENV_USER" | cut -d: -f6)

# Git: fetch over HTTPS (public repo, no credential), push over SSH with the
# desktop's forwarded ssh-agent. Nothing secret is stored here.
install -m 0755 "$here/orca-git-ssh" /usr/local/bin/orca-git-ssh
git config --system core.sshCommand /usr/local/bin/orca-git-ssh
git config --system 'url.git@github.com:.pushInsteadOf' https://github.com/
# GitHub's published host keys (https://api.github.com/meta).
cat > /etc/ssh/ssh_known_hosts <<'KEYS'
github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl
github.com ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=
github.com ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCj7ndNxQowgcQnjshcLrqPEiiphnt+VTTvDP6mHBL9j1aNUkY4Ue1gvwnGLVlOhGeYrnZaMgRK6+PKCUXaDbC7qtbW8gIkhL7aGCsOr/C56SJMy/BCZfxd1nWzAOxSDPgVsmerOBYfNqltV9/hWCqBywINIR+5dIg6JTJ72pcEpEjcYgXkE2YEFXV1JHnsKgbLWNlhScqb2UmyRkQyytRLtL+38TGxkxCflmO+5Z8CSSNY7GidjMIZ7Q4zMjA2n1nGrlTDkzwDCsw+wqFPGQA179cnfGWOWRVruj16z6XyvxvjJwbz0wQZ75XK5tKSb7FNyeIEs4TT4jk+S4dhPeAUC5y+bDYirYgM4GC7uEnztnZyaVWQ7B381AK4Qdrwt51ZqExKbQpTUNn+EjqoTwvqNj4kqx5QUCI0ThS/YkOxJCXmPUWZbhjpCg56i+2aB6CmK2JGhn57K5mj0MNdBXA4/WnwH6XoPWJzK5Nyu2zB3nAZp+S5hpQs+p1vN1/wsjk=
KEYS

printf 'PasswordAuthentication no\nPermitRootLogin no\n' > /etc/ssh/sshd_config.d/10-orca.conf

# Rust, nextest and a warm clone, all owned by the workspace user.
su - "$ENV_USER" -c "
  set -euo pipefail
  curl -fsSL https://sh.rustup.rs | sh -s -- -y --no-modify-path --profile minimal -c clippy -c rustfmt
  curl -fsSL https://get.nexte.st/latest/$nextest_platform | tar -xzf - -C '$home/.cargo/bin'
  git clone $REPO_URL '$home/Fission'
  cd '$home/Fission'
  export PATH='$home/.cargo/bin':\$PATH
  sh scripts/install-resources.sh
  cargo fetch --locked
"

# /etc/environment is read for every SSH session, login shell or not.
cat > /etc/environment <<ENV
PATH="$home/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
ENV
