#!/usr/bin/env bash
# Stage a container build context from the Linux release archives.
#
#   container_context.sh <dist_dir> <context_dir> [amd64|arm64 ...]
#
# Writes <context_dir>/<arch>/{bin/fission_cli,share/doc/fission-cli/...}:
# the binary, which carries its resources (ADR 0022), and its paperwork. The
# Dockerfile copies it to /usr/local. The FID installer and its lock stay out:
# an image that wants FID databases mounts them (--signature-path).
# Default: both architectures.

set -euo pipefail

die() {
  echo "container_context.sh: $*" >&2
  exit 1
}

[ $# -ge 2 ] || die "usage: container_context.sh <dist_dir> <context_dir> [amd64|arm64 ...]"
dist=$1
ctx=$2
shift 2
arches=("$@")
[ ${#arches[@]} -gt 0 ] || arches=(amd64 arm64)

for arch in "${arches[@]}"; do
  case "$arch" in
    amd64) target=x86_64-unknown-linux-gnu ;;
    arm64) target=aarch64-unknown-linux-gnu ;;
    *) die "no Linux archive for $arch" ;;
  esac
  archive="$dist/fission-$target.tar.gz"
  [ -f "$archive" ] || die "$archive not found"
  rm -rf "${ctx:?}/$arch"
  mkdir -p "$ctx/$arch"
  tar -C "$ctx/$arch" --strip-components=1 -xzf "$archive"
  mkdir -p "$ctx/$arch/share/doc/fission-cli"
  mv "$ctx/$arch/LICENSE" "$ctx/$arch/NOTICE" "$ctx/$arch/README.md" "$ctx/$arch/THIRD_PARTY.md" \
    "$ctx/$arch/share/doc/fission-cli/"
  rm -f "$ctx/$arch/resources.lock" "$ctx/$arch/bin/fission-install-resources"
  [ -x "$ctx/$arch/bin/fission_cli" ] || die "$archive has no bin/fission_cli"
  [ ! -e "$ctx/$arch/share/fission" ] || die "$archive still ships share/fission"
  # Readable by the image's unprivileged user whatever the runner's umask.
  chmod -R a+rX "$ctx/$arch"
done
ls "$ctx"
