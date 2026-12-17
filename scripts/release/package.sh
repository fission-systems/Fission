#!/usr/bin/env bash
# Package a built fission_cli into the release archive.
#
#   package.sh binary <target> <path/to/fission_cli[.exe]> <out_dir>
#
# fission_cli carries every resource its default pipeline reads (SLEIGH spec
# source, Ghidra data, patterns, typeinfo, ordinals, DIE; ADR 0022), so the
# archive is the binary and its paperwork:
#
#   fission-<target>/
#     bin/fission_cli[.exe]
#     bin/fission-install-resources[.ps1]   installs the resources resources.lock pins
#                                            (optional ones, such as fid, only when named)
#     resources.lock                         pins the archives the installer fetches
#     LICENSE NOTICE README.md THIRD_PARTY.md
#
# `fission_cli resources notices` prints the licences and notices of the
# third-party data compiled into the binary; NOTICE says so.
#
# There is no share/fission and no separate resource bundle any more: a
# bin/fission_cli copied anywhere runs on its own
# (scripts/release/smoke_single_binary.sh proves it in CI).
#
# Run from the repository root. Writes <name>.<ext> and <name>.<ext>.sha256.

set -euo pipefail

# macOS tar would otherwise add AppleDouble `._*` entries for extended attributes.
export COPYFILE_DISABLE=1

die() {
  echo "package.sh: $*" >&2
  exit 1
}

sha256_line() {
  # "<hash>  <file>", the format `shasum -c` / `sha256sum -c` read.
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1"
  else
    shasum -a 256 "$1"
  fi
}

write_checksum() {
  local dir=$1 file=$2
  (cd "$dir" && sha256_line "$file" > "$file.sha256")
  cat "$dir/$file.sha256"
}

package_binary() {
  local target=$1 binary=$2 out=$3
  [ -f "$binary" ] || die "binary not found: $binary"
  [ -f resources.lock ] || die "run from the repository root (no resources.lock here)"
  mkdir -p "$out"
  out=$(cd "$out" && pwd)

  local name="fission-$target"
  local stage
  stage=$(mktemp -d)
  local root="$stage/$name"
  mkdir -p "$root/bin"
  cp "$binary" "$root/bin/"
  chmod +x "$root/bin/$(basename "$binary")"
  cp LICENSE NOTICE README.md THIRD_PARTY.md "$root/"
  # FID is not compiled in (ADR 0022): the optional installer fetches the
  # archive resources.lock pins. It finds the lock at ../resources.lock.
  cp resources.lock "$root/resources.lock"
  case "$target" in
    *windows*) cp scripts/install-resources.ps1 "$root/bin/fission-install-resources.ps1" ;;
    *) cp scripts/install-resources.sh "$root/bin/fission-install-resources"
       chmod +x "$root/bin/fission-install-resources" ;;
  esac

  local archive
  case "$target" in
    *windows*)
      archive="$name.zip"
      rm -f "$out/$archive"
      if command -v 7z >/dev/null 2>&1; then
        (cd "$stage" && 7z a -tzip -bd "$out/$archive" "$name" >/dev/null)
      else
        (cd "$stage" && zip -qr "$out/$archive" "$name")
      fi
      ;;
    *)
      archive="$name.tar.gz"
      tar -C "$stage" -czf "$out/$archive" "$name"
      ;;
  esac
  rm -rf "$stage"
  write_checksum "$out" "$archive"
}

case "${1:-}" in
  binary)
    [ $# -eq 4 ] || die "usage: package.sh binary <target> <binary> <out_dir>"
    package_binary "$2" "$3" "$4"
    ;;
  resources)
    die "there is no resource bundle any more: fission_cli carries its resources (ADR 0022)"
    ;;
  *)
    die "usage: package.sh binary <target> <binary> <out_dir>"
    ;;
esac
