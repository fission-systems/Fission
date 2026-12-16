#!/bin/sh
# Install the Fission resources that are not compiled into fission_cli into
# the per-user bundle, as pinned in resources.lock. ADR 0022.
#
#   scripts/install-resources.sh [--dest DIR] [--archive FILE] [--force] [NAME...]
#
#   --dest DIR      bundle root to install into (default: the per-user one
#                   fission_cli searches: macOS ~/Library/Application Support/
#                   fission/resources, else ${XDG_DATA_HOME:-~/.local/share}/
#                   fission/resources)
#   --archive FILE  use an already downloaded archive (still hash-checked);
#                   only with a single NAME
#   --force         reinstall even if the pinned version is already there
#   NAME            resources to install (default: every lock line not marked
#                   optional; name an optional resource, e.g. fid, to install it)
#
# FISSION_RESOURCES_CACHE=DIR keeps downloaded archives there and reuses one
# whose hash still matches the lock (CI caches that directory).
#
# Every archive is checked against the SHA-256 pinned in the lock before
# anything is unpacked, and every pack against the archive's own SHA256SUMS
# before it replaces what is installed. Nothing is executed from the archive.
set -eu

die() { echo "install-resources: $*" >&2; exit 1; }

here=$(cd "$(dirname "$0")" && pwd)
lock=${FISSION_RESOURCES_LOCK:-}
if [ -z "$lock" ]; then
  for candidate in "$here/../resources.lock" "$here/../share/fission/resources.lock"; do
    if [ -f "$candidate" ]; then lock=$candidate; break; fi
  done
fi
[ -n "$lock" ] && [ -f "$lock" ] || die "resources.lock not found (set FISSION_RESOURCES_LOCK)"

dest="" archive="" force=0 names=""
while [ $# -gt 0 ]; do
  case "$1" in
    --dest) [ $# -ge 2 ] || die "--dest needs a directory"; dest=$2; shift 2 ;;
    --archive) [ $# -ge 2 ] || die "--archive needs a file"; archive=$2; shift 2 ;;
    --force) force=1; shift ;;
    -h|--help) sed -n '2,23p' "$0"; exit 0 ;;
    -*) die "unknown option $1" ;;
    *) names="$names $1"; shift ;;
  esac
done

if [ -z "$dest" ]; then
  case "$(uname -s)" in
    Darwin) dest="$HOME/Library/Application Support/fission/resources" ;;
    *) dest="${XDG_DATA_HOME:-$HOME/.local/share}/fission/resources" ;;
  esac
fi

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | cut -d' ' -f1
  else die "need sha256sum or shasum"; fi
}

fetch() {
  if command -v curl >/dev/null 2>&1; then curl -fsSL --retry 3 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then wget -q -O "$2" "$1"
  else die "need curl or wget"; fi
}

lines=$(grep -v '^[[:space:]]*#' "$lock" | grep -v '^[[:space:]]*$' || true)
[ -n "$lines" ] || die "$lock lists nothing"
# A fifth field "optional" keeps a resource out of the default install.
optional=""
known=""
while read -r name version sha url policy extra; do
  [ -n "$url" ] && [ -z "$extra" ] || die "malformed line in $lock: $name $version $sha $url $policy $extra"
  case "$policy" in
    "") ;;
    optional) optional="$optional $name" ;;
    *) die "$name: unknown policy '$policy' in $lock (expected optional or nothing)" ;;
  esac
  known="$known $name"
done <<EOF_LOCK
$lines
EOF_LOCK
for wanted in $names; do
  case " $known " in *" $wanted "*) ;; *) die "$wanted is not listed in $lock" ;; esac
done
if [ -n "$archive" ] && [ "$(echo $names | wc -w | tr -d ' ')" != 1 ]; then
  die "--archive installs exactly one NAME"
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/fission-resources.XXXXXX")
trap 'rm -rf "$work"' EXIT INT TERM

echo "$lines" | while read -r name version sha url policy; do
  if [ -n "$names" ]; then
    case " $names " in *" $name "*) ;; *) continue ;; esac
  elif [ "$policy" = optional ]; then
    continue
  fi
  case "$sha" in *[!0-9a-f]*|"") die "$name: bad sha256 in $lock" ;; esac
  [ ${#sha} -eq 64 ] || die "$name: bad sha256 in $lock"
  marker="$dest/.installed-$name"
  if [ "$force" -eq 0 ] && [ -f "$marker" ] && [ "$(cat "$marker")" = "$version $sha" ]; then
    echo "$name $version already installed in $dest"
    continue
  fi

  file="$work/$name.tar.gz"
  cached="${FISSION_RESOURCES_CACHE:+$FISSION_RESOURCES_CACHE/$name-$version.tar.gz}"
  if [ -n "$archive" ]; then
    cp "$archive" "$file"
  elif [ -n "$cached" ] && [ -f "$cached" ] && [ "$(sha256_of "$cached")" = "$sha" ]; then
    echo "using cached $name $version"
    cp "$cached" "$file"
  else
    echo "downloading $name $version"
    fetch "$url" "$file"
  fi
  got=$(sha256_of "$file")
  [ "$got" = "$sha" ] || die "$name: archive sha256 $got, lock pins $sha; not installing"
  if [ -n "$cached" ] && [ ! -f "$cached" ]; then
    mkdir -p "$FISSION_RESOURCES_CACHE" && cp "$file" "$cached"
  fi

  unpack="$work/$name"
  mkdir -p "$unpack"
  # Only a signatures/ tree and the archive's own sums and notice belong in it.
  for member in $(tar -tzf "$file"); do
    case "$member" in
      signatures/*|SHA256SUMS.*|NOTICE) ;;
      *) die "$name: unexpected member $member in archive" ;;
    esac
    case "$member" in *..*) die "$name: unsafe path $member in archive" ;; esac
  done
  tar -xzf "$file" -C "$unpack"
  for sums in "$unpack"/SHA256SUMS.*; do
    [ -f "$sums" ] || continue
    kind=${sums##*.}
    (cd "$unpack/signatures/$kind" && while read -r want packfile; do
      [ "$(sha256_of "$packfile")" = "$want" ] || die "$name: $packfile does not match SHA256SUMS.$kind"
    done < "$sums")
  done

  mkdir -p "$dest/signatures"
  for kind_dir in "$unpack"/signatures/*; do
    kind=$(basename "$kind_dir")
    target="$dest/signatures/$kind"
    rm -rf "$target.new"
    mv "$kind_dir" "$target.new"
    rm -rf "$target.old"
    [ -e "$target" ] && mv "$target" "$target.old"
    mv "$target.new" "$target"
    rm -rf "$target.old"
  done
  [ -f "$unpack/NOTICE" ] && cp "$unpack/NOTICE" "$dest/NOTICE.$name"
  echo "$version $sha" > "$marker"
  echo "installed $name $version into $dest"
done

if [ -z "$names" ] && [ -n "$optional" ]; then
  for name in $optional; do
    echo "optional: $name is not installed by default; install it with: $(basename "$0") $name"
  done
fi
