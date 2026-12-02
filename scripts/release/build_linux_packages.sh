#!/usr/bin/env bash
# Repackage a Linux release archive as a .deb and an .rpm.
#
#   build_linux_packages.sh <tag> <dist/fission-<target>.tar.gz> <out_dir> [deb|rpm ...]
#
# Both packages install the archive's prefix layout under /usr, which the
# binary resolves with no configuration (`exe_parent/../share/fission`, see
# crates/fission-core/src/core/resource_roots.rs):
#
#   /usr/bin/fission_cli
#   /usr/share/fission/{sleigh-specs,signatures,ghidra-data,fission-resources.json}
#   /usr/share/doc/fission-cli/{README.md,NOTICE,copyright}   (.deb)
#   /usr/share/licenses/fission-cli/LICENSE, %doc README NOTICE  (.rpm)
#
# Nothing is rebuilt: the bytes are the archive's, so the packages carry the
# same binary the archive smoke and the release identity checks verified.
#
# Asset names carry no version, like the archives, so
# `releases/latest/download/fission-cli_amd64.deb` always resolves:
#
#   fission-cli_amd64.deb  fission-cli_arm64.deb
#   fission-cli.x86_64.rpm fission-cli.aarch64.rpm
#
# The .deb's Depends is derived from the binary's DT_NEEDED entries; a
# library this script has no package for is an error rather than an
# undeclared dependency. The .rpm's requirements come from rpmbuild's own ELF
# scan (AutoReq), which includes the glibc symbol versions.
#
# Needs dpkg-deb, readelf and rpmbuild (Ubuntu: `apt-get install rpm`).

set -euo pipefail

die() {
  echo "build_linux_packages.sh: $*" >&2
  exit 1
}

[ $# -ge 3 ] || die "usage: build_linux_packages.sh <tag> <archive> <out_dir> [deb|rpm ...]"
tag=$1
archive=$2
out=$3
shift 3
kinds=("$@")
[ ${#kinds[@]} -gt 0 ] || kinds=(deb rpm)

[ -f "$archive" ] || die "archive not found: $archive"
mkdir -p "$out"
out=$(cd "$out" && pwd)
archive=$(cd "$(dirname "$archive")" && pwd)/$(basename "$archive")

name=$(basename "$archive" .tar.gz)
target=${name#fission-}
case "$target" in
  x86_64-unknown-linux-gnu) deb_arch=amd64 rpm_arch=x86_64 ;;
  aarch64-unknown-linux-gnu) deb_arch=arm64 rpm_arch=aarch64 ;;
  *) die "no Linux package for target $target" ;;
esac

# v1.2.3 -> 1.2.3; v1.2.3-rc.1 -> 1.2.3~rc.1, which both dpkg and rpm sort
# before 1.2.3. The dry run's v0.0.0-dryrun becomes 0.0.0~dryrun.
version=${tag#v}
version=${version//-/\~}
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(~[0-9A-Za-z.]+)?$ ]] || die "not a release version: $tag"

summary="Agent-first binary analysis and decompilation CLI"
homepage="https://github.com/fission-systems/Fission"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tar -C "$work" -xzf "$archive"
src="$work/$name"
[ -x "$src/bin/fission_cli" ] || die "$archive has no bin/fission_cli"
for d in sleigh-specs signatures ghidra-data; do
  [ -d "$src/share/fission/$d" ] || die "$archive has no share/fission/$d"
done

sha256_line() {
  (cd "$1" && sha256sum "$2" > "$2.sha256")
  cat "$1/$2.sha256"
}

deb_depends() {
  local lib deps=()
  while read -r lib; do
    case "$lib" in
      # The glibc floor is the Ubuntu 22.04 build host's (cd.yml).
      libc.so.6 | libm.so.6 | libpthread.so.0 | libdl.so.2 | librt.so.1 | ld-linux-*.so.*)
        deps+=("libc6 (>= 2.35)")
        ;;
      libgcc_s.so.1) deps+=("libgcc-s1") ;;
      *) die "fission_cli needs $lib and this script has no Debian package for it" ;;
    esac
  done < <(readelf -d "$src/bin/fission_cli" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')
  printf '%s\n' "${deps[@]}" | awk '!seen[$0]++' | paste -sd, - | sed 's/,/, /g'
}

build_deb() {
  local root="$work/deb"
  rm -rf "$root"
  install -d "$root/DEBIAN" "$root/usr/bin" "$root/usr/share/fission" "$root/usr/share/doc/fission-cli"
  install -m 0755 "$src/bin/fission_cli" "$root/usr/bin/fission_cli"
  cp -R "$src/share/fission/." "$root/usr/share/fission/"
  install -m 0644 "$src/README.md" "$src/NOTICE" "$root/usr/share/doc/fission-cli/"
  {
    echo "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/"
    echo "Upstream-Name: Fission"
    echo "Source: $homepage"
    echo
    echo "Files: *"
    echo "License: Apache-2.0"
    echo
    echo "License: Apache-2.0"
    sed 's/^$/./; s/^/ /' "$src/LICENSE"
  } > "$root/usr/share/doc/fission-cli/copyright"
  find "$root/usr" -type d -exec chmod 0755 {} +
  find "$root/usr/share" -type f -exec chmod 0644 {} +

  local size
  size=$(du -sk "$root/usr" | cut -f1)
  cat > "$root/DEBIAN/control" <<EOF
Package: fission-cli
Version: $version
Architecture: $deb_arch
Maintainer: Fission Systems <noreply@github.com>
Installed-Size: $size
Depends: $(deb_depends)
Section: devel
Priority: optional
Homepage: $homepage
Description: $summary
 Fission lifts machine code with Ghidra's SLEIGH specifications and
 decompiles it to C-like pseudocode from the command line, with a JSON
 contract for agents. Installs fission_cli and its processor
 specifications and signatures under /usr/share/fission.
EOF
  local file="fission-cli_${deb_arch}.deb"
  # xz, not the zstd Ubuntu's dpkg-deb defaults to: Debian's dpkg read zstd
  # members only from 1.21.18 on.
  dpkg-deb -Zxz --root-owner-group --build "$root" "$out/$file" >/dev/null
  dpkg-deb --info "$out/$file" | sed -n '/Package:/,$p'
  sha256_line "$out" "$file"
}

build_rpm() {
  local top="$work/rpm"
  rm -rf "$top"
  mkdir -p "$top"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}
  local spec="$top/SPECS/fission-cli.spec"
  # rpm's Version may not contain '-'; the '~' from above sorts as a
  # pre-release the same way it does for dpkg.
  cat > "$spec" <<EOF
Name:           fission-cli
Version:        $version
Release:        1
Summary:        $summary
License:        Apache-2.0
URL:            $homepage
ExclusiveArch:  $rpm_arch

# The binary is the release archive's, already stripped by the release
# profile; no debuginfo split, no rebuild, no build-id links that would
# collide with another package's.
%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none

%description
Fission lifts machine code with Ghidra's SLEIGH specifications and
decompiles it to C-like pseudocode from the command line, with a JSON
contract for agents. Installs fission_cli and its processor
specifications and signatures under /usr/share/fission.

%install
install -d %{buildroot}%{_bindir} %{buildroot}%{_datadir}/fission
install -m 0755 $src/bin/fission_cli %{buildroot}%{_bindir}/fission_cli
cp -R $src/share/fission/. %{buildroot}%{_datadir}/fission/
cp $src/LICENSE $src/README.md $src/NOTICE .

%files
%license LICENSE
%doc README.md NOTICE
%{_bindir}/fission_cli
%{_datadir}/fission
EOF
  rpmbuild --quiet -bb --target "$rpm_arch" \
    --define "_topdir $top" \
    "$spec"
  local built file="fission-cli.${rpm_arch}.rpm"
  built=$(find "$top/RPMS" -name '*.rpm' | head -1)
  [ -n "$built" ] || die "rpmbuild produced no package"
  cp "$built" "$out/$file"
  rpm -qip "$out/$file"
  rpm -qp --requires "$out/$file"
  sha256_line "$out" "$file"
}

for kind in "${kinds[@]}"; do
  case "$kind" in
    deb) build_deb ;;
    rpm) build_rpm ;;
    *) die "unknown package kind: $kind" ;;
  esac
done
