#!/usr/bin/env bash
# Build, install and smoke the AUR `fission-cli-bin` package inside an Arch
# Linux container, the way an AUR user's `makepkg -si` does.
#
#   docker run --rm -v "$PWD:/src:ro" -v "$PWD/dist:/dist" archlinux:base-devel \
#     bash /src/scripts/release/smoke_aur_in_container.sh
#
# Expects in /dist:
#   fission-cli-bin.PKGBUILD   the published PKGBUILD (release URLs)
#   PKGBUILD.local             the same PKGBUILD with file:///dist sources
#   fission-x86_64-unknown-linux-gnu.tar.gz
# Writes /dist/fission-cli-bin.SRCINFO from the published PKGBUILD with
# `makepkg --printsrcinfo` (which reads, never downloads).

set -euo pipefail

useradd -m builder
install -d -o builder /build/published /build/local
install -o builder -m 0644 /dist/fission-cli-bin.PKGBUILD /build/published/PKGBUILD
install -o builder -m 0644 /dist/PKGBUILD.local /build/local/PKGBUILD

su builder -c 'cd /build/published && makepkg --printsrcinfo' > /dist/fission-cli-bin.SRCINFO
cat /dist/fission-cli-bin.SRCINFO

# makepkg refuses to run as root; the local PKGBUILD downloads from file://.
su builder -c 'cd /build/local && makepkg --noconfirm --nodeps'
pkg=$(find /build/local -name 'fission-cli-bin-*.pkg.tar.*' ! -name '*-debug-*' | head -1)
[ -n "$pkg" ] || { echo "smoke_aur: makepkg produced no package" >&2; exit 1; }
pacman -U --noconfirm "$pkg"
pacman -Qi fission-cli-bin

bash /src/scripts/release/smoke_installed.sh /usr/bin/fission_cli \
  /src/crates/fission-sleigh/testdata/a64_csel_select.so /usr/share/fission

pacman -R --noconfirm fission-cli-bin
[ ! -e /usr/share/fission ] || { echo "smoke_aur: /usr/share/fission left behind" >&2; exit 1; }
echo "smoke_aur: ok"
