#!/usr/bin/env bash
# Rebuild the UPX fixtures from upx_sample.c (written for this repository).
#
# Toolchains: zig (Linux ELF cross-compile), mingw-w64 (PE), upx 5.x.
# ELF fixtures were produced with zig 0.15.2 and UPX 5.3.1. PE fixtures were
# produced with mingw-w64 GCC 13.2.0 and UPX 4.2.2. Different toolchains
# produce different bytes; tests only depend on each packed file unpacking to
# its own original.
#
# Nothing here runs the built or packed binaries.
set -euo pipefail
cd "$(dirname "$0")"

zig cc -target x86_64-linux-musl -static -O1 -s -o elf64_static upx_sample.c
zig cc -target x86-linux-musl -static -O1 -s -o elf32_static upx_sample.c
x86_64-w64-mingw32-gcc -O1 -s -o pe64.exe upx_sample.c
i686-w64-mingw32-gcc -O1 -s -o pe32.exe upx_sample.c

for original in elf64_static elf32_static pe64.exe pe32.exe; do
  for method in nrv2b nrv2d nrv2e lzma; do
    case "$original" in
      *.exe) out="${original%.exe}.${method}.upx.exe" ;;
      *) out="${original}.${method}.upx" ;;
    esac
    rm -f "$out"
    upx -q "--${method}" -o "$out" "$original" >/dev/null
  done
done

# LZMA decoder test vectors (needs a Python with the stdlib `lzma` module).
python3 gen_lzma_vectors.py ../../../src/loader/packers/upx/lzma_vectors.rs
