#!/bin/sh
# Rebuild the FID build fixtures: fid_library.a (two x86-64 ELF members) and
# fid_program_stripped.elf, a freestanding static program linked against it.
# Built with Homebrew LLVM 22.1.8 (clang, llvm-ar, llvm-strip) and ld.lld.
# Nothing here is run; the test only hashes the code.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
LLVM=${LLVM:-/opt/homebrew/opt/llvm/bin}
LLD=${LLD:-/opt/homebrew/bin/ld.lld}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
CFLAGS="--target=x86_64-unknown-linux-gnu -O1 -ffreestanding -fno-builtin -fno-stack-protector -fno-pic -fno-asynchronous-unwind-tables"
"$LLVM/clang" $CFLAGS -c "$here/fid_library.c" -o fid_hash.o
"$LLVM/clang" $CFLAGS -DSECOND_MEMBER -c "$here/fid_library.c" -o fid_string.o
rm -f "$here/fid_library.a"
"$LLVM/llvm-ar" --format=gnu rcsD "$here/fid_library.a" fid_hash.o fid_string.o
"$LLVM/clang" $CFLAGS -c "$here/fid_program.c" -o fid_program.o
"$LLD" -static -e _start -o fid_program.elf fid_program.o "$here/fid_library.a"
"$LLVM/llvm-strip" -o "$here/fid_program_stripped.elf" fid_program.elf
