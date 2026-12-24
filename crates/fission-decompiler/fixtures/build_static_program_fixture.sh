#!/bin/sh
# Rebuild static_program_stripped.elf, a freestanding static x86-64 program
# that carries no symbols. Built with Homebrew LLVM 22.1.8 (clang, llvm-ar,
# llvm-strip) and ld.lld. Nothing here is run; tests only read the code.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
LLVM=${LLVM:-/opt/homebrew/opt/llvm/bin}
LLD=${LLD:-/opt/homebrew/bin/ld.lld}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
CFLAGS="--target=x86_64-unknown-linux-gnu -O1 -ffreestanding -fno-builtin -fno-stack-protector -fno-pic -fno-asynchronous-unwind-tables"
"$LLVM/clang" $CFLAGS -c "$here/static_program_lib.c" -o first.o
"$LLVM/clang" $CFLAGS -DSECOND_MEMBER -c "$here/static_program_lib.c" -o second.o
"$LLVM/llvm-ar" --format=gnu rcsD library.a first.o second.o
"$LLVM/clang" $CFLAGS -c "$here/static_program.c" -o program.o
"$LLD" -static -e _start -o program.elf program.o library.a
"$LLVM/llvm-strip" -o "$here/static_program_stripped.elf" program.elf
