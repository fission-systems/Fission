#!/bin/sh
# Rebuild hoisted_switch_x86_64.elf and hoisted_switch_aarch64.elf from
# hoisted_switch.c, and refuted_switch_x86_64.elf from refuted_switch.s. Built
# with Homebrew LLVM (clang) and ld.lld. Nothing here is run; the decode tests
# read the code and the tables. refuted_switch keeps its symbols: the
# disassembly test finds `route` by them.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
LLVM=${LLVM:-/opt/homebrew/opt/llvm/bin}
LLD=${LLD:-/opt/homebrew/bin/ld.lld}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
CFLAGS="-O2 -ffreestanding -fno-builtin -fno-stack-protector -fno-asynchronous-unwind-tables -fno-unwind-tables"
"$LLVM/clang" $CFLAGS --target=x86_64-unknown-linux-gnu -fPIC -c "$here/hoisted_switch.c" -o "$tmp/x86_64.o"
"$LLD" -static -e _start -o "$here/hoisted_switch_x86_64.elf" "$tmp/x86_64.o"
"$LLVM/clang" $CFLAGS --target=aarch64-unknown-linux-gnu -c "$here/hoisted_switch.c" -o "$tmp/aarch64.o"
"$LLD" -static -e _start -o "$here/hoisted_switch_aarch64.elf" "$tmp/aarch64.o"
"$LLVM/llvm-strip" "$here/hoisted_switch_x86_64.elf" "$here/hoisted_switch_aarch64.elf"
"$LLVM/clang" --target=x86_64-unknown-linux-gnu -c "$here/refuted_switch.s" -o "$tmp/refuted.o"
"$LLD" -static -e _start -o "$here/refuted_switch_x86_64.elf" "$tmp/refuted.o"
