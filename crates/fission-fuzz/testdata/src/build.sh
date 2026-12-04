#!/bin/sh
# Rebuild the fission-fuzz fixtures from source. Output goes one directory up.
#
# planted_x64.elf: any x86-64 C compiler that takes these flags (the
# checked-in binary was built with the gcc named in its .comment section).
# planted_x86_32.elf: the same compiler with -m32 (gcc needs no 32-bit libc
# for this: nothing is linked but the object itself).
# planted_aarch64.elf: clang with ld.lld, cross-compiling freestanding; no
# AArch64 sysroot or libc is needed.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
flags="-O1 -static -nostdlib -fno-pie -no-pie -fno-stack-protector \
    -fno-asynchronous-unwind-tables -Wl,--build-id=none"
cc=${CC:-cc}
# shellcheck disable=SC2086
$cc $flags -o "$here/../planted_x64.elf" "$here/planted.c"
# shellcheck disable=SC2086
$cc -m32 $flags -o "$here/../planted_x86_32.elf" "$here/planted.c"
clang=${CLANG:-clang}
# shellcheck disable=SC2086
$clang --target=aarch64-linux-gnu -fuse-ld=lld -Wno-unused-command-line-argument $flags \
    -o "$here/../planted_aarch64.elf" "$here/planted.c"
