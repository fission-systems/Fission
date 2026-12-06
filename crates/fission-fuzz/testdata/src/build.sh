#!/bin/sh
# Rebuild the fission-fuzz fixtures from source. Output goes one directory up.
#
# planted_x64.elf: any x86-64 C compiler that takes these flags (the
# checked-in binary was built with the gcc named in its .comment section).
# planted_x86_32.elf: the same compiler with -m32 (gcc needs no 32-bit libc
# for this: nothing is linked but the object itself).
# planted_aarch64.elf: clang with ld.lld, cross-compiling freestanding; no
# AArch64 sysroot or libc is needed.
# planted_x64.exe and planted_x86_32.exe: clang and lld-link for
# {x86_64,i686}-pc-windows-msvc, no CRT; the kernel32 import libraries come
# from kernel32.def and kernel32_x86.def via llvm-dlltool, so no Windows SDK
# is needed. /brepro and /dynamicbase:no make the images reproducible and
# keep them at their preferred base.
# gated_x64.elf and gated_aarch64.elf: gated.c, the same way as the
# planted_*.elf of their ISA.
# hle_miss_x64.elf: hle_miss.S, a PIE linked against a stub library
# (unmodelled_stub.c, built here and not kept) for its one import.
# planted_file_x64.exe: planted.c like planted_x64.exe, but reading its input
# from the file `input.bin` (CreateFileA) instead of standard input.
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
# shellcheck disable=SC2086
$cc $flags -o "$here/../gated_x64.elf" "$here/gated.c"
# shellcheck disable=SC2086
$clang --target=aarch64-linux-gnu -fuse-ld=lld -Wno-unused-command-line-argument $flags \
    -o "$here/../gated_aarch64.elf" "$here/gated.c"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
$cc -shared -nostdlib -fPIC -Wl,-soname,libunmodelled.so -Wl,--build-id=none \
    -o "$tmp/libunmodelled.so" "$here/unmodelled_stub.c"
$cc -nostdlib -nostartfiles -pie -fPIE -Wl,-e,_start -Wl,--build-id=none -Wl,-z,now \
    -o "$here/../hle_miss_x64.elf" "$here/hle_miss.S" "$tmp/libunmodelled.so"
${DLLTOOL:-llvm-dlltool} -m i386:x86-64 -d "$here/kernel32.def" -l "$tmp/kernel32.lib"
$clang --target=x86_64-pc-windows-msvc -O1 -fno-stack-protector \
    -fno-asynchronous-unwind-tables -c -o "$tmp/planted.obj" "$here/planted.c"
${LLD_LINK:-lld-link} /nodefaultlib /entry:_start /subsystem:console /dynamicbase:no \
    /brepro /out:"$here/../planted_x64.exe" "$tmp/planted.obj" "$tmp/kernel32.lib"
$clang --target=x86_64-pc-windows-msvc -O1 -fno-stack-protector \
    -fno-asynchronous-unwind-tables -DFISSION_FUZZ_INPUT_FILE='"input.bin"' \
    -c -o "$tmp/planted_file.obj" "$here/planted.c"
${LLD_LINK:-lld-link} /nodefaultlib /entry:_start /subsystem:console /dynamicbase:no \
    /brepro /out:"$here/../planted_file_x64.exe" "$tmp/planted_file.obj" "$tmp/kernel32.lib"
${DLLTOOL:-llvm-dlltool} -m i386 -k -d "$here/kernel32_x86.def" -l "$tmp/kernel32_x86.lib"
$clang --target=i686-pc-windows-msvc -O1 -fno-stack-protector \
    -fno-asynchronous-unwind-tables -c -o "$tmp/planted_x86.obj" "$here/planted.c"
${LLD_LINK:-lld-link} /nodefaultlib /entry:_start /subsystem:console /dynamicbase:no \
    /brepro /safeseh:no /out:"$here/../planted_x86_32.exe" "$tmp/planted_x86.obj" \
    "$tmp/kernel32_x86.lib"
