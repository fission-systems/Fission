#!/bin/sh
# Rebuild the fission-fuzz fixtures from source. Output goes one directory up.
# Any x86-64 C compiler that takes these flags works; the checked-in binary
# was built with the compiler named in its .comment section.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
cc=${CC:-cc}
$cc -O1 -static -nostdlib -fno-pie -no-pie -fno-stack-protector \
    -fno-asynchronous-unwind-tables -Wl,--build-id=none \
    -o "$here/../planted_x64.elf" "$here/planted.c"
