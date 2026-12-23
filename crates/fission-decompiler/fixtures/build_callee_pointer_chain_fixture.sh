#!/bin/sh
# Rebuild callee_pointer_chain_x86_64.elf from callee_pointer_chain.c, stripped
# like every binary the decompiler is measured on. Nothing here is run; the
# decompiler only reads the code. The test names the three functions by
# address, so a rebuild with another compiler needs the addresses updated.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
CC=${CC:-gcc}
"$CC" -O0 -ffreestanding -fno-builtin -fno-stack-protector -fno-asynchronous-unwind-tables \
    -fno-unwind-tables -fno-pie -no-pie -static -nostdlib -Wl,-e,_start \
    -o "$here/callee_pointer_chain_x86_64.elf" "$here/callee_pointer_chain.c"
strip "$here/callee_pointer_chain_x86_64.elf"
