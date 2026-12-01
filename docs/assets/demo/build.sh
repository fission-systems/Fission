#!/bin/sh
# Builds the demo sample as an x86-64 Linux ELF, the same way the README's
# quick start builds hello.c. zig cc is used because it cross-compiles from
# any host; another x86-64 Linux C compiler works too (addresses will differ).
# The binary is only decompiled, never run.
set -eu
cd "$(dirname "$0")"
zig cc -target x86_64-linux-gnu -O1 -fno-inline -o inventory inventory.c
