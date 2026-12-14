#!/bin/sh
# Builds the demo samples as x86-64 Linux ELFs, the same way the README's
# quick start builds hello.c. zig cc is used because it cross-compiles from
# any host; another x86-64 Linux C compiler works too (addresses will differ).
#
#   inventory  the README demo; only decompiled, never run
#   crackme    the agent demo; committed, so the video's addresses reproduce
#              (rebuilding it with another zig version may change them)
set -eu
cd "$(dirname "$0")"
zig cc -target x86_64-linux-gnu -O1 -fno-inline -o inventory inventory.c
zig cc -target x86_64-linux-gnu -O1 -fno-inline -o crackme crackme.c
