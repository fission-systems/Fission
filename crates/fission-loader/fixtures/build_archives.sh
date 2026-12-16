#!/bin/sh
# Rebuild the ar-archive fixtures from archive_member.c.
# Built with Homebrew LLVM 22.1.8 (clang, llvm-ar, llvm-lib, llvm-dlltool).
# The tests read member names and object formats, not byte offsets.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
LLVM=${LLVM:-/opt/homebrew/opt/llvm/bin}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp" # members are named as given; keep the names relative

build() { # target suffix
    "$LLVM/clang" --target="$1" -O1 ${COFF_REPRO:-} -c "$here/archive_member.c" -o "archive_member_first_$2.o"
    "$LLVM/clang" --target="$1" -O1 ${COFF_REPRO:-} -DSECOND_MEMBER -c "$here/archive_member.c" -o second.o
}

# GNU format, x86-64 ELF members; the first name is longer than 15
# characters, so it lives in the `//` long-name table.
build x86_64-unknown-linux-gnu elf
"$LLVM/llvm-ar" --format=gnu rcsD "$here/archive_gnu_elf.a" archive_member_first_elf.o second.o

# BSD/Darwin format, arm64 Mach-O members, names stored as `#1/<n>`.
build arm64-apple-macos11 macho
"$LLVM/llvm-ar" --format=darwin rcsD "$here/archive_bsd_macho.a" archive_member_first_macho.o second.o

# COFF (MSVC lib.exe) format, x86-64 COFF members, NUL-terminated long names.
# Without this the COFF header carries a build timestamp.
COFF_REPRO=-mno-incremental-linker-compatible
build x86_64-pc-windows-msvc coff
"$LLVM/llvm-lib" "/out:$here/archive_coff.lib" archive_member_first_coff.o second.o

# An import library: three COFF objects (import descriptor and terminators)
# and one short import object, all four named after the DLL.
printf 'LIBRARY fixture.dll\nEXPORTS\n  FixtureImportedFunction\n' > fixture.def
"$LLVM/llvm-dlltool" -m i386:x86-64 -d fixture.def -l "$here/archive_import.lib"
