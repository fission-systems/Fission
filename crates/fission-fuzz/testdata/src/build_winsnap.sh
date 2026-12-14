#!/bin/sh
# Rebuild the Windows snapshot harness's fixture from winsnap_fixture.c.
#
# winsnap_fixture.dll: a freestanding 32-bit Windows DLL (mingw-w64, no CRT,
# kernel32 imports only).
# winsnap_fixture.snap: that DLL laid out as the snapshot the harness restores
# (examples/mksnap.rs); the entry RVA is `parse`'s, from `objdump -d`.
# Neither is ever run on a host: the DLL is mapped into Fission's emulator.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../../.." && pwd)
mingw=${MINGW:-i686-w64-mingw32-gcc}
$mingw -O1 -ffreestanding -fno-builtin -nostdlib -nostartfiles -shared \
    -fno-asynchronous-unwind-tables -fno-stack-protector \
    -Wl,--image-base=0x1c000000 -Wl,--disable-dynamicbase -Wl,--no-insert-timestamp \
    -Wl,--entry=_DllMain@12 -o "$here/../winsnap_fixture.dll" "$here/winsnap_fixture.c" -lkernel32
(cd "$root" && cargo run -q -p fission-fuzz --example mksnap -- \
    "$here/../winsnap_fixture.dll" "$here/../winsnap_fixture.snap" 0x102a)
