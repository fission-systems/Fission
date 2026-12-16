#!/bin/sh
# Rebuild the 32-bit PE fixtures of the Windows snapshot harness
# (src/winsnap.rs, src/winpe.rs) from the sources next to this script. Output
# goes one directory up. Needs an i686 MinGW-w64 gcc (MINGW=... to name it).
# None of them is ever run on a host: each is mapped into Fission's emulator.
#
# winsnap_fixture.dll: a freestanding 32-bit Windows DLL (no CRT, kernel32
# imports only).
# winsnap_fixture.snap: that DLL laid out as the snapshot the harness restores
# (examples/mksnap.rs); the entry RVA is `parse`'s, from `objdump -d`.
#
# Run-time DLL loading (tests/integration/winsnap_dynamic.rs), all freestanding too:
#   winsnap_host.exe  the anchor process; the test puts it in the snapshot
#   winsnap_rt.dll    a runtime DLL that is in the snapshot too
#   winsnap_plug.dll  loaded by the host with LoadLibraryA: not in the
#                     snapshot, so the harness maps it. Linked to 0x10000000,
#                     an address the test's snapshot occupies, so it is
#                     relocated.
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

flags="-O1 -ffreestanding -fno-builtin -nostdlib -fno-stack-protector \
    -fno-asynchronous-unwind-tables -Wl,--build-id=none -Wl,--no-insert-timestamp -Wl,--enable-stdcall-fixup \
    -Wl,--file-alignment,0x200 -Wl,--section-alignment,0x1000 -s"
# shellcheck disable=SC2086
$mingw $flags -shared -Wl,--image-base,0x6A000000 -Wl,-e,_DllMain@12 \
    -o "$here/../winsnap_rt.dll" "$here/winsnap_rt.c" "$here/winsnap_rt.def" -lkernel32
# shellcheck disable=SC2086
$mingw $flags -shared -Wl,--image-base,0x10000000 -Wl,-e,_DllMain@12 \
    -o "$here/../winsnap_plug.dll" "$here/winsnap_plug.c" "$here/winsnap_plug.def" \
    "$here/../winsnap_rt.dll" -lkernel32
# shellcheck disable=SC2086
$mingw $flags -Wl,--image-base,0x00400000 -Wl,--disable-dynamicbase -Wl,-e,_parse@4 \
    -o "$here/../winsnap_host.exe" "$here/winsnap_host.c" -lkernel32
