#!/usr/bin/env bash
# Rebuild the synthetic corpus of the 2026-12-06 independent QA pass and run
# `verify --tier ground-truth` on every binary, recording CPU and peak RSS.
#
# Usage: build-and-verify.sh <fission_cli> <outdir>
# Needs gcc, clang, ld.lld and lld-link (the versions used are in the report).
# Inputs are the two synthetic C files next to this script; nothing else.
set -euo pipefail
cli=$1
out=$2
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out/bin" "$out/verify"
cd "$out/bin"

# x86-64 ELF: gcc and clang at five levels.
for cc in gcc clang; do
  for o in O0 O1 O2 O3 Os; do
    for f in qa1 qa2; do
      $cc -$o -fno-inline -fcf-protection=none -o ${f}_${cc}_${o} "$here/$f.c"
    done
  done
done

# Static freestanding ELF for the other ISAs (clang + ld.lld).
cross() { # name triple emulation extra-flags...
  local name=$1 tr=$2 em=$3; shift 3
  for o in O0 O2; do
    for f in qa1 qa2; do
      clang --target=$tr -$o -ffreestanding -fno-inline -fno-stack-protector "$@" \
        -c "$here/$f.c" -o $f.$name.$o.o
      ld.lld -m $em -e main --no-undefined -o ${f}_${name}_$o $f.$name.$o.o
    done
  done
}
cross i386    i386-linux-gnu          elf_i386
cross aarch64 aarch64-linux-gnu       aarch64linux
cross arm     armv7a-linux-gnueabihf  armelf_linux_eabi -mcpu=cortex-a15 -marm
cross thumb   armv7a-linux-gnueabihf  armelf_linux_eabi -mcpu=cortex-a15 -mthumb

# PE x64 / x86 (clang MSVC targets + lld-link, no CRT).
for o in O0 O2; do
  for f in qa1 qa2; do
    clang --target=x86_64-pc-windows-msvc -$o -fno-inline -fno-stack-protector -c "$here/$f.c" -o $f.w64.$o.obj
    lld-link /entry:main /subsystem:console /nodefaultlib /out:${f}_pe64_$o.exe $f.w64.$o.obj
    clang --target=i686-pc-windows-msvc -$o -fno-inline -fno-stack-protector -c "$here/$f.c" -o $f.w32.$o.obj
    lld-link /entry:main /subsystem:console /nodefaultlib /out:${f}_pe32_$o.exe $f.w32.$o.obj
  done
done
rm -f ./*.o ./*.obj

# One verify run per binary, sequentially, default seed.
for b in "$out"/bin/*; do
  python3 - "$cli" "$b" "$out/verify/$(basename "$b")" <<'EOF'
import resource, subprocess, sys, time
cli, b, prefix = sys.argv[1:4]
t0 = time.time()
with open(prefix + '.jsonl', 'wb') as o, open(prefix + '.err', 'wb') as e:
    p = subprocess.run([cli, 'verify', b, '--all', '--tier', 'ground-truth'], stdout=o, stderr=e)
ru = resource.getrusage(resource.RUSAGE_CHILDREN)
print(f'{b.split("/")[-1]} rc={p.returncode} wall={time.time()-t0:.1f}s '
      f'cpu={ru.ru_utime + ru.ru_stime:.1f}s maxrss_mb={ru.ru_maxrss/1024:.0f}', flush=True)
EOF
done | tee "$out/verify/_rusage.txt"
