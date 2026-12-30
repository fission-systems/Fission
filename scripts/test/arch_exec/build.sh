#!/usr/bin/env bash
# Cross-compile t.c for every architecture and record what QEMU prints.
#
# usage: build.sh <out-dir> [opt-level]     (opt-level: O0 O1 O2 Os; default O1)
set -u
[ $# -ge 1 ] || { echo "usage: $0 <out-dir> [opt-level]" >&2; exit 2; }
src=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1" || exit 2
out=$(cd "$1" && pwd)
opt=${2:-O1}
status=0

# name | compiler | QEMU command | extra compiler flags
while IFS='|' read -r name cc qemu flags; do
  b=$out/$name-$opt
  rm -f "$b" "$b.expected"
  libs=-lgcc
  [ "$name" = alpha ] && libs="-lgcc -lc -lgcc"
  if ! $cc "-$opt" -static -nostdlib -ffreestanding -fno-builtin-memcpy -fno-builtin-memset \
      -fno-pic -fno-pie -no-pie -fno-stack-protector -fno-tree-loop-distribute-patterns \
      $flags "$src/t.c" -Wl,-e,_start -o "$b" $libs 2>"$b.cc.log"; then
    echo "$name $opt BUILD-FAIL"
    head -5 "$b.cc.log"
    status=1
    continue
  fi
  timeout 60 $qemu "$b" >"$b.expected" 2>"$b.qemu.log"
  rc=$?
  [ $rc = 0 ] || status=1
  echo "$name $opt rc=$rc lines=$(wc -l <"$b.expected")"
done <<'T'
x86_64|x86_64-linux-gnu-gcc|qemu-x86_64-static|
i386|i686-linux-gnu-gcc|qemu-i386-static|
aarch64|aarch64-linux-gnu-gcc|qemu-aarch64-static|
armhf|arm-linux-gnueabihf-gcc|qemu-arm-static|-marm -fomit-frame-pointer
thumb|arm-linux-gnueabihf-gcc|qemu-arm-static|-mthumb -fomit-frame-pointer
armel|arm-linux-gnueabi-gcc|qemu-arm-static|-march=armv5te -marm -fomit-frame-pointer
loongarch64|loongarch64-linux-gnu-gcc-14|qemu-loongarch64-static|
m68k|m68k-linux-gnu-gcc|qemu-m68k-static|
hppa|hppa-linux-gnu-gcc|qemu-hppa-static|
sh4|sh4-linux-gnu-gcc|qemu-sh4-static|
alpha|alpha-linux-gnu-gcc|qemu-alpha-static|-mieee
sparc64|sparc64-linux-gnu-gcc|qemu-sparc64-static|-mcmodel=medlow
ppc|powerpc-linux-gnu-gcc|qemu-ppc-static|-msdata=none
ppc64|powerpc64-linux-gnu-gcc|qemu-ppc64-static|
ppc64le|powerpc64le-linux-gnu-gcc|qemu-ppc64le-static|
s390x|s390x-linux-gnu-gcc|qemu-s390x-static|
riscv64|riscv64-linux-gnu-gcc|qemu-riscv64-static|-mno-relax
mips|mips-linux-gnu-gcc|qemu-mips-static|-mno-abicalls -G0
mipsel|mipsel-linux-gnu-gcc|qemu-mipsel-static|-mno-abicalls -G0
mipsr6|mipsisa32r6-linux-gnu-gcc|qemu-mips-static -cpu mips32r6-generic|-mno-abicalls -G0
mips64|mips64-linux-gnuabi64-gcc|qemu-mips64-static|-mno-abicalls -G0
mips64el|mips64el-linux-gnuabi64-gcc|qemu-mips64el-static|-mno-abicalls -G0
T
exit $status
