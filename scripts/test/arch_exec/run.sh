#!/usr/bin/env bash
# Run every binary build.sh made in the Fission emulator and compare with QEMU.
#
# usage: run.sh <fission_cli> <out-dir> [opt-level]   (default O1)
# Exits 1 when any architecture has a wrong or missing line.
set -u
[ $# -ge 2 ] || { echo "usage: $0 <fission_cli> <out-dir> [opt-level]" >&2; exit 2; }
cli=$1
out=$2
opt=${3:-O1}
[ -x "$cli" ] || { echo "not an executable: $cli" >&2; exit 2; }
status=0 seen=0

for e in "$out"/*-"$opt".expected; do
  [ -e "$e" ] || break
  seen=1
  b=${e%.expected}
  n=$(basename "$b")
  timeout 300 "$cli" sandbox "$b" --host-files deny --max-inst 100000000 >"$b.run" 2>"$b.err"
  rc=$?
  grep -aE '^[a-z0-9]+ [0-9a-f]{3} [0-9a-f]{16}$' "$b.run" >"$b.got"
  total=$(wc -l <"$e")
  got=$(wc -l <"$b.got")
  bad=$(awk 'NR==FNR{e[$1" "$2]=$3;next} e[$1" "$2]!=$3' "$e" "$b.got" | wc -l)
  badt=$(awk 'NR==FNR{e[$1" "$2]=$3;next} e[$1" "$2]!=$3{print $1}' "$e" "$b.got" |
    sort | uniq -c | awk '{printf "%s(%s) ",$2,$1}')
  msg=""
  if [ "$got" != "$total" ]; then
    msg=$(cat "$b.run" "$b.err" | grep -avE '^[a-z0-9]+ [0-9a-f]{3} ' |
      grep -aiE 'error|unsupported|unimpl|fault|fail|×|stop|halt' | head -2 | tr '\n' ' ' | cut -c1-220)
  fi
  { [ "$total" != 0 ] && [ "$got" = "$total" ] && [ "$bad" = 0 ]; } || status=1
  echo "$n rc=$rc lines=$got/$total wrong=$bad $badt $msg"
done
[ $seen = 1 ] || { echo "no *-$opt.expected in $out; run build.sh first" >&2; exit 2; }
exit $status
