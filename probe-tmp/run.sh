#!/usr/bin/env bash
# Temporary: before/after comparison on a hosted runner.
# "after" is this checkout; "before" is its base commit. Inputs are decompiled, never executed.
set -euo pipefail
BASE=b77345f129eadea8c6919af85a4c09442d0005bc
FB=a7a7c03eacc2580fe85187a5f0286ab949337528
top=$PWD
out=$top/out
mkdir -p "$out" w
cd w
checkout() { git init -q "$1"; git -C "$1" fetch -q --depth 1 "$2" "$3"; git -C "$1" checkout -q FETCH_HEAD; }
checkout before https://github.com/fission-systems/Fission "$BASE"
checkout freshbench https://github.com/fission-systems/freshbench "$FB"
(cd freshbench && cargo build --release --locked -p freshbench)
(cd before && cargo build --locked --profile quick-release -p fission-cli)
(cd "$top" && cargo build --locked --profile quick-release -p fission-cli)
declare -A cli repo
repo=([before]=$PWD/before [after]=$top)
cli[before]=$PWD/before/target/quick-release/fission_cli
cli[after]=$top/target/quick-release/fission_cli
sha256sum "${cli[before]}" "${cli[after]}" | tee "$out/cli.sha"
df -h "$top" | tee "$out/disk.txt"
fb=$PWD/freshbench/target/release/freshbench
export FISSION_BENCHMARK_NO_CACHE=1

fetch() {  # fetch <dataset> <revision> <subtree> <datadir>; paths on stdin
  xargs -P 6 -I{} curl -fsSL --retry 12 --retry-delay 5 --retry-all-errors --create-dirs \
    -o "$4/{}" "https://huggingface.co/datasets/$1/resolve/$2/$3/{}"
}
info() { jq -r ".$2" "freshbench/corpus/$1/corpus.json"; }
checksums() {  # checksums <corpus> <datadir> <file list>
  gzip -dc "freshbench/corpus/$1/manifest.jsonl.gz" | jq -r '"\(.sha256)  \(.path)"' |
    awk 'NR==FNR{want[$0]=1;next} want[substr($0,67)]' "$3" - > "$3.check"
  test "$(wc -l < "$3.check")" = "$(wc -l < "$3")"
  (cd "$2" && sha256sum --quiet -c "$OLDPWD/$3.check")
}

# The two issd-native builds that dominate that binary's time in the corpus sweep.
: > "$out/issd.txt"
for row in armv7-clang-O2 clang-O0; do
  p=sergiomanzur__issd-native
  printf '%s\n' "stripped/$row/$p/_fbbuild__ISSDNative" "truth/$row/$p/targets.json" > "$row.files"
  fetch "$(info m2-c dataset)" "$(info m2-c revision)" "$(info m2-c subtree)" "$PWD/issd" < "$row.files"
  checksums m2-c issd "$row.files"
  python3 -I -c '
import json, sys
t = json.load(open(sys.argv[1]))
fs = [f for v in t["binaries"].values() for f in v["functions"]]
open(sys.argv[2], "w").write("".join("0x%x\n" % f["address"] for f in fs))
' "issd/truth/$row/$p/targets.json" "$row.addrs"
  for side in before after; do
    start=$(date +%s)
    "${cli[$side]}" --no-db decomp "issd/stripped/$row/$p/_fbbuild__ISSDNative" --json --no-header --no-warnings \
      --benchmark --addresses-file "$row.addrs" --timeout-ms 300000 > "$row.$side.json" 2> "$out/$row.$side.err" \
      || echo "$row $side exit $?" >> "$out/issd.txt"
    echo "$row $side wall=$(($(date +%s) - start))s" | tee -a "$out/issd.txt"
  done
  python3 -I -c '
import json, sys
def load(path):
    d = json.load(open(path))
    return {r["address"]: r for r in (d if isinstance(d, list) else d["functions"])}
def missing(r):
    return "error" in r or str(r.get("code") or "").lstrip().startswith(("// Error", "// Assembly fallback"))
row = sys.argv[1]
before, after = load(row + ".before.json"), load(row + ".after.json")
had = [a for a, r in before.items() if not missing(r)]
differ = [a for a in had if a not in after or before[a]["code"] != after[a]["code"]]
print(f"{row}: functions={len(before)}/{len(after)} "
      f"missing_before={sum(map(missing, before.values()))} missing_after={sum(map(missing, after.values()))} "
      f"previously_ok={len(had)} identical={len(had) - len(differ)}")
for a in differ[:40]:
    print("  differs", a)
for side, d in (("before", before), ("after", after)):
    t = sorted(((r.get("decomp_sec") or 0, a) for a, r in d.items()), reverse=True)
    print(f"  {side}: sum_decomp_sec={sum(x for x, _ in t):.1f} slowest={[(a, round(x, 1)) for x, a in t[:3]]}")
    print(f"  {side} missing: {[a for a, r in d.items() if missing(r)][:10]}")
' "$row" | tee -a "$out/issd.txt"
  gzip -9 -c "$row.before.json" > "$out/$row.before.json.gz"
  gzip -9 -c "$row.after.json" > "$out/$row.after.json.gz"
done

# Sample sweeps of every frozen M2 corpus.
for c in m2-go m2-c; do
  data=$PWD/data/$c
  (cd freshbench && "$fb" sample files "corpus/$c/sample.jsonl") | sort -u > "$c.files1"
  fetch "$(info $c dataset)" "$(info $c revision)" "$(info $c subtree)" "$data" < "$c.files1"
  (cd freshbench && "$fb" sample files "corpus/$c/sample.jsonl" --corpus "$data") | sort -u > "$c.files2"
  comm -13 "$c.files1" "$c.files2" | fetch "$(info $c dataset)" "$(info $c revision)" "$(info $c subtree)" "$data"
  sort -u "$c.files1" "$c.files2" > "$c.files"
  checksums "$c" "$data" "$c.files"
  (cd freshbench && "$fb" sample prepare "$data" --sample "corpus/$c/sample.jsonl" --out "$top/w/root-$c")
  mkdir -p "sweep-$c"
  for side in before after; do
    (cd "sweep-$c" && "$fb" sweep run "$top/w/root-$c" --cli "${cli[$side]}" --repo "${repo[$side]}" --label "$side") \
      > "$out/$c.$side.log" 2>&1
  done
  (cd "sweep-$c" && "$fb" sweep diff runs/before runs/after) > "$out/$c.diff.txt" 2>&1 || true
  cat "$out/$c.diff.txt"
done
cat "$out/issd.txt"
