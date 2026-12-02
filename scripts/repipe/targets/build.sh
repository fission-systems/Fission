#!/usr/bin/env bash
# Build the RE-friction targets as stripped Linux x86-64 ELF executables.
#
# Linux ELF on purpose: on the macOS arm64 host the loop runs on, the kernel
# cannot execute these files at all, so "never run a target natively" holds by
# construction and not only by policy. Graders run them in Fission's emulator
# (`fission_cli sandbox`), never on the host.
#
# Requires zig (used as a cross C compiler; no new repository dependency) and
# llvm-strip. Usage: scripts/repipe/targets/build.sh [--check]
#   --check  rebuild into a temp dir and compare against manifest.json
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
zig="${ZIG:-zig}"
strip="${LLVM_STRIP:-llvm-strip}"
command -v "$strip" >/dev/null || strip=/opt/homebrew/opt/llvm/bin/llvm-strip
check=0
[[ "${1:-}" == "--check" ]] && check=1

python3 "$here/gen_data.py"
out="$here"
if [[ $check == 1 ]]; then out="$(mktemp -d)"; fi

# name:optimization
targets=(serial_check:-O2 vault:-O1 frame_parser:-O2 tiny_vm:-O2)
common=(-target x86_64-linux-gnu.2.28 -fno-pie -no-pie -Wl,--build-id=none -fno-ident -g0)

manifest="{"
manifest+="\"compiler\": \"zig $("$zig" version)\", \"targets\": {"
first=1
for entry in "${targets[@]}"; do
  name="${entry%%:*}"; opt="${entry#*:}"
  mkdir -p "$out/$name"
  "$zig" cc "${common[@]}" "$opt" -I "$here/$name" \
    -o "$out/$name/$name.elf" "$here/$name/$name.c"
  "$strip" --strip-all "$out/$name/$name.elf"
  sha="$(shasum -a 256 "$out/$name/$name.elf" | cut -d' ' -f1)"
  [[ $first == 1 ]] || manifest+=", "
  first=0
  manifest+="\"$name\": {\"file\": \"$name/$name.elf\", \"sha256\": \"$sha\", \"flags\": \"${common[*]} $opt\"}"
done
manifest+="}}"

if [[ $check == 1 ]]; then
  python3 - "$here/manifest.json" "$manifest" <<'PY'
import json, sys
pinned = json.load(open(sys.argv[1]))["targets"]
built = json.loads(sys.argv[2])["targets"]
bad = [n for n in pinned if pinned[n]["sha256"] != built[n]["sha256"]]
print("reproducible" if not bad else "differs: " + ", ".join(bad))
sys.exit(1 if bad else 0)
PY
else
  python3 -c 'import json,sys; print(json.dumps(json.loads(sys.argv[1]), indent=2))' "$manifest" > "$here/manifest.json"
  cat "$here/manifest.json"
fi
