#!/usr/bin/env bash
# Build the RE-friction targets as stripped Linux ELF executables.
#
# Linux ELF on purpose: on the macOS arm64 host the loop runs on, the kernel
# cannot execute these files at all (no Mach-O header), whatever their ISA, so
# "never run a target natively" holds by construction and not only by policy.
# Graders run them in Fission's emulator (`fission_cli sandbox`), never on the
# host. There are no Mach-O targets and none may be added.
#
# Entries in manifest.json:
#   <base>               the original round-1 builds (4 programs, x86-64, one
#                        optimization level each); their bytes are pinned and
#                        the needs in docs/re-needs refer to them by name
#   <base>.<opt>.<arch>  the build matrix: every program x {O0,O2,Os} x arch
#
# Requires zig (a cross C compiler; no new repository dependency) and
# llvm-strip. Usage: scripts/repipe/targets/build.sh [--check]
#   --check  rebuild into a temp dir and compare every entry with manifest.json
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

# Round 1's programs, built exactly as before (name:optimization).
legacy=(serial_check:-O2 vault:-O1 frame_parser:-O2 tiny_vm:-O2)
# Every program, for the matrix.
bases=(serial_check vault frame_parser tiny_vm switch_router dispatch_table struct_union
       float_gate recursion strobf crc_gate state_machine multi_fn)
opts=(O0 O2 Os)
archs=(x86_64 aarch64)

legacy_common=(-target x86_64-linux-gnu.2.28 -fno-pie -no-pie -Wl,--build-id=none -fno-ident -g0)
# -fno-sanitize=undefined: zig cc enables UBSan at -O0, which would make the O0
# variants differ in kind and not only in optimization level.
# -Xclang -stack-protector -Xclang 0: zig cc turns the stack protector on at -O0
# and ignores -fno-stack-protector. On AArch64 the canary is read from the
# __stack_chk_guard global, which Fission's emulator does not provide (the
# program faults 34 instructions in). The matrix varies optimization, not that.
matrix_common=(-fno-pie -no-pie -Wl,--build-id=none -fno-ident -g0 -fno-sanitize=undefined
               -Xclang -stack-protector -Xclang 0)

triple() {
  case "$1" in
    x86_64) echo x86_64-linux-gnu.2.28 ;;
    aarch64) echo aarch64-linux-gnu.2.28 ;;
    *) echo "unknown arch $1" >&2; exit 1 ;;
  esac
}

lines="$(mktemp)"
build_one() { # key base variant arch file flags... (compiler flags after the file)
  local key="$1" base="$2" variant="$3" arch="$4" file="$5"; shift 5
  mkdir -p "$out/$base"
  "$zig" cc "$@" -I "$here/$base" -o "$out/$base/$file" "$here/$base/$base.c"
  "$strip" --strip-all "$out/$base/$file"
  chmod 644 "$out/$base/$file"   # data, never an executable bit, in the repository too
  local sha; sha="$(shasum -a 256 "$out/$base/$file" | cut -d' ' -f1)"
  python3 -c 'import json,sys; k,b,v,a,f,s,fl=sys.argv[1:]; print(json.dumps({"key":k,"base":b,"variant":v,"arch":a,"file":b+"/"+f,"sha256":s,"flags":fl}))' \
    "$key" "$base" "$variant" "$arch" "$file" "$sha" "$*" >> "$lines"
}

for entry in "${legacy[@]}"; do
  name="${entry%%:*}"; opt="${entry#*:}"
  build_one "$name" "$name" base x86_64 "$name.elf" "${legacy_common[@]}" "$opt"
done
for base in "${bases[@]}"; do
  for opt in "${opts[@]}"; do
    for arch in "${archs[@]}"; do
      build_one "$base.$opt.$arch" "$base" "$opt" "$arch" "$base.$opt.$arch.elf" \
        -target "$(triple "$arch")" "${matrix_common[@]}" "-$opt"
    done
  done
done

python3 - "$here/manifest.json" "$lines" "$check" "$("$zig" version)" <<'PY'
import json, sys
path, lines, check, zig = sys.argv[1:]
built = {}
for line in open(lines):
    e = json.loads(line)
    key = e.pop("key")
    built[key] = e
if check == "1":
    pinned = json.load(open(path))["targets"]
    bad = sorted(n for n in set(pinned) | set(built)
                 if n not in pinned or n not in built or pinned[n]["sha256"] != built[n]["sha256"])
    print(f"reproducible ({len(built)} entries)" if not bad else "differs: " + ", ".join(bad))
    sys.exit(1 if bad else 0)
manifest = {"compiler": f"zig {zig}", "targets": built}
text = json.dumps(manifest, indent=2) + "\n"
open(path, "w").write(text)
print(f"wrote {len(built)} entries to {path}")
PY
rm -f "$lines"
