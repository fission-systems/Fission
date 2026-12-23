#!/usr/bin/env bash
# Build a multi-architecture verify fixture from one C source with zig cc.
#
#   scripts/test/build_multi_arch_fixtures.sh <source.c> <out_dir> [suffix...]
#
# Writes <out_dir>/<stem>_<suffix>_o2.elf for every target below (or only the
# named suffixes). A file git already tracks is never overwritten: rebuilding a
# checked-in fixture means deleting it first, on purpose. The binaries are
# compiled and linked only; nothing here runs them.
#
# Pinned toolchain: zig 0.15.2 (other versions emit different code).
#
# Reproducibility of the checked-in fixtures (checked 2026-12-21): for
# multi_arch_core.c, this script's output has the same .text bytes as all 12
# checked-in multi_arch_core_*_o2.elf files. The files differ in DWARF only:
# those were built without -ffile-prefix-map, so their debug info names the
# absolute checkout directory. (Built that way from the original checkout with
# an empty zig cache, ppc64, mips32be, mips32le, mips64le and sparc64 match
# byte for byte.) MIPS O32 uses the hard-float musleabihf ABI, as the
# checked-in MIPS fixtures do (plain mips-linux is soft float).
#
# zig caches compiled objects without keying on the working directory, so a
# rebuild from another checkout can return stale debug info; the prefix map
# below keeps the output independent of where the checkout lives.
set -euo pipefail

if [[ $# -lt 2 ]]; then
    echo "usage: $0 <source.c> <out_dir> [suffix...]" >&2
    exit 2
fi

source_file=$1
out_dir=$2
shift 2

zig_version=$(zig version)
if [[ "${zig_version}" != "0.15.2" ]]; then
    echo "error: zig 0.15.2 required, found ${zig_version}" >&2
    exit 2
fi

# suffix|zig target|extra flags
targets=(
    "x86_64|x86_64-linux|"
    "i686|x86-linux|"
    "aarch64|aarch64-linux|"
    "arm32|arm-linux|-fno-unwind-tables -fno-asynchronous-unwind-tables -Wl,-z,max-page-size=4096"
    "thumbv7|thumb-linux|-fno-unwind-tables -fno-asynchronous-unwind-tables -Wl,-z,max-page-size=4096"
    "riscv32|riscv32-linux|"
    "riscv64|riscv64-linux|"
    "loongarch64|loongarch64-linux|"
    "s390x|s390x-linux|"
    "ppc32|powerpc-linux|"
    "ppc64|powerpc64-linux|"
    "ppc64le|powerpc64le-linux|"
    "mips32be|mips-linux-musleabihf|"
    "mips32le|mipsel-linux-musleabihf|"
    "mips64le|mips64el-linux|"
    "sparc64|sparc64-linux|"
)

# shellcheck disable=SC2054 # the commas belong to -Wl, linker flags
common_flags=(
    -O2 -ffreestanding -fno-inline -fno-pic -fno-stack-protector -nostdlib -static
    -Wl,--build-id=none -Wl,-e,_start
)

stem=$(basename "${source_file}" .c)
mkdir -p "${out_dir}"
repo_root=$(git rev-parse --show-toplevel)
common_flags+=("-ffile-prefix-map=${repo_root}=.")

wanted() {
    local suffix=$1
    shift
    [[ $# -eq 0 ]] && return 0
    local name
    for name in "$@"; do
        [[ "${name}" == "${suffix}" ]] && return 0
    done
    return 1
}

for entry in "${targets[@]}"; do
    IFS='|' read -r suffix triple extra <<<"${entry}"
    wanted "${suffix}" "$@" || continue
    out="${out_dir}/${stem}_${suffix}_o2.elf"
    if [[ -e "${out}" ]] && git -C "${repo_root}" ls-files --error-unmatch "$(cd "$(dirname "${out}")" && pwd)/$(basename "${out}")" >/dev/null 2>&1; then
        echo "skip ${out}: tracked by git"
        continue
    fi
    # shellcheck disable=SC2086 # extra holds several flags on purpose
    zig cc -target "${triple}" "${common_flags[@]}" ${extra} -o "${out}" "${source_file}"
    echo "built ${out} ($(wc -c <"${out}" | tr -d ' ') bytes)"
done
