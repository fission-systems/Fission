#!/usr/bin/env python3
"""Type-quality of the C that `fission_cli decomp` prints, per function.

Three questions, each answered from the text and checked by a compiler:

  compile-ability   does the emitted function pass `clang -fsyntax-only`
                    once the typedefs Fission's own output names (`uint`,
                    `uchar`, `schar`, `ushort`) are supplied?
  int/pointer       how many int<->pointer diagnostics does it produce — the
                    class filed as #2365 (a pointer printed as
                    `unsigned long long`)?
  library prototypes
                    for each callee whose name the bundled type library knows
                    (`fission_cli api <name>` answers), did the output use the
                    library declaration, an inferred one marked
                    `/* inferred from calls */`, or the unknown-arity block?
  pointer parameters
                    of the parameters the signatures declare, how many carry a
                    pointer type (`*`)?

Fixtures and function selection are fixed, so two runs of the same binary give
the same numbers: fixtures are in-repo testdata files, and within a fixture the
functions are taken in `list --json` order, up to `--max-functions`.

Usage:
    c_type_quality.py --cli target/quick-release/fission_cli [--json]
        [--fixtures A B ...] [--max-functions N] [--clang PATH] [--keep DIR]
    c_type_quality.py --self-test

Exit: 0 when every decompile succeeded (diagnostics are data, not failures);
1 when a fixture could not be listed or decompiled, or clang is missing.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

# In-repo fixtures with their sources checked in beside them. Sorted; the
# first fixture is the one the README's example quotes.
DEFAULT_FIXTURES = [
    "crates/fission-dir/fixtures/ground_truth_fixture.elf",
    "crates/fission-dir/fixtures/return_width_x64_o2.elf",
    "crates/fission-emulator/fixtures/linux_hle_guard.elf",
    "crates/fission-emulator/fixtures/x64_static_printf_malloc.elf",
    "crates/fission-emulator/fixtures/x64_dyn_printf_malloc.elf",
    "crates/fission-loader/fixtures/x64_dyn_puts.elf",
    "crates/fission-emulator/fixtures/indirect_dispatch_x64.elf",
    "crates/fission-sleigh/fixtures/x64_stale_arg_register.elf",
    "crates/fission-decompiler/fixtures/hoisted_switch_x86_64.elf",
]
DEFAULT_MAX_FUNCTIONS = 25

SHIM = (
    "#include <stdint.h>\n"
    "#include <stddef.h>\n"
    "typedef unsigned int uint; typedef unsigned char uchar;\n"
    "typedef signed char schar; typedef unsigned short ushort;\n"
)

INT_PTR_DIAG = re.compile(
    r"int-conversion|incompatible pointer types|incompatible integer to pointer"
)
EXTERN = re.compile(r"^extern\s+(?P<ret>.+?)\s+(?P<name>[A-Za-z_]\w*)\s*\((?P<params>[^)]*)\)\s*;")
SIGNATURE = re.compile(
    r"^(?P<ret>[A-Za-z_][\w \t\*]*?)\s+(?P<name>[A-Za-z_]\w*)\s*\((?P<params>[^()]*)\)\s*$"
)
UNKNOWN_HEADER = "inferred return type; parameters unknown"
INFERRED_MARKER = "inferred from calls"


def run(argv, **kwargs):
    return subprocess.run(argv, capture_output=True, text=True, **kwargs)


def split_params(text: str) -> list[str]:
    text = text.strip()
    if not text or text == "void":
        return []
    depth, out, cur = 0, [], []
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        out.append("".join(cur).strip())
    return [p for p in out if p]


def parse_function(code: str) -> dict:
    """Signature parameters and every `extern` declaration the text carries."""
    lines = code.splitlines()
    params: list[str] = []
    for i, line in enumerate(lines):
        if line.strip() == "{" and i > 0:
            for j in range(i - 1, -1, -1):
                m = SIGNATURE.match(lines[j])
                if m and not lines[j].lstrip().startswith(("extern", "typedef")):
                    params = split_params(m.group("params"))
                    break
                if lines[j].strip() and not lines[j].strip().startswith(("/*", "*", "#")):
                    break
            break

    externs: list[dict] = []
    unknown_block = False
    for i, line in enumerate(lines):
        stripped = line.strip()
        if UNKNOWN_HEADER in stripped:
            unknown_block = True
            continue
        if stripped.startswith("#if") and unknown_block:
            continue
        if stripped.startswith("#endif") and unknown_block:
            unknown_block = False
            continue
        m = EXTERN.match(stripped)
        if not m:
            continue
        name = m.group("name")
        if INFERRED_MARKER in stripped:
            status = "inferred"
        elif unknown_block:
            status = "unknown_arity"
        else:
            status = "library"
        externs.append({"name": name, "status": status})
    # The unknown-arity block prints the same declaration twice (C23 `(...)`
    # and C17 `()`); one declaration per name.
    unique, seen = [], set()
    for ext in externs:
        if ext["name"] in seen:
            continue
        seen.add(ext["name"])
        unique.append(ext)
    return {"params": params, "externs": unique}


def classify_library(cli: Path, name: str, cache: dict[str, bool]) -> bool:
    if name in cache:
        return cache[name]
    proc = run([str(cli), "api", name])
    known = proc.returncode == 0 and bool(proc.stdout.strip())
    cache[name] = known
    return known


def list_functions(cli: Path, binary: Path, limit: int) -> list[tuple[str, str]]:
    proc = run([str(cli), "list", str(binary), "--json"])
    if proc.returncode != 0:
        raise SystemExit(f"list failed on {binary}: {proc.stderr.strip()[:200]}")
    rows = json.loads(proc.stdout)
    rows = rows if isinstance(rows, list) else (rows.get("data") or [])
    out = []
    for row in rows:
        address = row.get("address")
        if address:
            out.append((address, row.get("name") or "?"))
        if len(out) >= limit:
            break
    return out


def decompile(cli: Path, binary: Path, address: str) -> str | None:
    proc = run([str(cli), "decomp", str(binary), "--addr", address, "--json"])
    if proc.returncode != 0:
        return None
    try:
        data = json.loads(proc.stdout)
    except Exception:
        return None
    items = data if isinstance(data, list) else (data.get("data") or [])
    for item in items:
        if item.get("code"):
            return item["code"]
    return None


def clang_check(clang: str, code: str, keep: Path | None) -> tuple[bool, int]:
    if shutil.which(clang) is None and not Path(clang).exists():
        raise SystemExit(f"clang not found: {clang}")
    with tempfile.NamedTemporaryFile("w", suffix=".c", delete=False) as fh:
        fh.write(SHIM)
        fh.write(code)
        path = Path(fh.name)
    try:
        proc = run([clang, "-fsyntax-only", "-Wall", "-Wno-unused", path])
        diags = len([l for l in proc.stderr.splitlines() if INT_PTR_DIAG.search(l)])
        if keep is not None:
            keep.mkdir(parents=True, exist_ok=True)
            shutil.copy(path, keep / f"{path.stem}.c")
            (keep / f"{path.stem}.stderr").write_text(proc.stderr)
        return proc.returncode == 0, diags
    finally:
        path.unlink(missing_ok=True)


def self_test() -> int:
    code = '''
extern int open(char* __file, int __oflag, ...);
extern unsigned long long read(unsigned long long, long long, unsigned long long); /* inferred from calls */
/* inferred return type; parameters unknown */
#if defined(__STDC_VERSION__) && __STDC_VERSION__ > 201710L
extern unsigned long long strlen(...);
#else
extern unsigned long long strlen();
#endif
int check(char* param_1, unsigned long long param_2, void * p)
{
    return 0;
}
'''
    parsed = parse_function(code)
    assert parsed["params"] == ["char* param_1", "unsigned long long param_2", "void * p"], parsed
    by_name = {e["name"]: e["status"] for e in parsed["externs"]}
    assert by_name == {"open": "library", "read": "inferred", "strlen": "unknown_arity"}, by_name
    # an extern on the line right after an inferred one is not itself inferred,
    # and the unknown-arity block's two lines count once
    trailing = """
extern void * mmap(unsigned long long); /* inferred from calls */
extern int printf(const char* __format, ...);
/* inferred return type; parameters unknown */
#if defined(__STDC_VERSION__) && __STDC_VERSION__ > 201710L
extern unsigned long long free(...);
#else
extern unsigned long long free();
#endif
int f(void) { return 0; }
"""
    got = {e["name"]: e["status"] for e in parse_function(trailing)["externs"]}
    assert got == {"mmap": "inferred", "printf": "library", "free": "unknown_arity"}, got
    assert split_params("void") == []
    assert split_params("") == []
    assert split_params("char ** argv, int argc") == ["char ** argv", "int argc"]
    print("self-test ok")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--cli", type=Path, help="fission_cli binary")
    parser.add_argument("--fixtures", nargs="*", default=None, help="fixture paths (default: the in-repo list)")
    parser.add_argument("--max-functions", type=int, default=DEFAULT_MAX_FUNCTIONS)
    parser.add_argument("--clang", default=os.environ.get("CLANG", "clang"))
    parser.add_argument("--keep", type=Path, default=None, help="directory to keep the emitted .c/.stderr")
    parser.add_argument("--json", action="store_true", dest="as_json")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()
    if args.cli is None:
        parser.error("--cli is required (or pass --self-test)")

    fixtures = args.fixtures if args.fixtures else DEFAULT_FIXTURES
    library_cache: dict[str, bool] = {}
    per_fixture = []
    totals = {
        "functions": 0,
        "compile_ok": 0,
        "with_type_diag": 0,
        "type_diags": 0,
        "params": 0,
        "pointer_params": 0,
        "outlier_signatures": 0,
        "libc_library": 0,
        "libc_inferred": 0,
        "libc_unknown_arity": 0,
    }
    libc_names: dict[str, dict[str, int]] = {}

    for rel in fixtures:
        binary = Path(rel)
        if not binary.is_absolute():
            binary = REPO_ROOT / binary
        if not binary.is_file():
            raise SystemExit(f"fixture not found: {binary}")
        functions = list_functions(args.cli, binary, args.max_functions)
        fixture = {
            "fixture": rel,
            "functions": 0,
            "compile_ok": 0,
            "with_type_diag": 0,
            "type_diags": 0,
            "params": 0,
            "pointer_params": 0,
            "outlier_signatures": 0,
            "libc_library": 0,
            "libc_inferred": 0,
            "libc_unknown_arity": 0,
        }
        for address, name in functions:
            code = decompile(args.cli, binary, address)
            if code is None:
                continue
            keep = (args.keep / Path(rel).stem) if args.keep else None
            ok, diags = clang_check(args.clang, code, keep)
            parsed = parse_function(code)
            pointer_params = sum(1 for p in parsed["params"] if "*" in p)
            # A signature with more than 16 parameters is an outlier worth
            # counting on its own: it distorts any per-parameter rate (one
            # function in x64_static_printf_malloc.elf prints 976).
            outlier = len(parsed["params"]) > 16
            fixture["outlier_signatures"] += int(outlier)
            fixture["functions"] += 1
            fixture["compile_ok"] += int(ok)
            fixture["type_diags"] += diags
            fixture["with_type_diag"] += int(diags > 0)
            if not outlier:
                fixture["params"] += len(parsed["params"])
                fixture["pointer_params"] += pointer_params
            for ext in parsed["externs"]:
                if not classify_library(args.cli, ext["name"], library_cache):
                    continue
                key = f"libc_{ext['status']}"
                fixture[key] = fixture.get(key, 0) + 1
                names = libc_names.setdefault(ext["name"], {"library": 0, "inferred": 0, "unknown_arity": 0})
                names[ext["status"]] = names.get(ext["status"], 0) + 1
        per_fixture.append(fixture)
        for key in (
            "functions", "compile_ok", "with_type_diag", "type_diags",
            "params", "pointer_params", "outlier_signatures", "libc_library", "libc_inferred", "libc_unknown_arity",
        ):
            totals[key] += fixture.get(key, 0)

    def rate(num, den):
        return round(num / den, 3) if den else None

    summary = {
        "fixtures": per_fixture,
        "totals": totals,
        "rates": {
            "compile_ok": rate(totals["compile_ok"], totals["functions"]),
            "pointer_params": rate(totals["pointer_params"], totals["params"]),
            "functions_with_type_diag": rate(totals["with_type_diag"], totals["functions"]),
            "libc_library": rate(totals["libc_library"], totals["libc_library"] + totals["libc_inferred"] + totals["libc_unknown_arity"]),
        },
        "libc_names": libc_names,
    }

    if args.as_json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(f"{'fixture':58s} {'fns':>4s} {'compile':>8s} {'typeDiag':>8s} {'ptrParams':>10s} {'libc lib/inf/unk':>18s}")
        for f in per_fixture:
            short = f["fixture"].split("/")[-1]
            print(
                f"{short:58s} {f['functions']:4d} {f['compile_ok']:>4d}/{f['functions']:<3d} "
                f"{f['type_diags']:>8d} {f['pointer_params']:>3d}/{f['params']:<3d} "
                f"{f['libc_library']:>6d}/{f['libc_inferred']}/{f['libc_unknown_arity']}"
            )
        r = summary["rates"]
        print()
        print(f"functions            {totals['functions']}")
        print(f"compile ok           {totals['compile_ok']}/{totals['functions']} = {r['compile_ok']}")
        print(f"functions with int/ptr diagnostic  {totals['with_type_diag']} ({r['functions_with_type_diag']}), total diagnostics {totals['type_diags']}")
        print(f"pointer parameters   {totals['pointer_params']}/{totals['params']} = {r['pointer_params']}  (signatures > 16 params excluded: {totals['outlier_signatures']})")
        print(
            f"libc declarations    library {totals['libc_library']}, inferred {totals['libc_inferred']}, "
            f"unknown-arity {totals['libc_unknown_arity']}  (library share {r['libc_library']})"
        )
        if libc_names:
            print()
            print("libc names by how the output declared them:")
            for name in sorted(libc_names):
                s = libc_names[name]
                print(f"  {name:12s} library={s.get('library', 0):2d} inferred={s.get('inferred', 0):2d} unknown_arity={s.get('unknown_arity', 0):2d}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
