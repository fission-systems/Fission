#!/usr/bin/env python3
"""Compile-ability and effect parity of `decomp --lang go|rust` output.

There is no similarity score for Go or Rust output, so this measures two
things on real decompiled functions instead (decompile only; nothing that was
decompiled is ever executed):

1. Compile-ability. Each function is wrapped in the smallest harness that
   supplies what the output says it needs and nothing else:
   - Go: `package fission`, `import "unsafe"`, and one stub per
     `//fission:extern` line (a `var`, or a `func` whose body panics). Checked
     with `gofmt -l` (syntax), `go build` and `go vet`.
   - Rust: the text as is (it declares its own externs), checked with
     `rustc --crate-type lib --emit=metadata`.
2. Effect parity against the C output of the same function, read from the
   text: the multiset of call sites, their order, and the number of stores.
   Order is the textual call sequence, except in a function lowered to a
   `fission_state` machine, whose states print by number: there each state
   must run a contiguous stretch of the C call sequence. This is a text
   check, not an execution trace.

Usage:
    lang_compile_rate.py --c c.json --go go.json --rust rust.json [--jobs N]
        [--keep DIR] [--report report.json]

Each JSON file is the output of `fission_cli decomp BIN --all --json` with
the matching `--lang` for the same binary. Several files per language may be
given (one per binary, in the same order).
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

SYNTHETIC = "// fission: no value in C"


def load_rows(paths):
    rows = {}
    for index, path in enumerate(paths):
        data = json.loads(Path(path).read_text())
        if isinstance(data, dict):
            data = data.get("functions", [])
        for row in data:
            if "code" not in row or row.get("fell_back") and row.get("fallback") == "assembly":
                continue
            rows[(index, row["address"])] = row
    return rows


# ---- Go ----

GO_EXTERN = re.compile(r"^//fission:extern (var|func) (.*)$")


def go_harness(code: str) -> str:
    stubs = []
    for line in code.splitlines():
        match = GO_EXTERN.match(line)
        if not match:
            continue
        kind, rest = match.groups()
        if kind == "var":
            stubs.append(f"var {rest}")
        else:
            stubs.append(f'func {rest} {{ panic("extern") }}')
    return (
        "package fission\n\nimport \"unsafe\"\n\nvar _ unsafe.Pointer\n\n"
        + "\n".join(stubs)
        + "\n\n"
        + code
    )


def check_go(rows, workdir: Path, jobs: int):
    module = workdir / "go"
    module.mkdir(parents=True, exist_ok=True)
    (module / "go.mod").write_text("module fission\n\ngo 1.22\n")
    names = {}
    for n, (key, row) in enumerate(sorted(rows.items())):
        pkg = module / f"f{n}"
        pkg.mkdir(exist_ok=True)
        (pkg / "f.go").write_text(go_harness(row["code"]))
        names[f"f{n}"] = key
    env = dict(os.environ, GOFLAGS="-mod=mod", GOWORK="off", GOTOOLCHAIN="local")

    def run(args):
        return subprocess.run(args, cwd=module, env=env, capture_output=True, text=True)

    gofmt = run(["gofmt", "-l", "-e", "."])
    syntax_bad = set()
    for line in (gofmt.stdout + gofmt.stderr).splitlines():
        m = re.match(r"^\.?/?(f\d+)/", line) or re.match(r"^(f\d+)/", line)
        if m and ":" in line:
            syntax_bad.add(m.group(1))

    def per_package(pkg):
        build = run(["go", "build", "-o", os.devnull, f"./{pkg}"])
        if build.returncode != 0:
            return pkg, False, False, build.stderr
        vet = run(["go", "vet", f"./{pkg}"])
        return pkg, True, vet.returncode == 0, vet.stderr

    results = {}
    with cf.ThreadPoolExecutor(jobs) as pool:
        for pkg, built, vetted, err in pool.map(per_package, sorted(names)):
            results[names[pkg]] = {
                "syntax": pkg not in syntax_bad,
                "build": built,
                "vet": vetted,
                "error": first_error(err) if not (built and vetted) else None,
            }
    return results


# ---- Rust ----


def check_rust(rows, workdir: Path, jobs: int):
    root = workdir / "rust"
    root.mkdir(parents=True, exist_ok=True)

    def one(item):
        n, (key, row) = item
        path = root / f"f{n}.rs"
        path.write_text(row["code"])
        out = subprocess.run(
            [
                "rustc",
                "--edition",
                "2021",
                "--crate-type",
                "lib",
                "--crate-name",
                f"f{n}",
                "--emit=metadata",
                "-o",
                str(root / f"f{n}.rmeta"),
                "--cap-lints",
                "allow",
                str(path),
            ],
            capture_output=True,
            text=True,
        )
        return key, out.returncode == 0, out.stderr

    results = {}
    with cf.ThreadPoolExecutor(jobs) as pool:
        for key, ok, err in pool.map(one, enumerate(sorted(rows.items()))):
            results[key] = {"build": ok, "error": None if ok else first_error(err)}
    return results


def first_error(stderr: str):
    for line in stderr.splitlines():
        line = line.strip()
        if line.startswith("error") or re.match(r"^\S+\.go:\d+:\d+:", line):
            return line[:240]
    return stderr.strip().splitlines()[0][:240] if stderr.strip() else None


# ---- effect parity ----

COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)


def strip_comments(code: str) -> str:
    # String literals may hold `//`; keep them out of the comment match.
    out, i = [], 0
    pattern = re.compile(r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*.*?\*/', re.S)
    for m in pattern.finditer(code):
        out.append(code[i : m.start()])
        out.append('""' if m.group(0).startswith('"') else " ")
        i = m.end()
    out.append(code[i:])
    return "".join(out)


def function_body(code: str, lang: str) -> str:
    """The text of the function definition itself, without declarations."""
    if lang == "rust":
        # Locate before stripping: stripping blanks string literals, `"C"`
        # included.
        start = code.find('pub unsafe extern "C" fn ')
        return strip_comments(code[max(start, 0) :])
    code = strip_comments(code)
    if lang == "go":
        start = code.find("\nfunc ")
        start = 0 if code.startswith("func ") else start
    else:
        # C: the definition is the last top-level `name(...)\n{`.
        matches = list(re.finditer(r"^[^\s#].*\)\s*\n\{", code, re.M))
        start = matches[-1].start() if matches else 0
    return code[max(start, 0) :]


def call_sequence(body: str, callees: set[str]):
    if not callees:
        return []
    names = sorted(callees, key=len, reverse=True)
    pattern = re.compile(r"(?<![\w.])(?:r#)?(" + "|".join(map(re.escape, names)) + r")\s*\(")
    seq = [m.group(1) for m in pattern.finditer(body)]
    # The definition's own name is not a call.
    return seq


MACHINE_ARM = {
    "go": re.compile(r"^\s*case \d+:$", re.M),
    "rust": re.compile(r"^\s*\d+ => \{$", re.M),
}


def machine_blocks(body: str, lang: str):
    """The text of each state of a `fission_state` machine."""
    start = body.find("fission_state", body.find("fission_state") + 1)
    arms = list(MACHINE_ARM[lang].finditer(body, start))
    for index, arm in enumerate(arms):
        end = arms[index + 1].start() if index + 1 < len(arms) else len(body)
        yield body[arm.end() : end]


def is_contiguous_sublist(part, whole):
    if not part:
        return True
    width = len(part)
    return any(whole[i : i + width] == part for i in range(len(whole) - width + 1))


def callee_names(code: str, lang: str):
    names = set()
    if lang == "go":
        for m in re.finditer(r"^//fission:extern func (\w+)\(", code, re.M):
            names.add(m.group(1))
    elif lang == "rust":
        block = re.search(r'unsafe extern "C" \{(.*?)\n\}', code, re.S)
        if block:
            for m in re.finditer(r"\bfn (?:r#)?(\w+)\(", block.group(1)):
                names.add(m.group(1))
    return {n for n in names if not n.startswith("fission_")}


C_STORE = re.compile(
    r"^\s*(?:\*|\w[\w\s]*\[|\(\(|.*->\w+\s*(?:[-+*/%&|^]|<<|>>)?=(?!=)|\w+\.\w+\s*(?:[-+*/%&|^]|<<|>>)?=(?!=))"
)


def c_stores(body: str) -> int:
    count = 0
    for line in body.splitlines():
        s = line.strip()
        if not s.endswith(";") or s.startswith(("return", "if", "for", "while")):
            continue
        lhs = re.split(r"(?<![=!<>])=(?!=)", s, maxsplit=1)
        if len(lhs) < 2:
            continue
        target = lhs[0].rstrip("+-*/%&|^<> ")
        if target.startswith("*") or "[" in target or "->" in target or re.search(r"\w\.\w", target):
            count += 1
    return count


def go_stores(body: str) -> int:
    count = 0
    for line in body.splitlines():
        s = line.strip()
        if s.startswith("*(*") and re.search(r"\)\s*=(?!=)", s):
            count += 1
    return count


def rust_stores(body: str) -> int:
    return len(re.findall(r"\.write_unaligned\(", body))


def parity(c_row, other_row, lang):
    names = callee_names(other_row["code"], lang)
    self_name = c_row["name"]
    c_body = function_body(c_row["code"], "c")
    o_body = function_body(other_row["code"], lang)
    # Drop the definition's own name from the head of each body.
    # Go spells a name that collides with a keyword or predeclared
    # identifier with a trailing `_` (`main` -> `main_`); compare the C name.
    renamed = {
        name: name[:-1]
        for name in names
        if lang == "go"
        and name.endswith("_")
        and not re.search(rf"(?<![\w.]){re.escape(name)}\s*\(", c_body)
        and re.search(rf"(?<![\w.]){re.escape(name[:-1])}\s*\(", c_body)
    }
    c_names = (names - renamed.keys()) | set(renamed.values()) | {self_name}
    c_calls = call_sequence(c_body.split("{", 1)[-1], c_names)
    o_calls = [renamed.get(n, n) for n in call_sequence(o_body.split("{", 1)[-1], names | {self_name})]
    c_stores_n = c_stores(c_body)
    o_stores_n = go_stores(o_body) if lang == "go" else rust_stores(o_body)
    machine = "fission_state" in o_body
    if machine:
        # A state machine prints its blocks by state number, so the text
        # order is not the execution order. What must hold is that each
        # block runs a stretch of the C call sequence in the C order.
        order = all(
            is_contiguous_sublist(
                [renamed.get(n, n) for n in call_sequence(block, names | {self_name})], c_calls
            )
            for block in machine_blocks(o_body, lang)
        )
    else:
        order = c_calls == o_calls
    return {
        "calls_multiset": Counter(c_calls) == Counter(o_calls),
        "calls_order": order,
        "state_machine": machine,
        "stores": c_stores_n == o_stores_n,
        "c_calls": len(c_calls),
        "other_calls": len(o_calls),
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--c", nargs="+", required=True)
    ap.add_argument("--go", nargs="+")
    ap.add_argument("--rust", nargs="+")
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 4)
    ap.add_argument("--keep", type=Path)
    ap.add_argument("--report", type=Path)
    args = ap.parse_args()

    c_rows = load_rows(args.c)
    workdir = args.keep or Path(tempfile.mkdtemp(prefix="fission-lang-"))
    report = {"functions_c": len(c_rows)}
    for lang, paths, check in (("go", args.go, check_go), ("rust", args.rust, check_rust)):
        if not paths:
            continue
        if shutil.which("go" if lang == "go" else "rustc") is None:
            sys.exit(f"{lang} toolchain not found")
        rows = load_rows(paths)
        common = {k: v for k, v in rows.items() if k in c_rows}
        # Rows printed as declarations only have no body to compile.
        declared_only = {k for k, v in common.items() if "declared, not defined" in v["code"]}
        compiled = {k: v for k, v in common.items() if k not in declared_only}
        results = check(compiled, workdir, args.jobs)
        par = {k: parity(c_rows[k], compiled[k], lang) for k in compiled}
        total = len(compiled)
        summary = {
            "rows": total,
            "declaration_only": len(declared_only),
            "build_ok": sum(r["build"] for r in results.values()),
            "calls_multiset_equal": sum(p["calls_multiset"] for p in par.values()),
            "calls_order_equal": sum(p["calls_order"] for p in par.values()),
            "stores_equal": sum(p["stores"] for p in par.values()),
            "call_sites_c": sum(p["c_calls"] for p in par.values()),
            "call_sites_other": sum(p["other_calls"] for p in par.values()),
            "state_machine_rows": sum("fission_state" in v["code"] for v in compiled.values()),
            "goto_rows_c": sum(bool(re.search(r"\bgoto\b", c_rows[k]["code"])) for k in compiled),
        }
        if lang == "go":
            summary["gofmt_ok"] = sum(r["syntax"] for r in results.values())
            summary["vet_ok"] = sum(r["vet"] for r in results.values())
        errors = Counter(
            re.sub(r"^\S+:\d+:\d+:\s*", "", r["error"] or "")[:80]
            for r in results.values()
            if r["error"]
        )
        summary["top_errors"] = errors.most_common(12)
        mismatched = [
            {"row": f"{k[0]}:{k[1]}", "name": c_rows[k]["name"], **p}
            for k, p in par.items()
            if not (p["calls_multiset"] and p["stores"])
        ]
        summary["parity_mismatches_sample"] = mismatched[:15]
        report[lang] = summary
    text = json.dumps(report, indent=2)
    if args.report:
        args.report.write_text(text)
    print(text)
    if not args.keep:
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    main()
