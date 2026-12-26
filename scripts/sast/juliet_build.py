#!/usr/bin/env python3
"""Build the labelled Juliet C/C++ subset used by the SAST measurement plan.

The archive stays outside the repository. This script selects the Linux-buildable
single-file C test cases whose input variant matches the default source catalog,
compiles them with each requested compiler/optimization/debug combination, and
writes a manifest with source labels for the scorer.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

CWE_DIRS = {
    "CWE78": "CWE78_OS_Command_Injection",
    "CWE134": "CWE134_Uncontrolled_Format_String",
    "CWE121": "CWE121_Stack_Based_Buffer_Overflow",
    "CWE242": "CWE242_Use_of_Inherently_Dangerous_Function",
}

SOURCE_TOKENS = ["environment", "file", "connect_socket", "listen_socket", "console"]

FUNC_RE = re.compile(
    r"\b(?:static\s+)?(?:void|int|long|size_t|unsigned\s+int|unsigned\s+long)\s+"
    r"([A-Za-z_]\w*)\s*\([^;{}]*\)\s*\{",
    re.MULTILINE,
)


def matches_filter(cwe: str, name: str) -> bool:
    if cwe == "CWE242":
        return True
    if cwe == "CWE121":
        return any(
            token in name
            for token in ("CWE129_fgets_", "CWE129_connect_socket_", "CWE129_listen_socket_")
        )
    return "__char_" in name and any(f"_{token}_" in name for token in SOURCE_TOKENS)


def source_kind(cwe: str, name: str) -> str:
    if cwe == "CWE242":
        return "stdin"
    if cwe == "CWE121":
        for token in ("fgets", "connect_socket", "listen_socket"):
            if f"CWE129_{token}_" in name:
                return token
        return "unknown"
    for token in SOURCE_TOKENS:
        if f"_{token}_" in name:
            return token
    return "unknown"


def sink_kind(name: str) -> str:
    if "gets" in name and "fgets" not in name:
        return "gets"
    for token in ("system", "popen", "execl", "execlp", "execv", "execvp", "execve",
                  "printf", "fprintf", "vprintf", "vfprintf", "snprintf", "syslog",
                  "memcpy", "memmove", "strcpy", "strcat", "sprintf", "ncpy", "ncat",
                  "cpy", "cat"):
        if f"_{token}_" in name:
            return token
    return "unknown"


def split_for_variant(variant: str) -> str:
    return "tuning" if int(variant) % 2 == 1 else "held_out"


def select_files(juliet_dir: Path, variants: set[str], cwes: list[str]) -> list[dict]:
    selected = []
    for cwe in cwes:
        directory = juliet_dir / "testcases" / CWE_DIRS[cwe]
        if not directory.is_dir():
            raise SystemExit(f"{cwe}: missing directory {directory}")
        for path in sorted(directory.rglob("*.c")):
            name = path.name
            if "w32" in name or "wchar_t" in name:
                continue
            if re.search(r"_[0-9]{2}[a-z]\.c$", name):
                continue
            match = re.search(r"_([0-9]{2})\.c$", name)
            if not match or match.group(1) not in variants:
                continue
            if not matches_filter(cwe, name):
                continue
            try:
                source = path.read_text(errors="replace")
            except OSError as error:
                print(f"warning: cannot read {path}: {error}", file=sys.stderr)
                continue
            functions = [match.group(1) for match in FUNC_RE.finditer(source)]
            bad_functions = [f for f in functions if "bad" in f.lower()]
            good_functions = [f for f in functions if "good" in f.lower()]
            variant = match.group(1)
            selected.append(
                {
                    "cwe": cwe,
                    "testcase": path.stem,
                    "source_file": str(path),
                    "variant": variant,
                    "split": split_for_variant(variant),
                    "source_kind": source_kind(cwe, name),
                    "sink_kind": sink_kind(name),
                    "bad_functions": sorted(set(bad_functions)),
                    "good_functions": sorted(set(good_functions)),
                }
            )
    return selected


def compile_support(
    juliet_dir: Path, out_dir: Path, compiler: str, opt: str, debug: str, flags: list[str]
) -> list[Path]:
    support_dir = juliet_dir / "testcasesupport"
    config_dir = out_dir / "support" / f"{compiler}-{opt}-{debug}"
    config_dir.mkdir(parents=True, exist_ok=True)
    objects = []
    for source_name in ("io.c", "std_thread.c"):
        obj = config_dir / source_name.replace(".c", ".o")
        command = [
            compiler,
            "-c",
            f"-{opt}",
            *flags,
            "-I",
            str(support_dir),
            str(support_dir / source_name),
            "-o",
            str(obj),
        ]
        result = subprocess.run(command, capture_output=True, text=True)
        if result.returncode != 0:
            raise SystemExit(
                f"support compile failed: {' '.join(command)}\n{result.stderr}"
            )
        objects.append(obj)
    return objects


def compile_one(
    entry: dict,
    out_dir: Path,
    juliet_dir: Path,
    compiler: str,
    opt: str,
    debug: str,
    flags: list[str],
    support_objects: list[Path],
) -> dict | None:
    cwe = entry["cwe"]
    variant = entry["variant"]
    debug_tag = debug
    target_dir = out_dir / "bin" / cwe / f"v{variant}" / f"{compiler}-{opt}-{debug_tag}"
    target_dir.mkdir(parents=True, exist_ok=True)
    binary = target_dir / entry["testcase"]
    command = [
        compiler,
        f"-{opt}",
        *flags,
        "-DINCLUDEMAIN",
        "-I",
        str(juliet_dir / "testcasesupport"),
        entry["source_file"],
        *[str(obj) for obj in support_objects],
        "-lpthread",
        "-lm",
        "-o",
        str(binary),
    ]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        return {"entry": entry, "error": result.stderr.strip().splitlines()[-1] if result.stderr else "compile failed"}
    entry = dict(entry)
    entry.update(
        {
            "id": f"{cwe}/{Path(entry['source_file']).stem}/{compiler}-{opt}-{debug_tag}",
            "compiler": compiler,
            "opt": opt,
            "debug": debug == "debug",
            "binary": str(binary),
        }
    )
    return {"entry": entry}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--juliet-dir", required=True, type=Path, help="path to Juliet C/ directory")
    parser.add_argument("--out", required=True, type=Path, help="build output directory")
    parser.add_argument("--compilers", default="gcc,clang")
    parser.add_argument("--opt-levels", default="O0,O2")
    parser.add_argument("--debug-modes", default="no-debug,debug")
    parser.add_argument("--variants", default="01,02,03,04")
    parser.add_argument("--cwes", default="CWE78,CWE134,CWE121,CWE242")
    parser.add_argument("--jobs", type=int, default=min(4, os.cpu_count() or 1))
    parser.add_argument("--limit", type=int, default=0, help="stop after N test cases (smoke only)")
    args = parser.parse_args()

    juliet_dir = args.juliet_dir.resolve()
    if not (juliet_dir / "testcasesupport").is_dir():
        raise SystemExit(f"{juliet_dir}: not a Juliet C directory (missing testcasesupport)")
    out_dir = args.out.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    compilers = [c.strip() for c in args.compilers.split(",") if c.strip()]
    opt_levels = [o.strip() for o in args.opt_levels.split(",") if o.strip()]
    debug_modes = [d.strip() for d in args.debug_modes.split(",") if d.strip()]
    variants = {v.strip() for v in args.variants.split(",") if v.strip()}
    cwes = [c.strip() for c in args.cwes.split(",") if c.strip()]
    for compiler in compilers:
        if shutil.which(compiler) is None:
            raise SystemExit(f"compiler not found: {compiler}")

    entries = select_files(juliet_dir, variants, cwes)
    if args.limit:
        entries = entries[: args.limit]
    if not entries:
        raise SystemExit("no Juliet test cases selected")

    tasks = []
    for compiler in compilers:
        for opt in opt_levels:
            for debug in debug_modes:
                flags = ["-g"] if debug == "debug" else []
                support_objects = compile_support(juliet_dir, out_dir, compiler, opt, debug, flags)
                for entry in entries:
                    tasks.append((entry, compiler, opt, debug, flags, support_objects))

    compiled = []
    failures = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        futures = [
            pool.submit(
                compile_one,
                entry,
                out_dir,
                juliet_dir,
                compiler,
                opt,
                debug,
                flags,
                support_objects,
            )
            for entry, compiler, opt, debug, flags, support_objects in tasks
        ]
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result is None:
                continue
            if "error" in result:
                failures.append(
                    {
                        "testcase": result["entry"]["testcase"],
                        "error": result["error"],
                    }
                )
            else:
                compiled.append(result["entry"])

    compiled.sort(key=lambda item: item["id"])
    manifest = {
        "schema": "fission.sast.juliet-manifest.v1",
        "juliet_dir": str(juliet_dir),
        "selection": {
            "cwes": cwes,
            "variants": sorted(variants),
            "compilers": compilers,
            "opt_levels": opt_levels,
            "debug_modes": debug_modes,
            "split": "odd flow variant = tuning, even = held_out",
        },
        "entries": compiled,
        "failures": sorted(failures, key=lambda item: item["testcase"]),
    }
    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print(
        f"compiled {len(compiled)} binaries ({len(failures)} failures) -> {manifest_path}",
        file=sys.stderr,
    )
    return 0 if compiled else 1


if __name__ == "__main__":
    raise SystemExit(main())
