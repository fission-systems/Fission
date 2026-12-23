#!/usr/bin/env python3
"""Verify `--lang llvm-ir` output with one or more external LLVM toolchains.

Runs `fission_cli decomp --all --lang llvm-ir --json` on the selected fixtures
and passes every emitted module to `llvm-as` and `opt -passes=verify` from each
`--llvm-bin` directory. External tools are test oracles only (ADR 0037): they
check that the text parses and verifies, not that it matches the binary.

Usage:
    python3 scripts/ci/llvm_ir_version_matrix.py \
        --cli target/debug/fission_cli \
        --llvm-bin /usr/lib/llvm-18/bin \
        --llvm-bin /usr/lib/llvm-22/bin

With no `--llvm-bin`, `llvm-as` and `opt` are taken from PATH. The default
fixtures cover AArch64, ARM32, x86, x86-64, LoongArch, SPARC64 big-endian,
PE, switches and globals; `--fixture` replaces the list.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

DEFAULT_FIXTURES = (
    "crates/fission-sleigh/fixtures/a64_csel_select.so",
    "crates/fission-sleigh/fixtures/x64_pie_relative_switch.elf",
    "crates/fission-sleigh/fixtures/loongarch64_bitops.elf",
    "crates/fission-sleigh/fixtures/i686_cmov_default.elf",
    "crates/fission-sleigh/fixtures/sparc64_stack_args.elf",
    "crates/fission-emulator/fixtures/x64_dyn_printf_malloc.elf",
    "crates/fission-emulator/fixtures/arm32_dyn_arm.elf",
    "crates/fission-emulator/fixtures/win_x64_write.exe",
    "crates/fission-dir/fixtures/global_access_fixture.elf",
)


def fail(message: str, code: int = 2) -> "NoReturn":
    print(f"llvm-ir-version-matrix: {message}", file=sys.stderr)
    raise SystemExit(code)


def llvm_version(llvm_as: Path, timeout: float) -> str:
    try:
        result = subprocess.run(
            [str(llvm_as), "--version"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except OSError as error:
        fail(f"cannot run {llvm_as}: {error}")
    output = result.stdout + result.stderr
    if result.returncode != 0:
        fail(f"{llvm_as} --version failed ({result.returncode}): {output.strip()}")
    match = re.search(r"LLVM version\s+(\S+)", output)
    if match:
        return match.group(1)
    first = next((line.strip() for line in output.splitlines() if line.strip()), "")
    return first or "unknown"


def find_tool(bin_dir: Path | None, name: str) -> Path:
    if bin_dir is not None:
        tool = bin_dir / name
        if not tool.is_file() or not os.access(tool, os.X_OK):
            fail(f"{tool} is missing or not executable")
        return tool
    found = shutil.which(name)
    if found is None:
        fail(
            f"{name} not found on PATH; pass --llvm-bin DIR or set PATH to an LLVM toolchain"
        )
    return Path(found)


def toolchains(raw_bins: list[str], timeout: float) -> list[tuple[str, Path, Path]]:
    if not raw_bins:
        llvm_as = find_tool(None, "llvm-as")
        opt = find_tool(None, "opt")
        return [(llvm_version(llvm_as, timeout), llvm_as, opt)]
    result = []
    for raw in raw_bins:
        bin_dir = Path(raw).expanduser()
        if not bin_dir.is_absolute():
            bin_dir = (Path.cwd() / bin_dir).resolve()
        llvm_as = find_tool(bin_dir, "llvm-as")
        opt = find_tool(bin_dir, "opt")
        result.append((llvm_version(llvm_as, timeout), llvm_as, opt))
    return result


def run_tool(
    tool: Path, args: list[str], ir: str, timeout: float
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(tool), *args],
        input=ir,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def first_line(text: str) -> str:
    for line in text.splitlines():
        line = line.strip()
        if line:
            return line
    return "no error message"


def check_toolchain(
    cli: Path,
    repo_root: Path,
    fixtures: list[Path],
    version: str,
    llvm_as: Path,
    opt: Path,
    timeout: float,
    with_opt: bool,
) -> tuple[int, int]:
    verified = 0
    failed = 0
    print(f"== LLVM {version} ({llvm_as}) ==")
    as_args = ["-", "-o", os.devnull]
    opt_args = ["-passes=verify", "-disable-output", "-"]
    for fixture in fixtures:
        shown = fixture.relative_to(repo_root) if fixture.is_relative_to(repo_root) else fixture
        try:
            decompiled = subprocess.run(
                [
                    str(cli),
                    "--no-db",
                    "decomp",
                    str(shown),
                    "--all",
                    "--lang",
                    "llvm-ir",
                    "--json",
                ],
                cwd=repo_root,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            print(f"FAIL {shown}: fission_cli: {error}", file=sys.stderr)
            failed += 1
            continue
        if decompiled.returncode != 0:
            print(
                f"FAIL {shown}: fission_cli exited {decompiled.returncode}: "
                f"{first_line(decompiled.stderr)}",
                file=sys.stderr,
            )
            failed += 1
            continue
        try:
            body = json.loads(decompiled.stdout)
        except json.JSONDecodeError as error:
            print(f"FAIL {shown}: stdout is not one JSON value: {error}", file=sys.stderr)
            failed += 1
            continue
        data = body.get("data") if isinstance(body, dict) else body
        if not isinstance(data, list):
            print(f"FAIL {shown}: decomp JSON has no data list", file=sys.stderr)
            failed += 1
            continue
        fixture_verified = 0
        fixture_failed = 0
        for row in data:
            if not isinstance(row, dict):
                continue
            code = row.get("code")
            if not isinstance(code, str) or not code.strip():
                continue
            name = row.get("name") or row.get("address") or "?"
            language = row.get("code_language")
            if language not in (None, "llvm-ir"):
                print(
                    f"FAIL {shown} {name}: row code_language is {language!r}, expected 'llvm-ir'",
                    file=sys.stderr,
                )
                fixture_failed += 1
                continue
            ok = True
            for label, tool, args in [("llvm-as", llvm_as, as_args)] + (
                [("opt", opt, opt_args)] if with_opt else []
            ):
                try:
                    result = run_tool(tool, args, code, timeout)
                except (OSError, subprocess.TimeoutExpired) as error:
                    print(f"FAIL {shown} {name}: {label}: {error}", file=sys.stderr)
                    ok = False
                    break
                if result.returncode != 0:
                    print(
                        f"FAIL {shown} {name}: {label}: {first_line(result.stderr)}",
                        file=sys.stderr,
                    )
                    ok = False
                    break
            if ok:
                fixture_verified += 1
            else:
                fixture_failed += 1
        verified += fixture_verified
        failed += fixture_failed
        print(
            f"  {shown}: {fixture_verified} modules verified"
            + (f", {fixture_failed} failed" if fixture_failed else "")
        )
    if verified == 0 and failed == 0:
        print(f"FAIL LLVM {version}: no modules were emitted for any fixture", file=sys.stderr)
        failed += 1
    print(
        f"LLVM {version}: {verified} modules verified, {failed} failed "
        f"({len(fixtures)} fixtures, llvm-as{'+opt' if with_opt else ''})"
    )
    return verified, failed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__.splitlines()[0],
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--cli",
        required=True,
        help="Path to the fission_cli binary (relative paths resolve from the current directory)",
    )
    parser.add_argument(
        "--llvm-bin",
        action="append",
        default=[],
        metavar="DIR",
        help="LLVM bin directory containing llvm-as and opt; repeat for a version matrix",
    )
    parser.add_argument(
        "--fixture",
        action="append",
        default=[],
        metavar="PATH",
        help="Fixture binary to decompile (repeatable; defaults to the checked-in representative set)",
    )
    parser.add_argument(
        "--repo-root",
        default=str(Path(__file__).resolve().parents[2]),
        help="Repository root used as fission_cli's cwd and relative fixture base",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=300.0,
        help="Seconds allowed for each fission_cli or LLVM tool invocation",
    )
    parser.add_argument(
        "--no-opt",
        action="store_true",
        help="Run llvm-as only; skip opt -passes=verify",
    )
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).expanduser().resolve()
    if not repo_root.is_dir():
        fail(f"--repo-root is not a directory: {repo_root}")
    cli = Path(args.cli).expanduser()
    if not cli.is_absolute():
        cli = (Path.cwd() / cli).resolve()
    if not cli.is_file() or not os.access(cli, os.X_OK):
        fail(f"fission_cli is missing or not executable: {cli}")

    raw_fixtures = args.fixture or list(DEFAULT_FIXTURES)
    fixtures: list[Path] = []
    for raw in raw_fixtures:
        fixture = Path(raw).expanduser()
        if not fixture.is_absolute():
            fixture = repo_root / fixture
        if not fixture.is_file():
            fail(f"fixture is missing: {fixture}")
        fixtures.append(fixture.resolve())

    toolchain_list = toolchains(args.llvm_bin, args.timeout)
    total_verified = 0
    total_failed = 0
    for version, llvm_as, opt in toolchain_list:
        verified, failed = check_toolchain(
            cli=cli,
            repo_root=repo_root,
            fixtures=fixtures,
            version=version,
            llvm_as=llvm_as,
            opt=opt,
            timeout=args.timeout,
            with_opt=not args.no_opt,
        )
        total_verified += verified
        total_failed += failed
    print(
        f"SUMMARY: {len(toolchain_list)} toolchain(s), {total_verified} modules verified, "
        f"{total_failed} failed"
    )
    return 1 if total_failed else 0


if __name__ == "__main__":
    sys.exit(main())
