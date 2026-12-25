#!/usr/bin/env python3
"""Pick the packages one of N parallel test jobs builds and runs.

`nextest --partition count:K/N` divides the tests, but every job still compiles
all of them. Dividing the packages divides the compilation too. It cannot
divide one package, so it helps only a set that is not mostly fission-cli
(select_affected_crates.py).

    split_packages.py K/N PACKAGE...    prints part K, one package per line
"""

from __future__ import annotations

import re
import sys

# Cargo unifies features over the packages of one command. fission-cli turns on
# features of the others, and some of their tests exist only with those, so
# they are built with it. test_split_packages.py compares this with the
# manifests.
WITH_CLI = {
    "fission-analysis-kernel",
    "fission-cli",
    "fission-debug-native",
    "fission-dynamic",
    "fission-script",
}

# CPU seconds to compile a package's own test targets and run them, measured on
# 4 cores on 2026-12-22 (`cargo test --no-run --timings` and nextest's JUnit
# report); smaller packages are left out. The values only balance the parts: a
# stale one makes a part longer and never drops a test.
# Updated 2026-12-25 after #2975 (.sla loading) cut fission-emulator nearly in
# half while leaving fission-dir + fission-sleigh stacked in core 3/3 (runs
# 51767015305: 650/449/782 s, 51774491920: 504/301/584 s).
SECONDS = {
    "fission-sleigh": 755,
    "fission-dir": 700,
    "fission-emulator": 660,
    "fission-cli": 600,
    "fission-pcode": 250,
    "fission-midend-normalize": 215,
    "fission-solver": 165,
    "fission-loader": 130,
    "fission-dynamic": 115,
    "xtask": 105,
    "fission-signatures": 95,
    "fission-decompiler": 90,
    "fission-midend-structuring": 85,
    "fission-fuzz": 80,
    "fission-sleigh-specs": 70,
    "fission-static": 70,
    "fission-wasm": 65,
    "fission-midend-ssa": 65,
    "fission-sym": 55,
    "fission-slacomp": 45,
    "fission-core": 45,
    "fission-causal": 40,
}
DEFAULT_SECONDS = 25


def seconds(names: set[str]) -> int:
    return sum(SECONDS.get(name, DEFAULT_SECONDS) for name in names)


def inseparable(names: set[str]) -> list[set[str]]:
    """The groups to place: fission-cli's first, then the longest first."""
    together = names & WITH_CLI
    single = sorted(names - together, key=lambda name: (-seconds({name}), name))
    return [group for group in (together, *({name} for name in single)) if group]


def package_part(packages: set[str] | list[str], part: int, parts: int) -> list[str]:
    """Part `part` of `parts`; part 1 holds fission-cli and WITH_CLI."""
    if not 1 <= part <= parts:
        raise ValueError(f"no part {part} of {parts}")
    groups = inseparable(set(packages))
    if len(groups) < parts:
        raise ValueError(f"{len(set(packages))} packages do not fill {parts} parts")
    split: list[set[str]] = [set() for _ in range(parts)]
    for group in groups:
        min(split, key=seconds).update(group)
    return sorted(split[part - 1])


def main(argv: list[str]) -> int:
    match = re.fullmatch(r"([1-9])/([1-9])", argv[0]) if argv else None
    if not match:
        print("usage: split_packages.py K/N PACKAGE...", file=sys.stderr)
        return 2
    try:
        print("\n".join(package_part(argv[1:], int(match[1]), int(match[2]))))
    except ValueError as error:
        print(f"split_packages.py: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
