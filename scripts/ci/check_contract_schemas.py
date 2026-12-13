#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Validate the public contract schemas against real CLI responses."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]
PE = "crates/fission-loader/testdata/x64_pdb_struct_test.exe"
ELF = "crates/fission-dir/testdata/ground_truth_fixture.elf"
SHARED = "crates/fission-sleigh/testdata/a64_csel_select.so"
QUOTIENT = "crates/fission-quotient/testdata/quotient_fixture.elf"
QUOTIENT_A64 = "crates/fission-quotient/testdata/quotient_fixture_aarch64.elf"
CONCOLIC = "crates/fission-emulator/testdata/x64_concolic_branch_sys.elf"
WIN_EXE = "crates/fission-emulator/testdata/win_x64_write.exe"
SEH_EXE = "crates/fission-loader/testdata/x64_seh_guarded_test.exe"
HLE_MISS = "crates/fission-fuzz/testdata/hle_miss_x64.elf"
SEGV_GRANT = "crates/fission-causal/testdata/x64_segv_grant.elf"
FID_DIR = "crates/fission-decompiler/testdata"
LIST_IMPORTS = "crates/fission-script/examples/list_imports.rhai"
DWARF5 = "crates/fission-loader/testdata/x64_dwarf5_strx.elf"
DYN_ELF = "crates/fission-loader/testdata/x64_dyn_puts.elf"
INDIRECT = "crates/fission-emulator/testdata/indirect_dispatch_x64.elf"
SWITCH = "crates/fission-sleigh/testdata/x64_pie_relative_switch.elf"
PLANTED = "crates/fission-fuzz/testdata/planted_x64.elf"


def invoke(cli: str, *args: str, status: int = 0) -> dict:
    result = subprocess.run(
        [cli, *args], capture_output=True, text=True, cwd=ROOT, timeout=60,
    )
    if result.returncode != status:
        raise RuntimeError(f"{args}: expected exit {status}, got {result.returncode}\n{result.stderr}")
    return json.loads(result.stdout)


def check(cli: str) -> None:
    for command, cases in (
        ("info", [(PE,), (PE, "--sections"), (PE, "--identity"), (ELF, "--imports"),
                  (SHARED, "--exports")]),
        ("list", [(PE,), (ELF,)]),
        # A whole read, and one cut short at the end of its section.
        ("hex", [(SHARED, "--addr", "0x10414", "--count", "16"),
                 (SHARED, "--addr", "0x10414", "--count", "1048576")]),
        ("decomp", [(PE, "--addr", "0x140001040"), (PE, "--all"),
                    (PE, "--all", "--benchmark")]),
        # One case per status the payload can carry.
        ("quotient", [(QUOTIENT, "--name", "auth_step"), (QUOTIENT_A64, "--name", "auth_step"),
                      (QUOTIENT, "--name", "split_step"),
                      (QUOTIENT, "--name", "counter_step", "--max-states", "4"),
                      (QUOTIENT, "--name", "latch_step", "--conflict-budget", "0"),
                      (QUOTIENT, "--name", "clock_step")]),
    ):
        schema = invoke(cli, "schema", command)
        Draft202012Validator.check_schema(schema)
        committed = json.loads((ROOT / f"docs/schemas/cli-{command}-data.v1.schema.json").read_text())
        committed.pop("$schema")
        if schema["properties"]["data"] != committed:
            raise RuntimeError(f"{command}: CLI schema differs from the committed schema")
        validator = Draft202012Validator(schema)
        for case in cases:
            result = invoke(cli, "--contract", "v1", "--no-db", command, *case, "--json")
            validator.validate(result)
        selector = {"decomp": ("--all",), "quotient": ("--addr", "0x1000"),
                    "hex": ("--addr", "0x0")}.get(command, ())
        error = invoke(
            cli, "--contract", "v1", command, "missing-fission-fixture.elf",
            *selector, "--json", status=3,
        )
        validator.validate(error)
        if error["ok"]:
            raise RuntimeError(f"{command}: missing input succeeded")
        if command == "decomp":
            partial = copy.deepcopy(result)
            partial["ok"] = False
            partial["error"] = {"code": "partial_failure", "kind": "partial",
                                "message": "sample item failed", "retryable": False}
            rows = partial["data"]["functions"]
            rows[0].pop("code")
            rows[0]["error"] = "sample item failed"
            validator.validate(partial)
        if command == "hex":
            if result["data"]["length"] >= result["data"]["requested"]:
                raise RuntimeError("hex: the oversized read was not cut short")
            if [w["code"] for w in result["warnings"]] != ["truncated_at_section_end"]:
                raise RuntimeError(f"hex: short read not in envelope warnings: {result['warnings']}")
            unmapped = invoke(
                cli, "--contract", "v1", "--no-db", "hex", SHARED,
                "--addr", "0xffffffffff000000", "--json", status=3,
            )
            validator.validate(unmapped)
            if unmapped["error"]["code"] != "address_unmapped":
                raise RuntimeError(f"hex: unmapped address gave {unmapped['error']}")
        if command == "quotient":
            # A status the contract does not define must not validate: a
            # reader branches on `kind` to know how far the claim reaches.
            claim = copy.deepcopy(result)
            claim["data"]["status"] = {"kind": "proved", "horizon": 4}
            if validator.is_valid(claim):
                raise RuntimeError("quotient: an undefined status kind was accepted")
        broken = copy.deepcopy(result)
        broken["data"] = True
        if validator.is_valid(broken):
            raise RuntimeError(f"{command}: payload type drift was not detected")
        print(f"{command}: checked {len(cases)} success responses, a CLI error, and a rejected mutation")


def check_more(cli: str, scratch: Path) -> None:
    """The commands whose schemas came with the B1 checklist item: one case
    per output form, a CLI error where the command takes an input file, and
    a rejected mutation."""
    fid = scratch / "fid"
    invoke(cli, "fid", "build", f"{FID_DIR}/fid_library.a", "-o", str(fid), "--name", "fidtest",
           "--library", "fixture-lib", "--version", "1", "--json")
    program = f"{FID_DIR}/fid_program_stripped.elf"
    index = str(scratch / "similar-index.json")
    every_field = scratch / "every_field.rhai"
    every_field.write_text('emit(#{ kind: "note", message: "m", severity: "info", address: 0x10414, '
                           'data: #{ n: 1 } });\nemit(#{ kind: "bare" });\n')
    srd = [str(scratch / "left.srd"), str(scratch / "right.srd")]
    for stdin, out in zip("AB", srd):
        subprocess.run([cli, "sandbox", CONCOLIC, "--stdin-mock", stdin, "--srd-out", out],
                       check=True, capture_output=True, cwd=ROOT, timeout=120)
    traces = [str(scratch / "first-trace.json"), str(scratch / "second-trace.json")]
    for trace, argv in zip(traces, ([], ["--", "other"])):
        subprocess.run([cli, "sandbox", INDIRECT, "--json", "--indirect-trace-out", trace, *argv],
                       check=True, capture_output=True, cwd=ROOT, timeout=120)
    store = str(scratch / "evidence.json")
    dispatch = next(row["address"] for row in invoke(cli, "list", INDIRECT, "--json")
                    if row["name"] == "dispatch_call")
    # `fuzz` exists only in a build with `--features fuzz`; CI's build lacks
    # it, so there the check is the served schema and the failure envelope.
    probe = subprocess.run([cli, "--contract", "v1", "fuzz", HLE_MISS, "--stdin", "--execs", "1", "--json"],
                           capture_output=True, text=True, cwd=ROOT, timeout=60)
    fuzz_built = json.loads(probe.stdout)["ok"]
    sig = ("--signature-path", str(fid))
    # (command, success cases as full argv after `--contract v1`, argv of a
    # missing-input failure or None)
    table = (
        ("languages", [("languages",), ("languages", "--processor", "arm")], None),
        ("resources", [("--signature-path", "crates/fission-cli/tests/json_contracts", "resources", "status"),
                       ("resources", "notices")], None),
        ("search", [("search", SHARED, "--text", "sel"), ("search", ELF, "--value", "0x5"),
                    ("search", ELF, "--text", "hello, fixture", "--xrefs")],
         ("search", "missing-fission-fixture.elf", "--text", "x")),
        ("patch", [("patch", SHARED, "--addr", "0x10414", "--bytes", "1f2003d5"),
                   ("patch", SHARED, "--addr", "0x10414", "--bytes", "1f2003d5",
                    "--output", str(scratch / "patched.so"))],
         ("patch", "missing-fission-fixture.elf", "--addr", "0x0", "--bytes", "90")),
        ("call", [("call", ELF, "--addr", "0x2014f0", "--arg", "5"),
                  ("call", ELF, "--addr", "0x201580", "--arg", "0x202698", "--stub-calls", "0"),
                  ("call", ELF, "--addr", "0x201640", "--stub-calls", "0"),
                  ("call", CONCOLIC, "--addr", "0x400078"),
                  ("call", CONCOLIC, "--addr", "0x400078", "--stub-calls", "0")],
         ("call", "missing-fission-fixture.elf", "--addr", "0x0")),
        ("identify", [("identify", SHARED), (*sig, "identify", program),
                      (*sig, "identify", program, "--function", "0x2011e0"),
                      ("identify", ELF, "--function", "0x201510"),
                      ("identify", SHARED, "--function", "0x103dc")],
         ("identify", "missing-fission-fixture.elf")),
        ("similar", [("similar", SHARED), ("similar", SHARED, "--function", "0x103dc"),
                     ("similar", SHARED, "--update-index", index),
                     ("similar", ELF, "--update-index", index),
                     ("similar", ELF, "--index", index, "--function", "0x2014f0")],
         ("similar", "missing-fission-fixture.elf")),
        ("script", [("script", "run", SHARED, "--script", str(every_field)),
                    ("script", "run", WIN_EXE, "--script", LIST_IMPORTS)],
         ("script", "run", "missing-fission-fixture.elf", "--script", LIST_IMPORTS)),
        ("inventory", [("inventory", "program-metadata", SHARED), ("inventory", "program-metadata", PE),
                       ("inventory", "program-metadata", "crates/fission-loader/testdata/x64_dyn_puts.elf")],
         ("inventory", "program-metadata", "missing-fission-fixture.elf")),
        ("raw-pcode", [("raw-pcode", SHARED, "--addr", "0x10414"), ("raw-pcode", PE, "--addr", "0x140001040")],
         ("raw-pcode", "missing-fission-fixture.elf", "--addr", "0x0")),
        ("pcode-topology", [("pcode-topology", SHARED, "--addr", "0x10414"),
                            ("pcode-topology", PE, "--addr", "0x140001040")],
         ("pcode-topology", "missing-fission-fixture.elf", "--addr", "0x0")),
        ("pcode-stages", [("pcode-stages", SHARED, "--addr", "0x10414"), ("pcode-stages", ELF, "--addr", "0x201590")],
         ("pcode-stages", "missing-fission-fixture.elf", "--addr", "0x0")),
        ("nir-stats", [("nir-stats", SHARED, "--addr", "0x10414"), ("nir-stats", ELF, "--addr", "0x201590")],
         ("nir-stats", "missing-fission-fixture.elf", "--addr", "0x0")),
        ("leads", [("leads", SEGV_GRANT), ("leads", SEH_EXE, "--source", "malloc:ret")],
         ("leads", "missing-fission-fixture.elf")),
        ("sandbox", [("sandbox", CONCOLIC, "--stdin-mock", "B", "--sym-explore", "--find", "0x4000a2",
                      "--avoid", "0x4000ab"),
                     ("sandbox", CONCOLIC, "--stdin-mock", "A", "--ttd-record", "1", "--ttd-seek", "8",
                      "--ttd-read", "0x400078:4", "--coverage", "--taint"),
                     ("sandbox", HLE_MISS, "--max-hle-misses", "100", "--max-unimpl-events", "100"),
                     ("sandbox", WIN_EXE), ("sandbox", "--srd-diff", *srd)],
         ("sandbox", "missing-fission-fixture.elf")),
        ("api", [("api", "memcpy"), ("api", "CreateFileW")], None),
        # Installed, then unchanged, then a would-be install over nothing.
        ("skill", [("skill", "--install", "--dir", str(scratch / "skills")),
                   ("skill", "--install", "--dir", str(scratch / "skills")),
                   ("skill", "--install", "--dir", str(scratch / "skills-dry"), "--dry-run")], None),
        ("types", [("types", DWARF5), ("types", PE)], ("types", "missing-fission-fixture.elf")),
        ("whatis", [("whatis", DWARF5, "--addr", "0x201140"), ("whatis", ELF, "--addr", "0x202698"),
                    ("whatis", DYN_ELF, "--addr", "0x1001128")],
         ("whatis", "missing-fission-fixture.elf", "--addr", "0x0")),
        ("fid", [("fid", "build", f"{FID_DIR}/fid_library.a", "-o", str(scratch / "fid-a"), "--name", "a",
                  "--library", "fixture-lib", "--version", "1"),
                 ("fid", "build", f"{FID_DIR}/fid_library.a", "Cargo.toml", "-o", str(scratch / "fid-b"))],
         ("fid", "build", "missing-fission-fixture.elf", "-o", str(scratch / "fid-c"))),
        ("evidence", [("evidence", "import", INDIRECT, traces[0], "--store", store),
                      ("evidence", "import", INDIRECT, *traces, "--store", store),
                      ("evidence", "explain", INDIRECT, "--addr", dispatch, "--store", store),
                      ("evidence", "explain", SWITCH, "--addr", "0x1000", "--store", store)],
         ("evidence", "explain", "missing-fission-fixture.elf", "--addr", "0x0", "--store", store)),
        ("fuzz", [("fuzz", PLANTED, "--name", "parse", "--execs", "20000", "--stop-on-crash"),
                  ("fuzz", PLANTED, "--stdin", "--execs", "3000", "--seed", "7", "--out", str(scratch / "fuzz-out")),
                  ("fuzz", PLANTED, "--addr", "0x401000", "--arg", "ptr", "--arg", "len", "--arg", "0x10",
                   "--execs", "300", "--feedback", "none"),
                  ("fuzz", HLE_MISS, "--stdin", "--execs", "200", "--feedback", "random")] if fuzz_built else [],
         ("fuzz", "missing-fission-fixture.elf", "--stdin") if fuzz_built else None),
    )
    no_db = {"search", "patch", "identify", "similar", "raw-pcode", "pcode-topology", "pcode-stages",
             "nir-stats", "leads", "types", "whatis"}
    for command, cases, missing in table:
        schema = invoke(cli, "schema", command)
        Draft202012Validator.check_schema(schema)
        committed = json.loads((ROOT / f"docs/schemas/cli-{command}-data.v1.schema.json").read_text())
        committed.pop("$schema")
        if schema["properties"]["data"] != committed:
            raise RuntimeError(f"{command}: CLI schema differs from the committed schema")
        validator = Draft202012Validator(schema)
        result = None
        for case in cases:
            extra = ("--no-db",) if command in no_db else ()
            result = invoke(cli, "--contract", "v1", *case, *extra, "--json")
            validator.validate(result)
        if missing is not None:
            error = invoke(cli, "--contract", "v1", *missing, "--json", status=3)
            validator.validate(error)
            if error["ok"]:
                raise RuntimeError(f"{command}: missing input succeeded")
        if result is None:
            # Not compiled in: the failure envelope still conforms.
            error = invoke(cli, "--contract", "v1", *probe.args[3:], status=probe.returncode)
            validator.validate(error)
            if error["ok"] or "data" in error:
                raise RuntimeError(f"{command}: a build without it returned data")
            print(f"{command}: not in this build; checked the served schema and its failure envelope")
            continue
        broken = copy.deepcopy(result)
        broken["data"] = True
        if validator.is_valid(broken):
            raise RuntimeError(f"{command}: payload type drift was not detected")
        print(f"{command}: checked {len(cases)} success responses"
              f"{', a CLI error' if missing else ''}, and a rejected mutation")


if __name__ == "__main__":
    cli_path = str(Path(sys.argv[1]).resolve())
    check(cli_path)
    with tempfile.TemporaryDirectory(prefix="fission-contract-schemas-") as scratch:
        check_more(cli_path, Path(scratch))
