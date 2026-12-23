#!/usr/bin/env python3
"""s390x in the operations of ADR 0036 and plain p-code instead of opaque user operations.

The vector facility: elements as lanes; VECTOR LOAD/STORE MULTIPLE, which moved two registers and no more; base
register 0 of VECTOR GATHER/SCATTER. The general instructions: storage-to-storage moves of every length and with
overlap, strings, and moves of digits. Binary floating point: one rounding in MULTIPLY AND ADD, every rounding
method, and the results and condition codes of conversions to integers.

Usage: apply_s390x_operations.py <languages/s390x>
"""
import re
import sys
from pathlib import Path

from s390x_float import OTHER as FLOAT_OTHER
from s390x_float import SCALAR, VECTOR
from s390x_integer import INTEGER
from s390x_moves import GATHER_ADDRESS, MOVES, multiple_registers, with_subtables
from s390x_operations import declared, rewritten
from s390x_storage import GENERAL, OTHER, storage_constructors
from s390x_string import STRING

FILES = ("main", "general", "bfp", "vector", "hfpdec")
FAMILIES = {
    "general": GENERAL,
    "bfp": SCALAR,
    "vector": (*VECTOR, *INTEGER, *MOVES, *STRING),
    "hfpdec": (*FLOAT_OTHER, *OTHER),
}


def replace_once(pattern, new, text):
    text, found = re.subn(pattern, lambda _: new, text, flags=re.M)
    assert found == 1, pattern
    return text


def main(directory):
    paths = {name: Path(directory, f"s390x_{name}.sinc") for name in FILES}
    texts = {name: path.read_text() for name, path in paths.items()}
    if "define pcodeop lane_add;" in texts["main"]:
        return
    for name, families in FAMILIES.items():
        texts[name] = rewritten(texts[name], families)
    texts["general"] = replace_once(r"(?:^:(?:mvc|clc|nc|oc|xc) BDA6,BDB6[^\n]*\n)+", storage_constructors(), texts["general"])
    texts["vector"] = replace_once(r"^VBD_VRQ_32_10: [^\n]*\n", f"{GATHER_ADDRESS}{multiple_registers()}", with_subtables(texts["vector"]))
    # M3 is bits 16-19 of POPULATION COUNT, not 20-23
    texts["general"] = replace_once(r"b_op16=0xb9e1 & b_nD=8", "b_op16=0xb9e1 & b_nC=8", texts["general"])
    lines, new = declared(list(texts.values()))
    for path, text in zip(paths.values(), new):
        path.write_text(replace_once(r"^(?=macro ccAux)", lines, text) if path == paths["main"] else text)


if __name__ == "__main__":
    main(sys.argv[1])
