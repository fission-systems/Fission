#!/usr/bin/env python3
"""End a PA-RISC instruction that branches with the branch.

The `^instruction` constructors pass `nullifyNextCond` on to `nullifyCond` after the instruction,
also when that has branched. An instruction whose last operation is a copy continues with the next
address, so the lift read on after `bv,n r0(rp)` and `b,n target`, and did not decode or start a
block at a conditional target that nothing else reached: `if (fd < 0) return -1;` left neither the
test nor the return in the decompiled code, and the first arm of an `if` ran into the second.

- A delay slot passes the condition on before its conditional branch. On the taken path the
  slot has not nullified (`delayGoto` leaves for the instruction after the target when it has), so
  `nullifyNextCond`, like `nullifyCond` before, is 0. The other path is the same.
- `B`, `BV`, `BE` and `B,GATE` with `,N` branch at once and set `leavesNow`, which leaves out the
  assignment that nothing executed.
- A nullified branch sets `branchExecuted` to 0. Every delay slot does, so this is the value it
  has, but within one function nothing said so.
- A nullified instruction skips to the next address instead of to a label at its own end. The two
  are the same place, but for the last instruction of a block the decompiler finds only the first,
  and it dropped the condition.

Usage: apply_pa_risc_branch_is_last.py <languages/PA-RISC directory>   (edited in place; idempotent)
After it, recompile the PA-RISC slaspecs and refresh compiled.sha256 and
MANIFEST.sha256.json (specs/README.md, "Changing a spec").
"""
import re
import sys
from pathlib import Path

SETS = b" setsNullify   = (11,11) noflow # the parsed instruction nullifies conditionally\n"
LEAVES = b" leavesNow     = (12,12) noflow # the parsed instruction branches without a delay slot\n"

BRANCH = rb"(\tif \([^\n]*\) goto immediateDest;\n)"
PASS = rb"\tnullifyCond=nullifyNextCond;"
DELAYED_OLD = re.compile(BRANCH + PASS + rb"\n?\}")
DELAYED_NEW = re.compile(PASS + rb"\n" + BRANCH + rb"\}")

HEAD = b":^instruction is phase=0 & branchEnable=0 & nullifyEnable=%d & instruction"
PLAIN_OLD = HEAD % 0 + b""" [ phase=1; ] {
	nullifyNextCond=0;
		build instruction;
	nullifyCond=nullifyNextCond;
}
"""
PLAIN_NEW = HEAD % 0 + b""" & passNullify [ phase=1; ] {
	nullifyNextCond=0;
		build instruction;
	build passNullify;
}
"""
NULLIFIED_OLD = HEAD % 1 + b""" [ phase=1; ] {
	local wasNullified = nullifyCond;
	nullifyCond = 0;
	nullifyNextCond=0;
	if (wasNullified) goto <skip>;
		build instruction;
		nullifyCond=nullifyNextCond;
	<skip>	
}
"""
NULLIFIED_NEW = HEAD % 1 + b""" & passNullify [ phase=1; ] {
	local wasNullified = nullifyCond;
	nullifyCond = 0;
	nullifyNextCond=0;
	branchExecuted = 0;
	if (wasNullified) goto inst_next;
		build instruction;
		build passNullify;
}
"""
COMMENT = b"# no branch, no nullify\n"
SUBTABLE = b"""# the instruction decides whether the next one is nullified, unless it has already branched
passNullify: is leavesNow=0 { nullifyCond=nullifyNextCond; }
passNullify: is leavesNow=1 { }

"""

AT_ONCE = re.compile(
    rb"(\n:(?:B|BV|BE|B\^\",GATE\")\^nullifySymForBranch [^\n]*& n=1 [^\n]*\$\(COMMON\)[ \t]*\n)"
    rb"(\t\[ leavesNow = 1; \]\n)?\{"
)


def replace(text, old, new):
    if new not in text:
        assert text.count(old) == 1, old
        text = text.replace(old, new)
    assert text.count(new) == 1, new
    return text


def main():
    directory = Path(sys.argv[1])
    path = directory / "pa-risc.sinc"
    text = path.read_bytes()
    text = replace(text, SETS, SETS + LEAVES) if LEAVES not in text else text
    text = replace(text, COMMENT, SUBTABLE + COMMENT) if SUBTABLE not in text else text
    text = replace(text, PLAIN_OLD, PLAIN_NEW)
    text = replace(text, NULLIFIED_OLD, NULLIFIED_NEW)
    text = DELAYED_OLD.sub(rb"\tnullifyCond=nullifyNextCond;\n\1}", text)
    assert len(DELAYED_NEW.findall(text)) == 6
    path.write_bytes(text)

    path = directory / "pa-riscInstructions.sinc"
    text, count = AT_ONCE.subn(rb"\1\t[ leavesNow = 1; ]\n{", path.read_bytes())
    assert count == 5, count
    path.write_bytes(text)


if __name__ == "__main__":
    main()
