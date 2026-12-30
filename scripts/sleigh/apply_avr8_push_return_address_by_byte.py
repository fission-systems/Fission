#!/usr/bin/env python3
"""AVR8 calls push the return address one byte at a time, as the hardware does.

CALL, RCALL, ICALL and EICALL push the word address of the next instruction, low byte first,
and decrement SP after each byte. `apply_avr8_flags_stack_and_fmul.py` got the bytes in
order by swapping them into one 2- or 3-byte value and storing that. What is stored is the
same, but every call then carries a tree of shifts and masks over a constant, half of it in
3-byte arithmetic, which no decompiler type has: a function that makes calls printed those
trees before each of them. One shift per byte leaves one constant per byte, which folds and
goes away with the other stores nothing reads.

RCALL to the next instruction (`rcall .`) only makes room on the stack; it pushes the same
bytes.

Usage: apply_avr8_push_return_address_by_byte.py avr8.sinc   (in place; idempotent)
After it, refresh compiled.sha256 and MANIFEST.sha256.json (specs/README.md, "Changing a
spec").
"""
import re
import sys

MARK = "macro pushPC(next) {"

PUSH_2 = (
    """macro pushPC(val) {
	local swapped:2 = (val << 8) | (val >> 8);
	SP = SP - 1;
	*[mem]:2 SP = swapped;
	SP = SP - 1;
}
""",
    """macro pushPC(next) {
	local low:4 = next >> 1;
	*[mem]:1 SP = low:1;
	SP = SP - 1;
	local high:4 = next >> 9;
	*[mem]:1 SP = high:1;
	SP = SP - 1;
}
""",
)
PUSH_3 = (
    """macro pushPC(val) {
	local swapped:3 = (val << 16) | (val & 0xff00) | (val >> 16);
	SP = SP - 2;
	*[mem]:3 SP = swapped;
	SP = SP - 1;
}
""",
    """macro pushPC(next) {
	local low:4 = next >> 1;
	*[mem]:1 SP = low:1;
	SP = SP - 1;
	local middle:4 = next >> 9;
	*[mem]:1 SP = middle:1;
	SP = SP - 1;
	local high:4 = next >> 17;
	*[mem]:1 SP = high:1;
	SP = SP - 1;
}
""",
)
COMMENT = (
    "# The return address is big-endian in memory: the low byte is pushed first.\n",
    "# The return address, a word address, is big-endian in memory: the low byte is pushed\n"
    "# first. `next` is the byte address of the instruction after the call.\n",
)
CALL = re.compile(
    r"^\t(ptr|tmp):\$\(PCBYTESIZE\) = inst_next >> 1;\n\tpushPC\(\1\);\n", re.MULTILINE
)
# CALL, EICALL, ICALL, `rcall .` and RCALL.
CALLS = 5


def patch(text):
    for old, new in (COMMENT, PUSH_2, PUSH_3):
        assert text.count(old) == 1, "expected one: %s" % old.splitlines()[0]
        text = text.replace(old, new)
    text, count = CALL.subn("\tpushPC(inst_next);\n", text)
    assert count == CALLS, "expected %d calls, found %d" % (CALLS, count)
    return text


path = sys.argv[1]
with open(path, encoding="utf-8", newline="") as source:
    before = source.read()
if MARK in before:
    print("already applied")
    sys.exit(0)
with open(path, "w", encoding="utf-8", newline="") as target:
    target.write(patch(before))
print("applied")
