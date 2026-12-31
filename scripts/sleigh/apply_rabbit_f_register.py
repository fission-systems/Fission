#!/usr/bin/env python3
"""Rabbit 2000/3000 (4000/6000 share the file): F is a register whose other bits are kept.

PUSH AF rebuilt F from the four modelled flags, so `pop af ... push af` on a return address, as
sdcc's division helpers do, cleared bits 1, 3, 4 and 5 of its low byte.

Usage: apply_rabbit_f_register.py FILE   (in place; idempotent)
After it, recompile and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import sys

def edit(text, header, old, new):
    """Replace `old` by `new` inside the block that starts at the line `header`; no-op if done."""
    start = text.index("\n" + header) + 1
    end = text.index("\n}", start) + 2
    body = text[start:end]
    if old in new and new in body:
        return text
    if old in body:
        assert body.count(old) == 1, "%s: ambiguous %r" % (header, old)
        body = body.replace(old, new)
    else:
        assert new in body, "%s: unexpected body" % header
    return text[:start] + body + text[end:]


def line(text, old, new):
    """Replace one whole line or block `old` by `new`; no-op if done."""
    if old in new and new in text:
        return text
    if old in text:
        assert text.count(old) == 1, "ambiguous %r" % old
        return text.replace(old, new)
    assert new in text, "anchor not found %r" % old
    return text


def rewrite(text):
    return line(text, "  F = (S_flag << 7) | (Z_flag << 6) | (LV_flag << 2) | C_flag;\n",
                "  F = (F & 0x3a) | (S_flag << 7) | (Z_flag << 6) | (LV_flag << 2) | C_flag;\n")


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, newline="") as f:
        text = f.read()
    text = rewrite(text)
    with open(path, "w", newline="") as f:
        f.write(text)
