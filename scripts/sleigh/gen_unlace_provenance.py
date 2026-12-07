#!/usr/bin/env python3
"""Regenerate the Unlace SLEIGH import's licence and provenance files.

Usage: gen_unlace_provenance.py UNLACE_CHECKOUT   (run from the repository root)

UNLACE_CHECKOUT is a checkout of coleleavitt/unlace at the snapshot that
crates/fission-sleigh/specs/MANIFEST.sha256.json names in its `source_path`s.
The script writes, under crates/fission-resources/data/licenses/sleigh/unlace/:

- LICENSE: Unlace's top-level licence, verbatim.
- NOTICE: Unlace's own header, every processor section of Unlace's NOTICE that
  names an imported processor, and the kuna/Ghidra notice, all verbatim.
- VAX/LICENSE: the BSD-3-Clause notice Unlace's VAX README gives for the MAME
  table its generator reads.
- PROVENANCE.md: for every imported processor, the licence texts that cover it
  and what the snapshot itself says about where the processor came from.

It records only what the snapshot states; it infers no licence. A processor
whose snapshot directory has a licence file must already have that file
copied beside NOTICE under the processor's name (the import did that).
"""
import json
import os
import re
import subprocess
import sys

SPECS = "crates/fission-sleigh/specs"
OUT = "crates/fission-resources/data/licenses/sleigh/unlace"
SOURCE_PREFIX = "coleleavitt/unlace@"
STATEMENT = re.compile(
    r"unlace|written in this repository|clean-room|no prior|copied|not opened|not consulted|"
    r"licen[cs]e|apache|bsd|\bmit\b|gpl|extracted|taken from|derived|adapted|vendored|vendors|"
    r"generated (?:from|by)",
    re.I,
)
MAX_PARAGRAPHS = 3
MAX_QUOTE = 500
CONFLICT_MARKER = re.compile(r"^(<{7}|\|{7}|={7}|>{7})( |$)")
BROKEN_NOTE = (
    "\n[The snapshot's NOTICE breaks off here, mid-sentence, where another processor's"
    "\nsection and a merge-conflict marker line begin. The licence text is in {proc}/"
    "\nbeside this file, copied from the snapshot.]"
)


def imported_processors():
    manifest = json.load(open(f"{SPECS}/MANIFEST.sha256.json"))
    snapshot, procs = None, set()
    for entry in manifest["files"]:
        src = entry.get("source_path", "")
        if not src.startswith(SOURCE_PREFIX):
            continue
        rev, path = src[len(SOURCE_PREFIX):].split(":", 1)
        snapshot = snapshot or rev
        if rev != snapshot:
            sys.exit(f"two Unlace snapshots in the manifest: {snapshot} and {rev}")
        procs.add(path.split("Processors/")[1].split("/")[0])
    return snapshot, sorted(procs, key=str.lower)


def compile_only():
    lines = open(f"{SPECS}/compile-only-processors.txt").read().splitlines()
    return {l.strip() for l in lines if l.strip() and not l.startswith("#")}


def executable_entries():
    """{processor: [entry_id, ...]} from executable-imported-entries.txt."""
    out = {}
    for line in open(f"{SPECS}/executable-imported-entries.txt").read().splitlines():
        entry = line.split("#", 1)[0].strip()
        if entry:
            proc, entry_id = entry.split("/", 1)
            out.setdefault(proc, []).append(entry_id)
    return out


def paragraphs(text):
    return [p for p in re.split(r"\n\s*\n", text) if p.strip()]


def notice_sections(notice, procs):
    """Unlace NOTICE paragraphs that start with `specs/Ghidra/Processors/<P> `, in file order."""
    out = []
    for para in paragraphs(notice):
        # The snapshot's NOTICE has merge residue: one section runs into the
        # next without a blank line, followed by a `|||||||` marker line. Split
        # at every section start and drop marker lines, saying so.
        chunks, broken = [], False
        for line in para.splitlines():
            if CONFLICT_MARKER.match(line):
                broken = True
                continue
            if line.startswith("specs/Ghidra/Processors/") or not chunks:
                chunks.append([])
            chunks[-1].append(line)
        for i, chunk in enumerate(chunks):
            m = re.match(r"specs/Ghidra/Processors/([^/ ]+)[ /]", chunk[0])
            if not (m and m.group(1) in procs and "vendors" in chunk[0]):
                continue
            text = "\n".join(chunk).rstrip()
            if broken and len(chunks) > 1 and i < len(chunks) - 1:
                text += BROKEN_NOTE.format(proc=m.group(1))
            out.append((m.group(1), text))
    return out


def kuna_notice(notice):
    """From the `kuna` heading through the Ghidra attribution it reproduces."""
    lines = notice.splitlines()
    start = lines.index("kuna")
    end = next(i for i in range(start, len(lines)) if lines[i].strip() == "LICENSE)")
    return "\n".join(lines[start : end + 1])


def quote(para):
    text = " ".join(para.split())
    if len(text) > MAX_QUOTE:
        text = text[:MAX_QUOTE].rsplit(" ", 1)[0] + " [...]"
    return text


def upstream_statement(unlace, proc):
    """(where, [quoted paragraphs]) of the snapshot's own provenance statements."""
    readme = f"{unlace}/specs/Ghidra/Processors/{proc}/README.md"
    if os.path.exists(readme):
        hits = [
            quote(p)
            for p in paragraphs(open(readme).read())
            if not p.lstrip().startswith(("#", "```")) and STATEMENT.search(p)
        ]
        return "README.md", hits[:MAX_PARAGRAPHS]
    langs = f"{unlace}/specs/Ghidra/Processors/{proc}/data/languages"
    for name in sorted(os.listdir(langs)):
        if name.endswith(".slaspec"):
            head = []
            for line in open(f"{langs}/{name}"):
                if not line.startswith("#"):
                    break
                head.append(line[1:].strip())
            return f"data/languages/{name}, header comment (no README)", [quote(" ".join(head))]
    return "no README", []


# GPL-licensed software a README may name as a source: GNU binutils (its opcode
# tables and CGEN descriptions) and GCC. A README that names it only in passing
# ("binutils has no decoder for it") is quoted too, so the record shows every
# mention and the reader judges it; missing one is the error to avoid.
GPL_SOURCE = re.compile(r"\bGPL\b|binutils|\bCGEN\b|\bGCC\b")
NOT_COPIED = re.compile(r"no (?:[\w-]+ ){0,3}text|not copied|nothing was copied", re.I)
# Data a README says was extracted from LLVM, which is Apache-2.0 WITH
# LLVM-exception, not Unlace's plain Apache-2.0.
LLVM_SOURCE = re.compile(r"\bLLVM\b")
DERIVED = re.compile(r"\b(?:extracted|taken|generated|derived) (?:from|with)\b", re.I)


def readme_sentences(unlace, proc):
    """The sentences of the processor's README.md, outside code blocks and tables."""
    readme = f"{unlace}/specs/Ghidra/Processors/{proc}/README.md"
    if not os.path.exists(readme):
        return []
    sentences = []
    for block in re.split(r"\n\s*\n|\n(?=\s*(?:[-*|#]|\d+\.)\s)", open(readme).read()):
        if block.lstrip().startswith(("```", "|")):
            continue
        text = " ".join(block.split()).lstrip("-*# ")
        sentences += re.split(r"(?<=[.;])\s+(?=[A-Z*`])", text)
    return sentences


def gpl_statements(unlace, proc):
    """(says_not_copied, [quoted sentences]) of the README's GPL-source mentions.

    The sentences that name a GPL source and say no text was copied, if
    there are any; otherwise every sentence that names one, so the record
    shows what the snapshot says and nothing more.
    """
    mentions = [s for s in readme_sentences(unlace, proc) if GPL_SOURCE.search(s)]
    not_copied = [s for s in mentions if NOT_COPIED.search(s)]
    if not_copied:
        return True, [quote(s) for s in not_copied]
    return False, [quote(s) for s in mentions[:MAX_PARAGRAPHS]]


def llvm_statements(unlace, proc):
    """(says_not_copied, [quoted sentences]) of the README's LLVM-source statements.

    The sentences that say something was taken from LLVM, and, when the
    README also says nothing was copied from it, those sentences first.
    """
    mentions = [s for s in readme_sentences(unlace, proc) if LLVM_SOURCE.search(s)]
    not_copied = [s for s in mentions if NOT_COPIED.search(s)]
    derived = [s for s in mentions if DERIVED.search(s) and s not in not_copied]
    return bool(not_copied), [quote(s) for s in (not_copied + derived)[:MAX_PARAGRAPHS]]


def vax_bsd(unlace):
    text = open(f"{unlace}/specs/Ghidra/Processors/VAX/README.md").read()
    m = re.search(r"\n((?:    .*\n)*?    Copyright \(c\) AJR\n(?:    .*\n?)+)", text)
    if not m:
        sys.exit("VAX README: BSD-3-Clause block not found")
    return "\n".join(l[4:] for l in m.group(1).rstrip().splitlines()) + "\n"


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    unlace = sys.argv[1]
    snapshot, procs = imported_processors()
    head = subprocess.check_output(["git", "-C", unlace, "rev-parse", "HEAD"], text=True).strip()
    if head != snapshot:
        sys.exit(f"{unlace} is at {head}, the manifest names {snapshot}")
    excluded = compile_only()
    runnable = executable_entries()
    notice = open(f"{unlace}/NOTICE").read()
    ordered = notice_sections(notice, set(procs))
    sections = {proc for proc, _ in ordered}

    with open(f"{unlace}/LICENSE", "rb") as src, open(f"{OUT}/LICENSE", "wb") as dst:
        dst.write(src.read())

    os.makedirs(f"{OUT}/VAX", exist_ok=True)
    open(f"{OUT}/VAX/LICENSE", "w").write(vax_bsd(unlace))

    header = "\n".join(notice.splitlines()[:5])
    body = [
        f"SLEIGH specifications imported from coleleavitt/unlace, snapshot {snapshot}.",
        "Unlace's licence (Apache-2.0) is LICENSE beside this file. The notices below are",
        "reproduced verbatim from that snapshot's NOTICE: its own header, the section of",
        "every imported processor that has one, and the kuna notice. Licence texts of",
        "processors with their own licence are beside this file under the processor's",
        "name; PROVENANCE.md lists, for every imported processor, which texts cover it.",
        "",
        header,
        "",
    ]
    for _, para in ordered:
        body += [para, ""]
    llvm = {proc: llvm_statements(unlace, proc) for proc in procs}
    llvm = {proc: found for proc, found in llvm.items() if found[1]}
    derived = [proc for proc, (not_copied, _) in llvm.items() if not not_copied]
    if derived:
        body += [
            "Material from the LLVM Project. The snapshot's NOTICE has no section for it; the",
            "processors below state in their README.md that data in them was taken from",
            "LLVM, which is licensed under the Apache License v2.0 with LLVM Exceptions",
            "(https://llvm.org/LICENSE.txt). The Apache-2.0 text is LICENSE beside this file;",
            "PROVENANCE.md quotes each statement.",
            "",
        ]
        body += [f"- {proc}" for proc in derived] + [""]
    body.append(kuna_notice(notice))
    open(f"{OUT}/NOTICE", "w").write("\n".join(body) + "\n")

    doc = [
        "# Unlace SLEIGH import: provenance per processor",
        "",
        f"Snapshot: coleleavitt/unlace `{snapshot}`. Generated by",
        "`scripts/sleigh/gen_unlace_provenance.py` from that snapshot; edit the script, not this file.",
        "",
        "Every processor is covered by Unlace's licence (`LICENSE`, Apache-2.0) and the notices in",
        "`NOTICE`. Licence texts listed under a processor are its own, copied from the snapshot.",
        "*Statement* quotes the snapshot's own description of where the processor came from",
        "(up to three README paragraphs that say so, shortened); nothing here is inferred.",
        "*GPL sources* appears where the snapshot's README names GPL-licensed software (GNU",
        "binutils opcode tables, CGEN descriptions, GCC, a simulator). It quotes the README's",
        "statement that no GPL text was copied, or, where the README has none, every sentence that",
        "names the software, including those that only mention it. Fission has not checked such a",
        "statement against the GPL sources; it is the snapshot author's.",
        "*LLVM-derived data* appears where the README says data was taken from LLVM (Apache-2.0",
        "with LLVM Exceptions) and does not say that nothing was copied; `NOTICE` lists those",
        "processors. *LLVM sources* quotes a README's statement that nothing was copied from LLVM.",
        "",
        "*Runtime status* is `executable_candidate` when at least one of the processor's entries",
        "runs (`crates/fission-sleigh/specs/executable-imported-entries.txt`, each with the",
        "execution oracle that runs it); *Executable entries* names them, and the processor's",
        "other entries stay compile-only. Runtime status limits which languages Fission selects",
        "and executes. It does not limit",
        "distribution: the `fission-sleigh-specs` build script packs every file under",
        "`crates/fission-sleigh/specs/languages/`, compile-only processors included, into the",
        "binaries that embed the spec tree (`fission_cli` among them).",
        "",
    ]
    missing = []
    for proc in procs:
        entries = [] if proc in excluded else runnable.get(proc, [])
        status = "executable_candidate" if entries else "registered_compile_only"
        own = []
        if os.path.isdir(f"{OUT}/{proc}"):
            own = [f"{proc}/{n}" for n in sorted(os.listdir(f"{OUT}/{proc}"))]
        src_dir = f"{unlace}/specs/Ghidra/Processors/{proc}"
        upstream_files = sorted(
            n for n in os.listdir(src_dir) if re.search(r"licen[cs]e|notice|copying", n, re.I)
        )
        for name in upstream_files:
            if not any(o.split("/", 1)[1] == name for o in own):
                missing.append(f"{proc}/{name}")
        where, statements = upstream_statement(unlace, proc)
        doc.append(f"## {proc}")
        doc.append("")
        doc.append(f"- Runtime status: `{status}`")
        if entries:
            listed = ", ".join(f"`{e}`" for e in entries)
            doc.append(f"- Executable entries: {listed} (every other entry is compile-only)")
        doc.append(f"- Snapshot path: `specs/Ghidra/Processors/{proc}`")
        texts = ["`LICENSE`"] + [f"`{o}`" for o in own]
        doc.append(f"- Licence texts: {', '.join(texts)}")
        doc.append(f"- NOTICE section: {'yes' if proc in sections else 'none in the snapshot'}")
        if statements:
            doc.append(f"- Statements ({where}):")
            doc += [f"  - \"{q}\"" for q in statements]
        else:
            doc.append(f"- Statements: none in the snapshot ({where})")
        not_copied, gpl = gpl_statements(unlace, proc)
        if not_copied:
            doc.append("- GPL sources: read, not copied, as the snapshot's README.md states:")
        elif gpl:
            doc.append(
                "- GPL sources: README.md names GPL-licensed software without saying that no text was copied:"
            )
        doc += [f"  - \"{q}\"" for q in gpl]
        if proc in llvm:
            not_copied, quotes = llvm[proc]
            if not_copied:
                doc.append("- LLVM sources: used, not copied, as the snapshot's README.md states:")
            else:
                doc.append("- LLVM-derived data (Apache-2.0 with LLVM Exceptions), as README.md states:")
            doc += [f"  - \"{q}\"" for q in quotes]
        doc.append("")
    if missing:
        sys.exit("snapshot licence files not copied: " + ", ".join(missing))
    open(f"{OUT}/PROVENANCE.md", "w").write("\n".join(doc))
    print(f"{len(procs)} processors, {len(sections)} with a NOTICE section")


if __name__ == "__main__":
    main()
