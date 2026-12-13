#!/usr/bin/env python3
"""Import Unlace's processor smoke rows as Fission test data.

Usage: gen_unlace_processor_smoke.py UNLACE_CHECKOUT   (run from the repository root)

UNLACE_CHECKOUT is a checkout of coleleavitt/unlace whose
`crates/unlace-cli/tests/processors.toml` is the pinned blob below (the file at
commit d508b6c0c2fc5419b73e4b12c302378ce6160b34, the snapshot the SLEIGH specs
were imported from). The script refuses any other blob.

It writes crates/fission-sleigh/testdata/unlace_processors/:

- rows.json: one row per (Unlace function, language). A row whose language
  Fission has carries the Fission language id, the load base, the address and
  the image (a key of `images` or a copied fixture); any other row carries the
  reason it is skipped. Unlace's `expect`/`forbid` strings are substrings of
  Unlace's own C output and are not imported: they are no oracle for Fission.
- images: the hex images those rows use, each with the comment the upstream
  file gives it (the intended instructions), verbatim; family_comments: the
  comment above each upstream family, verbatim.
- fixtures/: the fixture binaries those rows use, with the assembler/C source
  and README of their directory when the snapshot has them.

The fields Fission adds by hand, `xfail` and `emulate`, are kept across a
rerun (matched by row id). Data only: no Unlace code is imported.
"""
import json
import os
import shutil
import subprocess
import sys
import tomllib

PINNED_COMMIT = "d508b6c0c2fc5419b73e4b12c302378ce6160b34"
PINNED_BLOB = "d63e0f979ebbbb3bff365de2911503f999c4e8d4"
UPSTREAM = "crates/unlace-cli/tests/processors.toml"
MANIFEST = "crates/fission-sleigh/specs/ghidra_language_manifest.json"
OUT = "crates/fission-sleigh/testdata/unlace_processors"
HAND_FIELDS = ("xfail", "emulate")
SOURCE_SUFFIXES = (".s", ".S", ".c", ".cl", ".ll", ".asm")
# Processors the spec import left out on licence grounds (specs/README.md).
EXCLUDED = {
    "tms320c28": "TMS320C28 was excluded from the spec import (device-support licence)",
    "H8": "H8 was excluded from the spec import (WTFPL)",
}


def comments_before(lines, predicate):
    """Map each line index that satisfies `predicate` to the `#` lines right above it."""
    out, buf = {}, []
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("#"):
            buf.append(stripped[1:].strip())
        elif predicate(line):
            out[i] = buf
            buf = []
        elif stripped:
            buf = []
    return out


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    checkout = sys.argv[1]
    blob = subprocess.run(
        ["git", "-C", checkout, "hash-object", UPSTREAM],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    if blob != PINNED_BLOB:
        sys.exit(f"{UPSTREAM} is blob {blob}, not the pinned {PINNED_BLOB}")
    text = open(os.path.join(checkout, UPSTREAM), encoding="utf-8").read()
    data = tomllib.loads(text)
    lines = text.split("\n")

    # Comments: image keys (`name = """`) and families (`[[family]]`), in file order.
    image_comments = {}
    for i, comment in comments_before(lines, lambda l: l.rstrip().endswith('= """')).items():
        image_comments[lines[i].split("=")[0].strip()] = comment
    family_comments = list(
        comments_before(lines, lambda l: l.strip() == "[[family]]").values()
    )
    assert len(family_comments) == len(data["family"])

    manifest = json.load(open(MANIFEST))["entries"]
    by_language = {}
    for entry in manifest:
        for lang in entry["language_ids"] + entry.get("language_aliases", []):
            by_language[lang] = entry

    previous = {}
    rows_path = os.path.join(OUT, "rows.json")
    if os.path.exists(rows_path):
        for row in json.load(open(rows_path))["rows"]:
            previous[row["id"]] = {k: row[k] for k in HAND_FIELDS if k in row}

    rows, used_images, used_fixtures, families = [], set(), set(), {}
    for family, comment in zip(data["family"], family_comments):
        if comment:
            families[family["name"]] = comment
        fam_lang = family.get("language")
        fam_langs = fam_lang if isinstance(fam_lang, list) else ([fam_lang] if fam_lang else [])
        for fn in family["function"]:
            fn_lang = fn.get("language")
            langs = fn_lang if isinstance(fn_lang, list) else ([fn_lang] if fn_lang else fam_langs)
            for lang in langs or [None]:
                row = {
                    "id": fn["test"] + (f"@{lang}" if len(langs) > 1 else ""),
                    "family": family["name"],
                    "upstream_language": lang,
                }
                if family.get("args"):
                    row["upstream_args"] = family["args"]
                if fn.get("xfail"):
                    row["upstream_xfail"] = fn["xfail"]
                skip = None
                fission = None
                if lang is None or family.get("loader") == "auto":
                    skip = "container row (an ELF or object the upstream loader routes), not a raw image"
                elif lang.split(":")[0] in EXCLUDED:
                    skip = EXCLUDED[lang.split(":")[0]]
                elif lang in by_language:
                    fission = lang
                elif lang.count(":") == 4 and lang.rsplit(":", 1)[0] in by_language:
                    # processor:endian:size:variant:compiler -> the language, compiler spec dropped
                    fission = lang.rsplit(":", 1)[0]
                else:
                    skip = "Fission has no SLEIGH language with this id"
                if fission is None:
                    row["skip"] = skip
                else:
                    entry = by_language[fission]
                    row["language"] = fission
                    row["entry"] = f"{entry['processor']}/{entry['entry_id']}"
                    row["runtime_status"] = entry["runtime_status"]
                    row["base"] = family.get("base", "0x0")
                    row["address"] = fn["address"]
                    if "image" in family:
                        row["image"] = family["image"]
                        used_images.add(family["image"])
                    else:
                        fixture = family["fixture"]
                        prefix = "crates/unlace-cli/tests/fixtures/"
                        assert fixture.startswith(prefix), fixture
                        row["fixture"] = fixture[len(prefix):]
                        used_fixtures.add(row["fixture"])
                row.update(previous.get(row["id"], {}))
                rows.append(row)

    ids = [r["id"] for r in rows]
    assert len(ids) == len(set(ids)), "duplicate row ids"

    images = {}
    for key in sorted(used_images):
        images[key] = {
            "comment": image_comments.get(key, []),
            "hex": "".join(data["images"][key].split()),
        }

    fixture_root = os.path.join(OUT, "fixtures")
    if os.path.isdir(fixture_root):
        shutil.rmtree(fixture_root)
    copied = set()
    for rel in sorted(used_fixtures):
        copied.add(rel)
        directory = os.path.dirname(rel)
        src_dir = os.path.join(checkout, "crates/unlace-cli/tests/fixtures", directory)
        stem = os.path.splitext(os.path.basename(rel))[0]
        for name in sorted(os.listdir(src_dir)):
            base, ext = os.path.splitext(name)
            if name == "README.md" or (base == stem and ext in SOURCE_SUFFIXES):
                copied.add(os.path.join(directory, name))
    for rel in sorted(copied):
        dst = os.path.join(fixture_root, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copyfile(os.path.join(checkout, "crates/unlace-cli/tests/fixtures", rel), dst)

    doc = {
        "upstream": {
            "repository": "https://github.com/coleleavitt/unlace",
            "commit": PINNED_COMMIT,
            "path": UPSTREAM,
            "blob": PINNED_BLOB,
            "license": "Apache-2.0",
        },
        "family_comments": families,
        "images": images,
        "rows": rows,
    }
    os.makedirs(OUT, exist_ok=True)
    # One row per line, so a hand-added `xfail` is a one-line diff.
    rows_doc = doc.pop("rows")
    body = json.dumps(doc, indent=1, ensure_ascii=False)
    with open(rows_path, "w") as f:
        f.write(body[:-2] + ',\n "rows": [\n')
        f.write(",\n".join("  " + json.dumps(r, ensure_ascii=False) for r in rows_doc))
        f.write("\n ]\n}\n")
    mapped = sum(1 for r in rows if "language" in r)
    print(f"{len(rows)} rows, {mapped} with a Fission language, {len(rows) - mapped} skipped; "
          f"{len(images)} images, {len(copied)} fixture files")


if __name__ == "__main__":
    main()
