#!/usr/bin/env python3
"""CI and dependency hygiene that nothing else enforces.

Four checks, standard library only (YAML and Rust files are read as text, not parsed):

workflow-concurrency
    Every workflow a person or an event can start (anything but a `workflow_call`-only
    reusable one, which runs under its caller's group) declares `concurrency`, at the top
    or on every job. Without it a burst of pushes or dispatches runs every copy to the end;
    with `cancel-in-progress: true` on a deploy it can cancel a release half way, so the
    value is a choice, but the choice has to be written down.

dependabot
    Every dependency manifest tracked in git is covered by an entry in
    `.github/dependabot.yml`: a `Cargo.lock` (cargo), a `package.json` (npm), a
    `Dockerfile*` (docker), a `requirements*.txt` or `pyproject.toml` (pip), the workflows
    directory and each composite action under `.github/actions/` (github-actions). A
    manifest nobody updates is where the stale pin and the unpatched CVE live. Not checked:
    `flake.lock` (the Nix ecosystem is not configured), and Cargo workspaces without a
    tracked lockfile (the cargo-fuzz harnesses), for which dependabot has nothing to bump.

no-scratch
    No tracked directory is named `scratch`. `scripts/scratch/` once held ten one-off
    patch scripts for paths that no longer exist and a debugger script with a developer's
    home directory in it; scratch work belongs in the gitignored `/scratch/` or in a
    session's own scratchpad, not in the tree. A file such as `scratch_liveness.rs` is fine.

manifest-dir
    Library code outside tests does not bake its checkout's path in with
    `env!("CARGO_MANIFEST_DIR")` (or `option_env!`, or `CARGO_MANIFEST_PATH`). A compile
    cache shared between worktrees (sccache with SCCACHE_BASEDIRS_GIT_ROOT) strips the
    checkout root before hashing, so one worktree can be handed a library that another one
    compiled, with the other checkout's path inside. Read the variable at run time, or
    name the file relative to the source file (`include_str!("../data/x")`). Accepted:
    the compile-time value as the fallback of a run-time read in the same expression,
    `var_os("CARGO_MANIFEST_DIR").map_or_else(|| env!(..), ..)`, which only a binary
    started without cargo uses; items gated to tests; and what the cache does not keep
    (tests/, benches/, examples/, build.rs, binaries). A file under a library's `src/`
    that no `mod` declaration places is read as library code.

Usage:  scripts/check/ci_hygiene.py [--check NAME ...] [--root DIR]
Exit:   1 if anything was found.
"""
import argparse
import fnmatch
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

KEY = re.compile(r"^(?P<key>[\"']?[\w-]+[\"']?):(?P<rest>.*)$")


def indent_of(line):
    return len(line) - len(line.lstrip(" "))


def meaningful(lines):
    return [l for l in lines if l.strip() and not l.lstrip().startswith("#")]


def top_level_blocks(text):
    """Map each zero-indent `key:` to (inline value, the lines indented under it)."""
    blocks, current = {}, None
    for line in text.split("\n"):
        m = KEY.match(line)
        if m:
            current = m.group("key").strip("\"'")
            blocks[current] = (m.group("rest").split("#")[0].strip(), [])
        elif current is not None:
            blocks[current][1].append(line)
    return blocks


def child_keys(lines, depth=None):
    """Keys of the first nesting level of an indented block."""
    body = meaningful(lines)
    if not body:
        return []
    depth = indent_of(body[0]) if depth is None else depth
    keys = []
    for line in body:
        m = KEY.match(line[depth:]) if indent_of(line) == depth else None
        if m:
            keys.append(m.group("key").strip("\"'"))
    return keys


def inline_triggers(inline):
    """`on: push` or `on: [push, schedule]`."""
    names = inline.strip("[]").split(",")
    return {n.strip(" \"'") for n in names if n.strip()}


def listed_triggers(body):
    """`on:` followed by `- push` items."""
    items = [l.lstrip()[2:] for l in body if l.lstrip().startswith("- ")]
    return {i.split("#")[0].strip(" \"'") for i in items}


def triggers(blocks):
    inline, lines = blocks.get("on", ("", []))
    body = meaningful(lines)
    if inline:
        return inline_triggers(inline)
    if body and body[0].lstrip().startswith("- "):
        return listed_triggers(body)
    return set(child_keys(lines))


def job_blocks(lines):
    """Map each job name to the lines under it."""
    body = meaningful(lines)
    depth = indent_of(body[0]) if body else 0
    jobs, current = {}, None
    for line in body:
        if indent_of(line) == depth:
            current = line.strip().split(":")[0].strip("\"'")
            jobs[current] = []
        else:
            jobs[current].append(line)
    return jobs


def jobs_missing_concurrency(blocks):
    """Names of the jobs with no `concurrency:` of their own."""
    jobs = job_blocks(blocks.get("jobs", ("", []))[1])
    return [name for name, chunk in jobs.items() if "concurrency" not in child_keys(chunk)]


def workflow_problem(text):
    """Why a workflow lacks concurrency, or None."""
    blocks = top_level_blocks(text)
    if triggers(blocks) <= {"workflow_call"}:
        return None
    if "concurrency" in blocks:
        return None
    if not jobs_missing_concurrency(blocks):
        return None
    return "starts on " + ", ".join(sorted(triggers(blocks))) + " with no `concurrency` (top level or every job)"


def check_workflow_concurrency(root, tracked):
    problems = []
    for rel in tracked:
        if re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", rel):
            why = workflow_problem((root / rel).read_text(encoding="utf-8"))
            if why:
                problems.append(f"{rel}: {why}")
    return problems


# --- dependabot -------------------------------------------------------------------------


ENTRY_START = re.compile(r"^\s*- package-ecosystem:", re.M)
ECOSYSTEM = re.compile(r"package-ecosystem:\s*[\"']?([\w-]+)")
DIRECTORY = re.compile(r"^\s*directory:\s*[\"']?([^\"'\s#]+)", re.M)
DIRECTORIES = re.compile(r"^\s*directories:\s*\n((?:\s*-\s*[^\n]*\n?)+)", re.M)
LIST_ITEM = re.compile(r"^\s*-\s*[\"']?([^\"'\s#]+)", re.M)


def entry_directories(chunk):
    listed = DIRECTORIES.search(chunk)
    return DIRECTORY.findall(chunk) + (LIST_ITEM.findall(listed.group(1)) if listed else [])


def dependabot_entries(text):
    """[(ecosystem, [directory globs])] from the dependabot.yml `updates:` list."""
    starts = [m.start() for m in ENTRY_START.finditer(text)]
    chunks = [text[s:e] for s, e in zip(starts, starts[1:] + [len(text)])]
    return [(ECOSYSTEM.search(c).group(1), entry_directories(c)) for c in chunks]


def covered(entries, ecosystem, directory):
    return any(
        eco == ecosystem and fnmatch.fnmatchcase(directory, pattern)
        for eco, patterns in entries
        for pattern in patterns
    )


def as_directory(rel):
    parent = str(Path(rel).parent)
    return "/" if parent == "." else "/" + parent


# (ecosystem, tracked path, and whether the directory is "/" or the file's own)
MANIFESTS = (
    ("github-actions", re.compile(r"\.github/workflows/[^/]+\.ya?ml"), "root"),
    ("github-actions", re.compile(r"\.github/actions/[^/]+/action\.ya?ml"), "own"),
    ("cargo", re.compile(r"(?:.*/)?Cargo\.lock"), "own"),
    ("npm", re.compile(r"(?:.*/)?package\.json"), "own"),
    ("docker", re.compile(r"(?:.*/)?Dockerfile[^/]*"), "own"),
    ("pip", re.compile(r"(?:.*/)?(?:requirements[\w.-]*\.txt|pyproject\.toml)"), "own"),
)


def classify(rel):
    """The (ecosystem, directory) dependabot must watch for one tracked path, or None."""
    for ecosystem, pattern, where in MANIFESTS:
        if pattern.fullmatch(rel):
            return ecosystem, "/" if where == "root" else as_directory(rel)
    return None


def required_coverage(tracked):
    """The (ecosystem, directory) pairs the tracked manifests call for."""
    wanted = {rel: classify(rel) for rel in tracked if not rel.startswith("vendor/")}
    return {pair: rel for rel, pair in wanted.items() if pair}


def check_dependabot(root, tracked):
    config = root / ".github" / "dependabot.yml"
    if not config.exists():
        return [".github/dependabot.yml: missing"]
    entries = dependabot_entries(config.read_text(encoding="utf-8"))
    problems = []
    for (ecosystem, directory), rel in sorted(required_coverage(tracked).items()):
        if not covered(entries, ecosystem, directory):
            problems.append(f"{rel}: no dependabot `{ecosystem}` entry for {directory}")
    return problems


def check_no_scratch(_root, tracked):
    dirs = {rel for path in tracked for rel in scratch_dirs(path)}
    return [f"{d}/: a tracked scratch directory; delete it, or promote what is worth keeping" for d in sorted(dirs)]


def scratch_dirs(path):
    """The `scratch` directories a tracked path sits under."""
    parts = path.split("/")[:-1]
    return ["/".join(parts[: i + 1]) for i, part in enumerate(parts) if part == "scratch"]


# --- manifest-dir -----------------------------------------------------------------------


# Comments and literals, so that braces and names inside them are not read as code.
RUST_TOKEN = re.compile(
    r"""(?P<line>//[^\n]*)
      | (?P<block>/\*)
      | (?P<raw>\b[bc]?r(?P<hashes>\#*)".*?"(?P=hashes))
      | (?P<string>"(?:[^"\\]|\\.)*")
      | (?P<char>'(?:\\.[^'\n]*|[^'\\\n])')""",
    re.S | re.X,
)
BLOCK_EDGE = re.compile(r"/\*|\*/")
BRACKETS = {"(": ")", "[": "]", "{": "}"}
OUTER_ATTRIBUTE = re.compile(r"#\s*\[")
ITEM = re.compile(
    r"(?:pub\b(?:\s*\([^)]*\))?\s*)?"
    r"(?:fn|mod|impl|struct|enum|trait|use|const|static|type|union|macro_rules|extern|async|unsafe)\b"
)
TEST_ATTRIBUTE = re.compile(r"(?:\w+::)*test(?:\(.*\))?|bench|cfg\(test\)", re.S)
INNER_TEST_GATE = re.compile(r"#!\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")
INLINE_MODULE = re.compile(r"\bmod\s+(\w+)\s*\{")
FILE_MODULE = re.compile(r"\bmod\s+(\w+)\s*;")
INCLUDE = re.compile(r"\binclude!\s*\(")
COMPILE_TIME_ENV = re.compile(r"\b(?:option_)?env!\s*[\(\[\{]")
RUN_TIME_ENV = re.compile(r"\bvar(?:_os)?\s*\(")
BAKED = re.compile(r'\s*"(CARGO_MANIFEST_(?:DIR|PATH))"')
FALLBACK = re.compile(r"\.\s*(?:unwrap_or(?:_else)?|map_or(?:_else)?|or_else)\s*\(")


def blank(text):
    return re.sub(r"[^\n]", " ", text)


def block_comment_end(text, start):
    depth, pos = 1, start + 2
    while depth:
        edge = BLOCK_EDGE.search(text, pos)
        if not edge:
            return len(text)
        depth += 1 if edge.group() == "/*" else -1
        pos = edge.end()
    return pos


def mask_rust(text):
    """`text` with comments and literals blanked: same length, same lines."""
    out, pos = [], 0
    while True:
        token = RUST_TOKEN.search(text, pos)
        if not token:
            return "".join(out) + text[pos:]
        end = block_comment_end(text, token.start()) if token.lastgroup == "block" else token.end()
        out += [text[pos : token.start()], blank(text[token.start() : end])]
        pos = end


def closing(masked, opening):
    """The index of the bracket that closes the one at `opening`."""
    open_char = masked[opening]
    close_char, depth = BRACKETS[open_char], 0
    for i in range(opening, len(masked)):
        depth += (masked[i] == open_char) - (masked[i] == close_char)
        if depth == 0:
            return i
    return len(masked) - 1


def item_end(masked, start):
    """Where the item, field, variant or arm that begins at `start` ends."""
    is_item = ITEM.match(masked, start) is not None
    depth = 0
    for i in range(start, len(masked)):
        char = masked[i]
        if char == "{" and depth == 0:
            return closing(masked, i) + 1
        if char in BRACKETS:
            depth += 1
        elif char in BRACKETS.values():
            if depth == 0:
                return i
            depth -= 1
        elif depth == 0 and (char == ";" or (char == "," and not is_item)):
            return i + 1
    return len(masked)


def attribute_runs(masked):
    """[(start, end, [bodies])] for each run of adjacent outer attributes."""
    runs = []
    for found in OUTER_ATTRIBUTE.finditer(masked):
        opening = found.end() - 1
        end = closing(masked, opening) + 1
        body = masked[found.end() : end - 1].strip()
        if runs and not masked[runs[-1][1] : found.start()].strip():
            runs[-1] = (runs[-1][0], end, runs[-1][2] + [body])
        else:
            runs.append((found.start(), end, [body]))
    return runs


def top_level_arguments(text):
    args, depth, last = [], 0, 0
    for i, char in enumerate(text):
        depth += (char == "(") - (char == ")")
        if char == "," and depth == 0:
            args.append(text[last:i])
            last = i + 1
    return [a.strip() for a in args + [text[last:]]]


def is_test_attribute(body):
    packed = re.sub(r"\s+", "", body)
    if TEST_ATTRIBUTE.fullmatch(packed):
        return True
    every = re.fullmatch(r"cfg\(all\((.*)\)\)", packed, re.S)
    return bool(every) and "test" in top_level_arguments(every.group(1))


def enclosing_braces(masked, offset):
    """The innermost `{ }` around `offset`, or the whole file."""
    opened = []
    for i, char in enumerate(masked[:offset]):
        if char == "{":
            opened.append(i)
        elif char == "}" and opened:
            opened.pop()
    return (opened[-1], closing(masked, opened[-1]) + 1) if opened else (0, len(masked))


def test_regions(masked):
    """The spans of `masked` that only a test build compiles."""
    spans = [enclosing_braces(masked, m.start()) for m in INNER_TEST_GATE.finditer(masked)]
    for start, end, bodies in attribute_runs(masked):
        if any(is_test_attribute(b) for b in bodies):
            item = len(masked) - len(masked[end:].lstrip())
            spans.append((start, item_end(masked, item)))
    return spans


def within(spans, offset):
    return any(start <= offset < end for start, end in spans)


def path_attributes(text, masked):
    """{offset of the item: its `#[path = "..."]`}."""
    paths = {}
    for start, end, bodies in attribute_runs(masked):
        if any(re.match(r"path\s*=", b) for b in bodies):
            found = re.search(r'\bpath\s*=\s*"([^"]*)"', text[start:end])
            item = len(masked) - len(masked[end:].lstrip())
            visibility = re.match(r"(?:pub\b(?:\s*\([^)]*\))?\s*)?", masked[item:])
            paths[item + visibility.end()] = found.group(1)
    return paths


class RustFile:
    def __init__(self, path):
        self.text = path.read_text(encoding="utf-8", errors="replace")
        self.masked = mask_rust(self.text)
        self.tests = test_regions(self.masked)


def inline_modules(masked, offset):
    """Names of the `mod x { }` blocks around `offset`, outermost first."""
    return [
        m.group(1)
        for m in INLINE_MODULE.finditer(masked)
        if m.end() <= offset <= closing(masked, m.end() - 1)
    ]


def declared_files(path, source, is_mod_rs):
    """(file, is it a `mod.rs`-like file, offset) for every `mod x;` and `include!` in `path`."""
    own = path.parent if is_mod_rs else path.parent / path.stem
    paths = path_attributes(source.text, source.masked)
    for found in FILE_MODULE.finditer(source.masked):
        inline = inline_modules(source.masked, found.start())
        here = own.joinpath(*inline)
        explicit = paths.get(found.start())
        if explicit:
            yield (here if inline else path.parent) / explicit, True, found.start()
        else:
            yield here / f"{found.group(1)}.rs", False, found.start()
            yield here / found.group(1) / "mod.rs", True, found.start()
    for found in INCLUDE.finditer(source.masked):
        literal = re.match(r'\s*"([^"]*)"', source.text[found.end() :])
        if literal:
            yield path.parent / literal.group(1), is_mod_rs, found.start()


def walk_modules(roots, load):
    """{file: True when only a test build reaches it} for the module trees of `roots`."""
    reached = {}
    queue = [(Path(r), True, False) for r in roots]
    while queue:
        path, is_mod_rs, gated = queue.pop()
        path = Path(os.path.normpath(path))
        if reached.get(path) in (False, gated) or not path.is_file():
            continue
        reached[path] = gated
        source = load(path)
        for child, child_is_mod_rs, offset in declared_files(path, source, is_mod_rs):
            queue.append((child, child_is_mod_rs, gated or within(source.tests, offset)))
    return reached


def crate_targets(package, manifest):
    """(library root or None, binary roots) of one package."""
    lib = package / manifest.get("lib", {}).get("path", "src/lib.rs")
    bins = [package / b["path"] for b in manifest.get("bin", []) if "path" in b]
    bins += [package / "src/main.rs", *package.glob("src/bin/*.rs"), *package.glob("src/bin/*/main.rs")]
    return (lib if lib.is_file() else None), bins


def first_argument(masked, opening):
    """The span of the first argument of the call whose `(` is at `opening`."""
    end, depth = closing(masked, opening), 0
    for i in range(opening + 1, end):
        depth += (masked[i] in BRACKETS) - (masked[i] in BRACKETS.values())
        if masked[i] == "," and depth == 0:
            return range(opening + 1, i)
    return range(opening + 1, end)


def expression_start(masked, offset):
    """Where the expression that reaches `offset` begins: after a `;` or the edge of a block."""
    depth = 0
    for i in range(offset - 1, -1, -1):
        char = masked[i]
        if char in BRACKETS.values():
            if char == "}" and depth == 0:
                return i + 1
            depth += 1
        elif char in BRACKETS:
            if depth:
                depth -= 1
            elif char == "{":
                return i + 1
        elif char == ";" and depth == 0:
            return i + 1
    return 0


def is_run_time_fallback(source, offset, name):
    """Is the `env!` at `offset` inside the fallback argument of a run-time read of `name`?"""
    for call in FALLBACK.finditer(source.masked, 0, offset):
        if offset not in first_argument(source.masked, call.end() - 1):
            continue
        start = expression_start(source.masked, call.start())
        reads = RUN_TIME_ENV.finditer(source.masked, start, call.start())
        if any(re.match(rf'\s*"{name}"', source.text[m.end() :]) for m in reads):
            return True
    return False


def baked_paths(source):
    """[(line, variable)] for each compile-time read that a non-test library build keeps."""
    found = []
    for use in COMPILE_TIME_ENV.finditer(source.masked):
        name = BAKED.match(source.text, use.end())
        if not name or within(source.tests, use.start()):
            continue
        if not is_run_time_fallback(source, use.start(), name.group(1)):
            found.append((source.text.count("\n", 0, use.start()) + 1, name.group(1)))
    return found


def check_manifest_dir(root, tracked):
    sources = {}

    def load(path):
        if path not in sources:
            sources[path] = RustFile(path)
        return sources[path]

    problems = []
    manifests = [Path(rel) for rel in tracked if Path(rel).name == "Cargo.toml" and not rel.startswith("vendor/")]
    for rel in manifests:
        package = root / rel.parent
        manifest = tomllib.loads((root / rel).read_text(encoding="utf-8"))
        lib, bins = crate_targets(package, manifest) if "package" in manifest else (None, [])
        if not lib:
            continue
        library = walk_modules([lib], load)
        elsewhere = set(walk_modules(bins, load))
        src = (package / "src").relative_to(root).as_posix() + "/"
        unplaced = {root / r for r in tracked if r.startswith(src) and r.endswith(".rs")} - set(library) - elsewhere
        for path in sorted({p for p, gated in library.items() if not gated} | unplaced):
            for line, name in baked_paths(load(path)):
                problems.append(
                    f'{path.relative_to(root).as_posix()}:{line}: env!("{name}") in library code bakes this '
                    "checkout's path into the crate; read it at run time or gate it to tests"
                )
    return problems


CHECKS = {
    "workflow-concurrency": check_workflow_concurrency,
    "dependabot": check_dependabot,
    "no-scratch": check_no_scratch,
    "manifest-dir": check_manifest_dir,
}


def tracked_files(root):
    out = subprocess.run(["git", "ls-files"], cwd=root, capture_output=True, text=True, check=True)
    return [line for line in out.stdout.split("\n") if line]


def report(name, problems):
    for problem in problems:
        print(f"ci-hygiene: {name}: {problem}")
    if not problems:
        print(f"ci-hygiene: {name}: ok")
    return len(problems)


def run(root, names):
    tracked = tracked_files(root)
    return sum(report(name, CHECKS[name](root, tracked)) for name in names)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--check", action="append", choices=sorted(CHECKS))
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[2]))
    args = parser.parse_args(argv)
    return 1 if run(Path(args.root), args.check or sorted(CHECKS)) else 0


if __name__ == "__main__":
    sys.exit(main())
