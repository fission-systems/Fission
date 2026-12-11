"""The comment-only rule of free_model_draft.py: an edit to a Rust file may add or
change documentation, and nothing else. It must not change what rustc compiles,
and it must not add code that rustdoc runs (`cargo test --doc` executes every code
block in a doc comment, so a "comment" can carry code).

Each file is judged whole, old against new, never hunk by hunk:

1. Lexing. Both versions are lexed into tokens and the gaps between them
   (whitespace and comments). The lexer fails closed: anything it does not
   recognise, an unterminated literal or comment, or unbalanced delimiters
   refuses the file. So does a leading BOM, a shebang line (rustc drops it, so
   it can hide a comment opener) or a carriage return.
2. Code. The token streams must be identical, text for text. Inside an attribute
   (`#[...]`) or a macro group (`name!(...)`, `macro_rules! m {...}`) the gaps
   must be byte-identical as well: a macro sees comments as doc attributes and
   sees whether two punctuation characters touch (`/=` against `/ /**/=`).
   Outside those groups a gap may differ only where rustfmt re-lays the code
   when a doc comment goes in: next to `{` or `}`, and on line breaks (the next
   token keeps its column). A trailing comma before `}` may come or go only in a
   brace group whose docs changed, with `}` on a later line (rustfmt's vertical
   layout, `Variant { field: T }` -> one field per line).
3. Docs. The doc comments of one item (its outer `///` lines across its
   attributes, or a file's leading `//!` lines) form one Markdown document, as
   rustdoc joins them. A unit that changed is simulated as rustdoc sees it
   (common indentation removed). Every line from the first one that could open,
   continue or be a code block (a fence, an indented line, a tab) to the end
   must be unchanged, and the lines before it must be plain prose ending in a
   blank line, so the parse state where code could start is the same in both
   versions. Units that rustdoc may combine with text this check cannot see are
   refused when they change: `/** */` block docs, a `#[doc]` attribute, an
   attribute macro that may rewrite docs, inner docs inside an item body, and
   the halves of a module's docs (`/// ..` on `mod m;` and `//! ..` in m.rs)
   when both exist.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Callable

RUST_WS = frozenset("\t\n\x0b\x0c\r \x85\u200e\u200f\u2028\u2029")
PUNCT = frozenset("!#$%&*+,-./:;<=>?@^|~")
OPEN = {"(": ")", "[": "]", "{": "}"}
CLOSE = frozenset(")]}")


class LexError(ValueError):
    pass


@dataclass
class Comment:
    style: str  # "plain", "outer" (`///`, `/**`) or "inner" (`//!`, `/*!`)
    block: bool
    text: str  # the whole comment, markers included
    line: int  # 1-based line of its start

    @property
    def doc_body(self) -> str:
        """What rustdoc reads from a `///` or `//!` line: everything after the marker."""
        return self.text[3:]


@dataclass
class Token:
    text: str
    line: int
    start: int
    end: int


@dataclass
class Lexed:
    text: str
    tokens: list[Token]
    gaps: list[str]  # gaps[k] is the source between tokens k-1 and k; gaps[len(tokens)] is the tail
    comments: list[list[Comment]]  # comments of gaps[k], in order
    match: dict[int, int] = field(default_factory=dict)  # open delimiter index <-> close index


_NUMBER = re.compile(r"0b[01_]*\w*|0o[0-7_]*\w*|0x[0-9a-fA-F_]*\w*"
                     r"|\d[\d_]*(?:\.(?![.\w])|\.\d[\d_]*)?(?:[eE][+-]?[\d_]*\d[\d_]*)?\w*")
_CHAR = re.compile(r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,8}\}|[nrt\\0'\"])|[^\\'\n\r\t])'")
_WS_RUN = re.compile("[\t\n\x0b\x0c\r \x85\u200e\u200f\u2028\u2029]+")


def _ident_start(c: str) -> bool:
    return c == "_" or c.isidentifier()


def _ident_end(text: str, i: int) -> int:
    n = len(text)
    while i < n and (text[i] == "_" or ("a" + text[i]).isidentifier()):
        i += 1
    return i


def _string_end(text: str, i: int) -> int:
    """`text[i]` is the opening quote of a (byte, C) string with escapes."""
    j = i + 1
    n = len(text)
    while j < n:
        c = text[j]
        if c == "\\":
            j += 2
        elif c == '"':
            return j + 1
        else:
            j += 1
    raise LexError("unterminated string literal")


def _raw_string_end(text: str, i: int) -> int | None:
    """`text[i]` follows an `r`/`br`/`cr` prefix: `#*"`; None if it is not a raw string."""
    j = i
    while j < len(text) and text[j] == "#":
        j += 1
    if j >= len(text) or text[j] != '"':
        return None
    hashes = j - i
    close = '"' + "#" * hashes
    end = text.find(close, j + 1)
    if end < 0:
        raise LexError("unterminated raw string literal")
    return end + len(close)


def _block_comment_end(text: str, i: int) -> int:
    depth, j, n = 1, i + 2, len(text)
    while j < n:
        if text.startswith("/*", j):
            depth, j = depth + 1, j + 2
        elif text.startswith("*/", j):
            depth, j = depth - 1, j + 2
            if depth == 0:
                return j
        else:
            j += 1
    raise LexError("unterminated block comment")


def _comment_style(body: str, block: bool) -> str:
    if block:
        if body.startswith("/**") and not body.startswith("/***") and body != "/**/":
            return "outer"
        return "inner" if body.startswith("/*!") else "plain"
    if body.startswith("///") and not body.startswith("////"):
        return "outer"
    return "inner" if body.startswith("//!") else "plain"


def file_problem(text: str) -> str | None:
    """A file shape the lexer refuses to judge."""
    if text.startswith("\ufeff"):
        return "starts with a byte-order mark"
    if text.startswith("#!") and not text.startswith("#!["):
        return "starts with a shebang line"
    if "\r" in text:
        return "has a carriage return"
    return None


def lex(text: str) -> Lexed:
    problem = file_problem(text)
    if problem:
        raise LexError(problem)
    tokens: list[Token] = []
    gaps: list[str] = []
    comments: list[list[Comment]] = []
    gap_start, gap_comments = 0, []
    line, line_pos = 1, 0  # line number at line_pos
    i, n = 0, len(text)

    def line_at(pos: int) -> int:
        nonlocal line, line_pos
        line += text.count("\n", line_pos, pos)
        line_pos = pos
        return line

    while i < n:
        c = text[i]
        if c in RUST_WS:
            i = _WS_RUN.match(text, i).end()
            continue
        if c == "/" and text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end < 0 else end
            body = text[i:end]
            gap_comments.append(Comment(_comment_style(body, False), False, body, line_at(i)))
            i = end
            continue
        if c == "/" and text.startswith("/*", i):
            end = _block_comment_end(text, i)
            body = text[i:end]
            gap_comments.append(Comment(_comment_style(body, True), True, body, line_at(i)))
            i = end
            continue
        start = i
        if _ident_start(c):
            j = _ident_end(text, i + 1)
            word = text[i:j]
            if word in ("r", "br", "cr") and j < n and text[j] in '#"':
                raw = _raw_string_end(text, j)
                if raw is not None:
                    j = _ident_end(text, raw)  # literal suffix
                elif word == "r" and j + 1 < n and text[j] == "#" and _ident_start(text[j + 1]):
                    j = _ident_end(text, j + 2)  # raw identifier r#name
                else:
                    raise LexError(f"cannot lex `{text[i:j + 2]}`")
            elif word in ("b", "c") and j < n and text[j] == '"':
                j = _ident_end(text, _string_end(text, j))
            elif word == "b" and j < n and text[j] == "'":
                m = _CHAR.match(text, j)
                if not m:
                    raise LexError("malformed byte literal")
                j = _ident_end(text, m.end())
            i = j
        elif c.isdigit():
            m = _NUMBER.match(text, i)
            i = m.end()
        elif c == '"':
            i = _ident_end(text, _string_end(text, i))
        elif c == "'":
            m = _CHAR.match(text, i)
            if m:
                i = _ident_end(text, m.end())
            elif i + 1 < n and _ident_start(text[i + 1]):
                j = i + 1
                if text.startswith("r#", j) and j + 2 < n and _ident_start(text[j + 2]):
                    j += 2
                i = _ident_end(text, j + 1)  # lifetime or label
            else:
                raise LexError(f"cannot lex a quote at line {line_at(i)}")
        elif c in PUNCT or c in OPEN or c in CLOSE:
            i += 1
        else:
            raise LexError(f"unexpected character {c!r} at line {line_at(i)}")
        gaps.append(text[gap_start:start])
        comments.append(gap_comments)
        tokens.append(Token(text[start:i], line_at(start), start, i))
        gap_start, gap_comments = i, []
    gaps.append(text[gap_start:])
    comments.append(gap_comments)
    lexed = Lexed(text, tokens, gaps, comments)
    stack: list[int] = []
    for k, tok in enumerate(tokens):
        if tok.text in OPEN:
            stack.append(k)
        elif tok.text in CLOSE:
            if not stack or OPEN[tokens[stack[-1]].text] != tok.text:
                raise LexError(f"unbalanced `{tok.text}` at line {tok.line}")
            o = stack.pop()
            lexed.match[o], lexed.match[k] = k, o
    if stack:
        raise LexError(f"unclosed `{tokens[stack[-1]].text}` at line {tokens[stack[-1]].line}")
    return lexed


_IDENT = re.compile(r"(?:r#)?(?:_|[^\W\d])\w*")


def _is_ident(text: str) -> bool:
    """An identifier or keyword token (not a literal with a `b`/`r`/`c` prefix)."""
    return _IDENT.fullmatch(text) is not None


def strict_flags(lexed: Lexed) -> list[bool]:
    """strict[k]: gap k (before token k) lies inside an attribute or a macro group."""
    toks, n = lexed.tokens, len(lexed.tokens)
    strict = [False] * n

    def text(k: int) -> str:
        return toks[k].text if k < n else ""

    for k in range(n):
        ends = []
        if text(k) == "#":
            j = k + 2 if text(k + 1) == "!" else k + 1
            if text(j) == "[":
                ends.append(lexed.match[j])
        elif text(k) == "!" and k > 0 and _is_ident(text(k - 1)):
            j = k + 2 if text(k - 1) == "macro_rules" and text(k + 1) and _is_ident(text(k + 1)) else k + 1
            if text(j) in OPEN:
                ends.append(lexed.match[j])
        elif text(k) == "macro" and text(k + 1) and _is_ident(text(k + 1)) and text(k + 2) in OPEN:
            end = lexed.match[k + 2]  # `macro m(..) {..}` or `macro m {..}`
            if text(end + 1) == "{":
                end = lexed.match[end + 1]
            ends.append(end)
        for end in ends:
            for m in range(k + 1, end + 1):
                strict[m] = True
    return strict


@dataclass
class Stream:
    """A lexed file with the trailing commas before `}` taken out (outside
    attributes and macro groups), so that two versions line up token for token."""
    lexed: Lexed
    tokens: list[Token]
    gaps: list[str]
    comments: list[list[Comment]]
    strict: list[bool]
    match: dict[int, int]
    commas: dict[int, bool]  # index of a `}` that had a comma before it -> a line break between them


def stream(lexed: Lexed) -> Stream:
    strict = strict_flags(lexed)
    toks = lexed.tokens
    keep = [k for k, t in enumerate(toks)
            if not (t.text == "," and not strict[k] and k + 1 < len(toks) and toks[k + 1].text == "}")]
    index = {k: r for r, k in enumerate(keep)}
    gaps, comments, commas = [], [], {}
    previous = -1
    for r, k in enumerate(keep + [len(toks)]):
        dropped = range(previous + 1, k)  # at most one comma
        gap = "".join(lexed.gaps[d] + toks[d].text for d in dropped) + lexed.gaps[k]
        gaps.append(gap)
        comments.append([c for d in [*dropped, k] for c in lexed.comments[d]])
        if dropped:
            commas[r] = "\n" in lexed.gaps[k]
        previous = k
    match = {index[a]: index[b] for a, b in lexed.match.items()}
    return Stream(lexed, [toks[k] for k in keep], gaps, comments, [strict[k] for k in keep], match, commas)


@dataclass
class Unit:
    """The doc comments rustdoc joins into one Markdown document: an item's outer
    docs across its attributes, or the inner docs at the top of a file or body."""
    style: str
    first_gap: int
    anchor: int  # the first token after the unit's attributes (the item)
    docs: list[Comment]
    attrs: list[tuple[int, int]]  # token ranges [start, end)

    def key(self) -> tuple[str, int]:
        return self.style, self.anchor

    def doc_attr(self, s: Stream) -> bool:
        return any(s.tokens[m].text == "doc" for a, b in self.attrs for m in range(a, b))

    def nonempty(self, s: Stream) -> bool:
        return bool(self.docs) or self.doc_attr(s)


def _attr_end(s: Stream, k: int, inner: bool) -> int | None:
    toks = s.tokens
    if k >= len(toks) or toks[k].text != "#":
        return None
    j = k + 1
    if inner:
        if j >= len(toks) or toks[j].text != "!":
            return None
        j += 1
    if j < len(toks) and toks[j].text == "[":
        return s.match[j] + 1
    return None


def units(s: Stream) -> dict[tuple[str, int], Unit]:
    found: dict[tuple[str, int], Unit] = {}
    n = len(s.tokens)
    for style in ("outer", "inner"):
        k = 0
        while k <= n:
            unit = Unit(style, k, k, [c for c in s.comments[k] if c.style == style], [])
            while (end := _attr_end(s, k, style == "inner")) is not None:
                unit.attrs.append((k, end))
                k = end
                unit.docs += [c for c in s.comments[k] if c.style == style]
            unit.anchor = k
            if unit.docs or unit.attrs:
                found[unit.key()] = unit
            k += 1
    return found


# Built-in attributes and the inert helper attributes of derives (a derive adds items;
# it cannot change the item it is on). Anything else outside a macro group may be an
# attribute macro, which gets its item's tokens, docs included (and can read comments
# through spans), and may rewrite them: a file that uses one is not judged. The repo
# has none today.
INERT_ATTRS = frozenset({
    "allow", "arg", "automatically_derived", "backtrace", "bench", "cfg", "clap", "cold", "command",
    "default", "deny", "deprecated", "derive", "error", "expect", "export_name", "forbid", "from",
    "global_allocator", "group", "ignore", "inline", "link", "link_name", "link_section", "macro_export",
    "macro_use", "must_use", "no_main", "no_mangle", "non_exhaustive", "repr", "rkyv", "rustfmt", "serde",
    "should_panic", "source", "target_feature", "test", "track_caller", "transparent", "used", "value",
    "warn",
})


def _split_commas(s: Stream, a: int, b: int) -> list[tuple[int, int]]:
    parts, start, k = [], a, a
    while k < b:
        if s.tokens[k].text in OPEN:
            k = s.match[k] + 1
            continue
        if s.tokens[k].text == ",":
            parts.append((start, k))
            start = k + 1
        k += 1
    if start < b:
        parts.append((start, b))
    return parts


def _meta_names(s: Stream, a: int, b: int) -> list[str]:
    """Names of the attributes one meta item applies, through `cfg_attr` and `unsafe`."""
    if a >= b or not _is_ident(s.tokens[a].text):
        return ["?"]
    name = s.tokens[a].text
    if name in ("cfg_attr", "unsafe") and a + 1 < b and s.tokens[a + 1].text == "(":
        parts = _split_commas(s, a + 2, s.match[a + 1])
        if name == "cfg_attr":
            parts = parts[1:]
        return [n for x, y in parts for n in _meta_names(s, x, y)]
    return [name]


def attr_names(s: Stream, a: int, b: int) -> list[str]:
    """Names applied by the attribute tokens [a, b) (`#[..]` or `#![..]`)."""
    open_ = a + 2 if s.tokens[a + 1].text == "!" else a + 1
    return _meta_names(s, open_ + 1, s.match[open_])


def attribute_macros(s: Stream) -> set[str]:
    """Names of attributes outside macro groups that are not known to be inert."""
    found = set()
    for k, t in enumerate(s.tokens):
        if t.text == "#" and not s.strict[k]:
            for inner in (False, True):
                if (end := _attr_end(s, k, inner)) is not None:
                    found.update(n for n in attr_names(s, k, end) if n not in INERT_ATTRS | {"doc", "path"})
    return found


def _blank(line: str) -> bool:
    return line.strip(" \t") == ""


def rustdoc_lines(docs: list[Comment]) -> list[str]:
    """The Markdown rustdoc reads from `///`/`//!` lines: each line after its
    marker, less the smallest indentation of the non-blank lines (spaces and tabs
    count one each, as rustc_resolve::rustdoc::unindent_doc_fragments does)."""
    lines = [c.doc_body for c in docs]
    indents = [len(x) - len(x.lstrip(" \t")) for x in lines if not x.isspace() and x]
    cut = min(indents, default=0)
    return [x[cut:] if x and not x.isspace() else x for x in lines]


# Container markers a code block can sit behind: block quotes, list items, footnote
# and definition-list bodies.
_LEAD = re.compile(r"(?:[ \t>]|[-*+](?=[ \t]|$)|\d{1,9}[.)](?=[ \t]|$)|\[\^[^\]\n]*\]:|:(?=[ \t]|$))*")
# A line of plain prose: it starts (after at most 3 spaces) like a paragraph or a
# heading, never like a list item, quote, footnote, HTML block, table or thematic break.
_PLAIN = re.compile(r" {0,3}(?!\d{1,9}[.)](?:[ \t]|$)|\[\^)(?:\w|[`\[(\"'#!&\\/.,?@{});])")


def may_be_code(line: str) -> bool:
    """Whether a Markdown line could open, close or be a line of a code block in
    some context: a fence, or 4+ columns of indentation (or a tab) behind any
    container markers. An over-approximation: every code block line of a parse
    that starts it (fence, first indented line) answers yes."""
    if _blank(line):
        return False
    lead = _LEAD.match(line).group(0)
    rest = line[len(lead):]
    return ("\t" in lead or "    " in lead or rest[:1].isspace()
            or rest.startswith(("```", "~~~")))


def markdown_problem(old: list[str], new: list[str]) -> str | None:
    """Why a change of one unit's Markdown (rustdoc lines, old -> new) could change
    a code block, or None. From the first line that may be code to the end, both
    versions must be identical; before it, only plain prose, and a blank line right
    before it. Then the parse enters that tail in the same state (top level, no
    open paragraph, container or HTML block) and yields the same code blocks."""
    cut_old = next((i for i, x in enumerate(old) if may_be_code(x)), len(old))
    cut_new = next((i for i, x in enumerate(new) if may_be_code(x)), len(new))
    if cut_old == len(old) and cut_new == len(new):
        return None
    if old[cut_old:] != new[cut_new:]:
        return "it touches a code block or a line that could start one (a fence, an indented line)"
    for lines, cut in ((old, cut_old), (new, cut_new)):
        if cut and not _blank(lines[cut - 1]):
            return "the line before a code block (or a line that could start one) is not blank"
        for x in lines[:cut]:
            if not _blank(x) and not _PLAIN.match(x):
                return f"a line before a code block is not plain prose (a list, quote, HTML...): {x.strip()[:60]}"
    return None


class Tree:
    """Read access to one version of the repository's Rust files."""

    def __init__(self, paths: list[str], read: Callable[[str], str | None], cache: dict | None = None):
        self.paths, self.read = paths, read
        self._streams: dict[str, Stream | str] = {} if cache is None else cache  # keyed by file text

    def stream(self, path: str) -> Stream | str:
        """The lexed file, or why it cannot be lexed."""
        text = self.read(path)
        if text is None:
            return "unreadable"
        if text not in self._streams:
            try:
                self._streams[text] = stream(lex(text))
            except LexError as e:
                self._streams[text] = str(e)
        return self._streams[text]


def module_name(path: str) -> str:
    p = PurePosixPath(path)
    return p.parent.name if p.name == "mod.rs" else p.stem


def _item_start(s: Stream, k: int) -> int:
    """The first token of the item whose keyword is at k (visibility included)."""
    if k > 0 and s.tokens[k - 1].text == ")":
        o = s.match[k - 1]
        if o > 0 and s.tokens[o - 1].text == "pub":
            return o - 1
    if k > 0 and s.tokens[k - 1].text == "pub":
        return k - 1
    return k


def _out_of_line_mod(s: Stream, anchor: int) -> str | None:
    """The name if the item at `anchor` is `[pub[(..)]] mod name;`."""
    k = anchor
    if k < len(s.tokens) and s.tokens[k].text == "pub":
        k += 1
        if k < len(s.tokens) and s.tokens[k].text == "(":
            k = s.match[k] + 1
    t = [x.text for x in s.tokens[k:k + 3]]
    if len(t) == 3 and t[0] == "mod" and _is_ident(t[1]) and t[2] == ";":
        return t[1].removeprefix("r#")
    return None


def _mentions(s: Stream, unit: Unit, word: str) -> bool:
    return any(s.tokens[m].text == word for a, b in unit.attrs for m in range(a, b))


Halves = list[tuple[list[Comment], list[Comment]]]  # (old docs, new docs) of each candidate


def _docs_of(unit: Unit | None, s: Stream, what: str) -> list[Comment] | str:
    """The `///`/`//!` lines of a unit rustdoc joins with the one being judged."""
    if unit is None:
        return []
    if unit.doc_attr(s) or any(c.block for c in unit.docs):
        return f"{what} has a `#[doc]` attribute or a block doc comment, which rustdoc joins with these docs"
    return unit.docs


def declaration_halves(path: str, old: Tree, new: Tree) -> Halves | str:
    """Outer docs of every `mod` declaration that could load `path` (same name, or a
    `#[path]`): rustdoc puts them before the file's `//!` docs in one document."""
    name = module_name(path)
    hint = re.compile(rf"\bmod\s+(?:r#)?{re.escape(name)}\b|\bpath\b|\bmod\s+\$")
    halves: Halves = []
    for p in new.paths:
        if not any(t is not None and hint.search(t) for t in (old.read(p), new.read(p))):
            continue
        so, sn = old.stream(p), new.stream(p)
        if isinstance(so, str) or isinstance(sn, str):
            return f"cannot lex {p} to find the declaration of this module: {so if isinstance(so, str) else sn}"
        if [t.text for t in so.tokens] != [t.text for t in sn.tokens]:
            return f"{p}, which may declare this module, changed its code"
        uo, un = units(so), units(sn)
        toks = [t.text for t in sn.tokens] + ["", "", ""]
        for k, t in enumerate(sn.tokens):
            if t.text != "mod":
                continue
            if toks[k + 1] == "$" and toks[k + 2] and _is_ident(toks[k + 2]) and toks[k + 3] == ";":
                return f"{p}:{t.line}: a macro declares modules, so their outer docs are unknown"
            start = _item_start(sn, k)
            decl = _out_of_line_mod(sn, start)
            a, b = uo.get(("outer", start)), un.get(("outer", start))
            if not decl or not ((a and a.nonempty(so)) or (b and b.nonempty(sn))):
                continue
            if decl != name and not any(u and _mentions(s, u, "path") for u, s in ((a, so), (b, sn))):
                continue
            da, db = _docs_of(a, so, f"{p}:{t.line}"), _docs_of(b, sn, f"{p}:{t.line}")
            if isinstance(da, str) or isinstance(db, str):
                return da if isinstance(da, str) else db
            halves.append((da, db))
    return halves


def module_file_halves(name: str, old: Tree, new: Tree) -> Halves | str:
    """The `//!` docs of every file `mod name;` could load: rustdoc puts them after
    the declaration's docs in one document."""
    halves: Halves = []
    for p in new.paths:
        pp = PurePosixPath(p)
        if pp.name != f"{name}.rs" and not (pp.name == "mod.rs" and pp.parent.name == name):
            continue
        pair = []
        for tree in (old, new):
            s = tree.stream(p)
            if isinstance(s, str):
                return f"cannot lex {p}, which this declaration may load: {s}"
            top = next((u for u in units(s).values() if u.style == "inner" and u.first_gap == 0), None)
            docs = _docs_of(top, s, p)
            if isinstance(docs, str):
                return docs
            pair.append(docs)
        if pair[0] or pair[1]:
            halves.append((pair[0], pair[1]))
    return halves


_INCLUDES = ("include", "include_str", "include_bytes")


def include_problem(path: str, tree: Tree) -> str | None:
    """`path` is read by an `include!`-family macro, so its text, comments included,
    is code or data elsewhere. A literal path is resolved from the including file;
    a computed one (`concat!`) matches any file with the name it ends in."""
    name = PurePosixPath(path).name
    for p in tree.paths:
        text = tree.read(p)
        if text is None or name not in text or "include" not in text:
            continue
        s = tree.stream(p)
        if isinstance(s, str):
            return f"cannot lex {p} to look for includes: {s}"
        toks = [t.text for t in s.tokens] + ["", ""]
        for k, t in enumerate(s.tokens):
            if not (t.text in _INCLUDES and toks[k + 1] == "!" and toks[k + 2] in OPEN):
                continue
            args = [x.text for x in s.tokens[k + 3:s.match[k + 2]]]
            if len(args) == 1 and args[0].startswith('"'):
                target = posixpath.normpath(posixpath.join(posixpath.dirname(p), args[0][1:-1]))
                if target == path:
                    return f"{p}:{t.line} includes it"
            elif any(a.startswith('"') and a[1:-1].endswith(("/" + name, name)) for a in args):
                return f"{p}:{t.line} may include it (a computed path ending in {name})"
    return None


def _signature(unit: Unit | None) -> tuple:
    if unit is None:
        return ()
    return tuple((c.style, c.block, c.text) for c in unit.docs), tuple(unit.attrs)


def _line(s: Stream, k: int) -> int:
    if k < len(s.tokens):
        return s.tokens[k].line
    return s.lexed.text.count("\n") + 1


def file_problems(path: str, old_text: str, new_text: str, old: Tree, new: Tree) -> list[str]:
    """Why the edit old_text -> new_text of one Rust file is more than documentation."""
    try:
        so, sn = stream(lex(old_text)), stream(lex(new_text))
    except LexError as e:
        return [f"{path}: cannot judge the file: {e}"]
    to, tn = [t.text for t in so.tokens], [t.text for t in sn.tokens]
    if to != tn:
        k = next((i for i, (a, b) in enumerate(zip(to, tn)) if a != b), min(len(to), len(tn)))
        return [f"{path}:{_line(sn, k)}: code changed (`{tn[k] if k < len(tn) else 'end of file'}`), "
                "not only comments"]
    if included := include_problem(path, new):
        return [f"{path}: {included}; its comments are part of that"]
    if macro := next(iter(sorted(attribute_macros(so) | attribute_macros(sn))), None):
        return [f"{path}: the file uses the attribute `{macro}`, which may be a macro that reads comments "
                "and docs of the items it is on"]
    problems: list[str] = []
    uo, un = units(so), units(sn)
    changed = sorted(key for key in set(uo) | set(un) if _signature(uo.get(key)) != _signature(un.get(key)))

    for k, (og, ng) in enumerate(zip(so.gaps, sn.gaps)):
        if og == ng or k == len(sn.tokens):
            continue
        if sn.strict[k]:
            problems.append(f"{path}:{_line(sn, k)}: spacing or comments changed inside an attribute or "
                            "a macro group (the macro sees them)")
            continue
        if sn.tokens[k].text in ("{", "}") or (k and sn.tokens[k - 1].text in ("{", "}")):
            continue  # rustfmt re-lays a brace group
        oh, nh = ("\n" if k == 0 else "") + og, ("\n" if k == 0 else "") + ng
        if "\n" in oh and "\n" in nh and oh.rsplit("\n", 1)[1] == nh.rsplit("\n", 1)[1]:
            continue  # lines added or changed above the token; its line keeps its columns
        problems.append(f"{path}:{_line(sn, k)}: the layout of code changed, not only comments")

    for b in sorted(set(so.commas) ^ set(sn.commas)):
        has = sn if b in sn.commas else so
        if not has.commas[b]:
            problems.append(f"{path}:{_line(sn, b)}: a trailing comma before `}}` on the same line changed")
        elif not any(sn.match[b] < anchor <= b for _, anchor in changed):
            problems.append(f"{path}:{_line(sn, b)}: a trailing comma changed in a group whose docs did not")

    nested = [(s, u) for s, us in ((so, uo), (sn, un)) for u in us.values()
              if u.style == "inner" and u.first_gap != 0 and u.nonempty(s)]
    for key in changed:
        o, n = uo.get(key), un.get(key)
        unit = n or o
        where = f"{path}:{_line(sn, unit.anchor)}"
        if any(c.block for u in (o, n) if u for c in u.docs):
            problems.append(f"{where}: a `/** */` or `/*! */` doc comment changed (write `///` lines)")
            continue
        s = sn if n else so
        if unit.doc_attr(s):
            problems.append(f"{where}: the item has a `#[doc]` attribute, which rustdoc joins with these docs")
            continue
        if nested:
            ns, nu = nested[0]
            problems.append(f"{where}: the file has `//!` docs inside an item body (line "
                            f"{_line(ns, nu.anchor)}); they cannot be paired with their item")
            continue
        # The documents this unit is part of, old and new: alone, or joined with the
        # other half of a module's docs (`/// ..` on `mod m;`, then `//! ..` in m.rs).
        docs = (o.docs if o else [], n.docs if n else [])
        joined: Halves | str = [docs]
        if key[0] == "inner":
            joined = declaration_halves(path, old, new)
            if not isinstance(joined, str):
                joined = [(a + docs[0], b + docs[1]) for a, b in joined] or [docs]
        elif name := _out_of_line_mod(sn, key[1]):
            if _mentions(sn, unit, "path"):
                joined = "the docs of a `#[path]` module declaration changed (its file is unknown)"
            else:
                joined = module_file_halves(name, old, new)
                if not isinstance(joined, str):
                    joined = [(docs[0] + a, docs[1] + b) for a, b in joined] or [docs]
        if isinstance(joined, str):
            problems.append(f"{where}: {joined}")
            continue
        for before, after in joined:
            if why := markdown_problem(rustdoc_lines(before), rustdoc_lines(after)):
                problems.append(f"{where}: doc comment refused, {why} (rustdoc would run code blocks as doctests)")
                break
    return problems
