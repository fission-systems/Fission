"""Canonical CAQP inventory loaded from the checked-in Fission assets.

The inventory deliberately does not keep a second list of architectures,
fixtures, or processors. It reads:

- ``crates/fission-sleigh/fixtures/unlace_processors/rows.json``
- ``crates/fission-sleigh/specs/executable-imported-entries.txt``
- ``crates/fission-sleigh/specs/ghidra_language_manifest.json``
- ``scripts/qualification/profiles/*.toml``

and records explicit skips and xfails as data rather than treating them as
passes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
import tomllib
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]

ROWS_REL = Path("crates/fission-sleigh/fixtures/unlace_processors/rows.json")
EXECUTABLE_ENTRIES_REL = Path("crates/fission-sleigh/specs/executable-imported-entries.txt")
MANIFEST_REL = Path("crates/fission-sleigh/specs/ghidra_language_manifest.json")
PROFILES_REL = Path("scripts/qualification/profiles")


@dataclass(frozen=True)
class Profile:
    name: str
    description: str
    fallback: bool
    processors: tuple[str, ...] = field(default_factory=tuple)
    required_axes: tuple[str, ...] = field(default_factory=tuple)
    oracle_expectations: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "fallback": self.fallback,
            "processors": list(self.processors),
            "required_axes": list(self.required_axes),
            "oracle_expectations": self.oracle_expectations,
        }


@dataclass(frozen=True)
class FixtureRow:
    row_id: str
    family: str | None
    language: str | None
    entry: str | None
    processor: str | None
    endian: str | None
    address_bits: int | None
    base: str | None
    address: str | None
    fixture: str | None
    image: str | None
    runtime_status: str | None
    skip: str | None
    xfail: Any
    emulate: tuple[dict[str, Any], ...]
    raw: dict[str, Any]

    @property
    def mapped(self) -> bool:
        return bool(self.language and self.entry and not self.skip)

    @property
    def has_emulate(self) -> bool:
        return bool(self.emulate)

    def xfail_dict(self) -> dict[str, Any]:
        if isinstance(self.xfail, dict):
            return self.xfail
        if isinstance(self.xfail, str):
            return {"unknown": self.xfail}
        return {}

    def emulate_xfail_reasons(self) -> list[str]:
        return [str(case["xfail"]) for case in self.emulate if "xfail" in case]


@dataclass(frozen=True)
class PromotedEntry:
    entry: str
    processor: str
    oracle_tests: tuple[str, ...]
    source_line: str
    oracle_symbol_found: bool


@dataclass(frozen=True)
class ManifestEntry:
    processor: str
    entry_id: str
    language_ids: tuple[str, ...]
    runtime_status: str | None


@dataclass(frozen=True)
class Inventory:
    root: Path
    rows: tuple[FixtureRow, ...]
    promoted_entries: tuple[PromotedEntry, ...]
    manifest_entries: tuple[ManifestEntry, ...]
    manifest_languages: frozenset[str]
    profiles: tuple[Profile, ...]

    @property
    def mapped_rows(self) -> list[FixtureRow]:
        return [row for row in self.rows if row.mapped]

    @property
    def skipped_rows(self) -> list[FixtureRow]:
        return [row for row in self.rows if not row.mapped]

    def profile_for_processor(self, processor: str | None) -> Profile | None:
        if not processor:
            return self.fallback_profile()
        for profile in self.profiles:
            if processor in profile.processors:
                return profile
        return self.fallback_profile()

    def fallback_profile(self) -> Profile | None:
        for profile in self.profiles:
            if profile.fallback:
                return profile
        return None

    def oracle_tests_for_entry(self, entry: str | None) -> list[str]:
        if not entry:
            return []
        tests: list[str] = []
        for promoted in self.promoted_entries:
            if promoted.entry == entry:
                tests.extend(promoted.oracle_tests)
        return tests


def parse_language_id(language: str | None) -> tuple[str | None, str | None, int | None]:
    """Return ``(processor, endian, address_bits)`` from a Fission language id."""
    if not language:
        return None, None, None
    parts = language.split(":")
    if len(parts) < 4:
        return None, None, None
    processor, endian_raw, bits_raw = parts[0], parts[1].upper(), parts[2]
    endian = endian_raw if endian_raw in {"LE", "BE"} else None
    try:
        bits = int(bits_raw)
    except ValueError:
        bits = None
    return processor, endian, bits


def _parse_emulate(value: Any) -> tuple[dict[str, Any], ...]:
    if not isinstance(value, list):
        return ()
    return tuple(item for item in value if isinstance(item, dict))


def load_rows(root: Path = REPO_ROOT) -> tuple[FixtureRow, ...]:
    data = json.loads((root / ROWS_REL).read_text(encoding="utf-8"))
    rows: list[FixtureRow] = []
    for raw in data.get("rows", []):
        language = raw.get("language")
        processor, endian, bits = parse_language_id(language)
        rows.append(
            FixtureRow(
                row_id=str(raw["id"]),
                family=raw.get("family"),
                language=language,
                entry=raw.get("entry"),
                processor=processor,
                endian=endian,
                address_bits=bits,
                base=raw.get("base"),
                address=raw.get("address"),
                fixture=raw.get("fixture"),
                image=raw.get("image"),
                runtime_status=raw.get("runtime_status"),
                skip=raw.get("skip"),
                xfail=raw.get("xfail"),
                emulate=_parse_emulate(raw.get("emulate")),
                raw=raw,
            )
        )
    return tuple(rows)


def _oracle_symbol_present(root: Path, name: str) -> bool:
    path = root / "crates/fission-emulator/tests/integration/imported_elf_oracles.rs"
    if not path.exists():
        return False
    text = path.read_text(encoding="utf-8")
    return f"fn {name}(" in text


def load_promoted_entries(root: Path = REPO_ROOT) -> tuple[PromotedEntry, ...]:
    path = root / EXECUTABLE_ENTRIES_REL
    if not path.exists():
        return ()
    promoted: list[PromotedEntry] = []
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        body, _, comment = raw_line.partition("#")
        body = body.strip()
        if not body:
            continue
        fields = body.split()
        entry = fields[0]
        processor = entry.split("/", 1)[0]
        comment_body = comment.strip()
        oracle_tests: list[str] = []
        if comment_body:
            # Every promotion line names its execution-oracle test (or tests)
            # in the trailing comment; keep the identifier token(s) intact.
            oracle_tests = [token for token in comment_body.split() if token.isidentifier()]
        oracle_tests = [token for token in oracle_tests if token != "wave"]
        # A comment such as "wave18_a29k_nova_and_topsm_match_oracles" is a
        # single identifier; check the first identifier-shaped token.
        first_test = oracle_tests[0] if oracle_tests else None
        if comment_body and first_test is None:
            first_test = comment_body.split()[0]
        tests = (first_test,) if first_test else ()
        promoted.append(
            PromotedEntry(
                entry=entry,
                processor=processor,
                oracle_tests=tests,
                source_line=raw_line.rstrip("\n"),
                oracle_symbol_found=bool(first_test and _oracle_symbol_present(root, first_test)),
            )
        )
    return tuple(promoted)


def load_manifest(root: Path = REPO_ROOT) -> tuple[tuple[ManifestEntry, ...], frozenset[str]]:
    path = root / MANIFEST_REL
    if not path.exists():
        return (), frozenset()
    data = json.loads(path.read_text(encoding="utf-8"))
    entries: list[ManifestEntry] = []
    languages: set[str] = set()
    for raw in data.get("entries", []):
        ids = tuple(str(x) for x in raw.get("language_ids", []))
        aliases = tuple(str(x) for x in raw.get("language_aliases", []))
        all_ids = ids + aliases
        languages.update(all_ids)
        entries.append(
            ManifestEntry(
                processor=str(raw.get("processor", "")),
                entry_id=str(raw.get("entry_id", "")),
                language_ids=all_ids,
                runtime_status=raw.get("runtime_status"),
            )
        )
    return tuple(entries), frozenset(languages)


def load_profiles(root: Path = REPO_ROOT, profiles_dir: Path | None = None) -> tuple[Profile, ...]:
    directory = profiles_dir if profiles_dir is not None else root / PROFILES_REL
    if not directory.exists():
        return ()
    profiles: list[Profile] = []
    for path in sorted(directory.glob("*.toml")):
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        profiles.append(
            Profile(
                name=str(data["name"]),
                description=str(data.get("description", "")),
                fallback=bool(data.get("fallback", False)),
                processors=tuple(str(p) for p in data.get("processors", [])),
                required_axes=tuple(str(a) for a in data.get("required_axes", [])),
                oracle_expectations=str(data.get("oracle_expectations", "")),
            )
        )
    return tuple(profiles)


def load_inventory(
    root: Path = REPO_ROOT,
    *,
    profiles_dir: Path | None = None,
) -> Inventory:
    manifest_entries, manifest_languages = load_manifest(root)
    return Inventory(
        root=root,
        rows=load_rows(root),
        promoted_entries=load_promoted_entries(root),
        manifest_entries=manifest_entries,
        manifest_languages=manifest_languages,
        profiles=load_profiles(root, profiles_dir),
    )
