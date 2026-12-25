# ADR 0004: Detect It Easy as versioned detector corpus

**Status:** Superseded (Detect It Easy removed)  
**Last verified:** 2026-12-24

Fission no longer ships or runs Detect It Easy. Fission builds its own databases
([`fission-data`](https://github.com/fission-systems/fission-data)); `detector` keeps its own
section, import, string, entry-point and symbol checks, and `loader::packers` reads
a packer's own structures. The text below is the decision as it was taken.

## Context

Packers and toolchain fingerprints evolve continuously; bespoke string matching in Rust duplicates DiE maintenance upstream.

## Decision

Treat bundled Detect It Easy assets under [`utils/signatures/die/detect-it-easy/`](https://github.com/horsicq/Detect-It-Easy) as **versioned corpus data** synchronized from upstream ([`THIRD_PARTY.md`](https://github.com/fission-systems/Fission/blob/main/THIRD_PARTY.md)).

Rust integrations **consume** outputs/rules rather than forking unrelated logic inline.

## Consequences

- Detector gaps surface as structured unsupported outcomes suitable for metrics ([`docs/QUALITY_METRICS.md`](../QUALITY_METRICS.md)).
- Updating signatures is an operational task with license reminders (MIT upstream).
