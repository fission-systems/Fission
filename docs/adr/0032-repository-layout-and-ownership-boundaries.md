# ADR 0032: Repository layout and ownership boundaries

**Status:** Accepted, 2026-12-16 (owner accepted the direction on 2026-12-16)  
**Last verified:** 2026-12-16, against `origin/main` at `36aa76fe8`  
**Related:** [ADR 0029](0029-standard-crate-layout.md) (the layout inside a
crate; this ADR is the layout around the crates), [ADR 0022](0022-one-binary-embedded-resources.md)
(resources), [ADR 0023](0023-independent-proof-replay-shares-its-statement.md)
(`formal/`), [ADR 0024](0024-studio-browser-workbench.md) (`web/studio/`)

## Context

ADR 0029 fixed where things go inside a crate. Nothing fixes where things go
outside one, and the repository root has grown to 19 tracked directories.
Seven of them hold one to five files each:

| Directory | Tracked files | What it holds |
|---|---|---|
| `bench/` | 3 | emulator throughput comparisons against Ghidra (Java) and Unicorn (C) |
| `benchmark/` | 3 | `config/gate_policy.toml` and `patch_validation_pool/` |
| `image/` | 5 | logos and icons |
| `nix/` | 1 | `package.nix` |
| `skills/` | 1 | `fission/SKILL.md`, the guide `fission_cli` embeds |
| `tools/` | 1 | `winsnap/snapimg.c`, the Windows snapshot writer `fission fuzz --snapshot` reads |
| `utils/` | 1 | `MANIFEST.md`; the regeneration inputs under it are gitignored |

Two directories are large: `docs/` has 877 files, of which `proposals/` (280),
`re-needs/` (265) and `validation/` (100) are 73.5 percent, and `scripts/` has
356, of which `repipe/` is 130. Much of that is research history that the
product neither builds nor verifies.

Some of what a quick count suggests does not hold once references are read:

- `web/studio/` looks separable because a separate `studio` repository deploys
  it. But that repository only calls Fission's reusable Pages workflow; the UI
  tests, the wasm smoke run and the CLI-to-wasm parity test run in Fission's CI
  on the same commit as the contract they exercise.
- The skill is not duplicated by accident. `skills/fission/SKILL.md` is the
  source `fission_cli` compiles in (`crates/fission-cli/src/cli/skill.rs`) and
  two tests read; `packaging/claude-plugin/skills/fission-cli/SKILL.md` is a
  byte copy (a plugin is copied whole into the client's cache, so it cannot
  link out), written by `scripts/release/sync_claude_plugin_skill.sh` and
  checked by the `skill_cli` test `the_claude_plugin_skill_is_what_the_binary_prints`.
  (The first version of this ADR said nothing checked the copy; that was
  wrong, corrected when the skill moved.)
- `benchmark/patch_validation_pool/` must not become a crate fixture:
  `scripts/test/no_benchmark_fixture_refs_in_crates.py` exists to keep crates
  away from it. Neither file under `benchmark/` has a reader in this
  repository or the organization (code search, 2026-12-16): `gate_policy.toml`
  appears only in `.gitignore`, the pool's manifest only in `AGENTS.md` prose.
- `utils/` has one tracked file, but 83 files name the path (the resource
  path contract, CI actions, change classification, crate docs).
- `scripts/repipe/` (the RE-friction loop) last changed on 2026-12-03; its
  unit tests are a step of the required Script Checks job.

## Decision

### 1. Where something lives is decided by five questions

A component stays in this repository when the answers say it belongs to the
product's commit; it moves to the repository that owns it otherwise. "CI runs
it" alone decides nothing.

1. **Atomicity.** Must it change and be verified in the same commit as product
   code? (The Studio and the wasm contract: yes. A finished experiment: no.)
2. **Ownership.** Who owns its meaning? Data produced by an external pipeline
   belongs to that pipeline; a fixture belongs to the crate whose behaviour it
   pins.
3. **Lifecycle.** Does it ship on the product's release cycle?
4. **Reproducibility.** If it moves out, can a past verification still be
   reproduced? A move pins what it needs (a tag, a lock entry, a commit),
   the way `resources.lock` pins `fission-data`.
5. **Single source of truth.** Is the same content maintained by hand in two
   places? One copy is the source; every other copy is generated from it or
   checked against it.

### 2. Standard top-level directories

```text
Fission/
├── .cargo/           Cargo configuration
├── .claude/          repository agent configuration and skills
├── .claude-plugin/   plugin discovery entry point (location fixed by the client)
├── .config/          tool and quality policy configuration
├── .github/          CI/CD and GitHub configuration
├── crates/           product code; each crate owns its tests, benches, fixtures (ADR 0029)
├── docs/             current documentation, ADRs, specifications, active evidence
├── formal/           formal proofs replayed through fission-dir (ADR 0023)
├── packaging/        distribution packaging (Nix, containers, plugins)
├── scripts/          CI and maintenance scripts with no better owner
├── web/              the static workbench over fission-wasm (ADR 0024)
└── xtask/            repository development automation
```

Twelve directories. A new top-level directory needs an amendment to this ADR.
Top-level files (`flake.nix`, `install.sh`, the READMEs and agent guides) are
out of scope here; their clean-up is a follow-up.

### 3. What stays

- **`web/studio/`** stays: it fails Atomicity if moved.
- **`formal/`** stays while the `fission-dir` replay depends on its
  statements; it is revisited when that interface is stable.
- **In `docs/`:** ADRs, current architecture and specifications, the active
  verification evidence a current gate or claim cites, quality policy, and
  release notes stay with the code they describe.

### 4. What moves, and where

| From | To | Note |
|---|---|---|
| `nix/package.nix` | `packaging/nix/` | `flake.nix` stays at the root (the install interface); only its path changes |
| `image/` | `docs/assets/branding/` | check README and external raw URLs first |
| `skills/fission/` | `crates/fission-cli/` | the CLI is the owner; the plugin copy keeps its existing byte-for-byte test (Decision 6) |
| `tools/winsnap/` | `crates/fission-fuzz/` | the `fuzz --snapshot` help text names the path and changes with it |
| `bench/` | `crates/fission-emulator/benches/differential/` | not Cargo bench targets; a subdirectory without `main.rs` is not auto-discovered |
| `benchmark/` | removed, or moved with the tool that reads it | the pull request re-confirms that nothing reads it; removal needs the owner's yes and updates `AGENTS.md` |
| `utils/` | `MANIFEST.md` → `docs/RESOURCES.md`; regeneration inputs and packers → `fission-data` | the path contract (`PathConfig`, CI actions, change classification) moves in the same pull request |
| completed research in `docs/` (`proposals/`, `re-needs/`, finished `validation/`) | `fission-research` | links from ADRs and current docs are rewritten to stable URLs in the same pull request. Rule applied (owner, 2026-12-17): proposals dated before 2026-12-01 that no product source cites, and validation records no current file cites |
| `scripts/repipe/` | `fission-research` | a research tool, not a product component; its tests move with it and run there. `docs/re-needs/` (the records it writes, and which its sandbox denies by path) and its runbook `docs/RE_FRICTION_LOOP.md` move with it in the same pull request |

Resource generation belongs to `fission-data`: that repository already
publishes the FID packs `resources.lock` pins, and owning the packers too
keeps one producer for each packed file.

### 5. How the moves are made

- **Move-only.** A move pull request changes paths and the references to them,
  nothing else. A behaviour change, even an obvious fix found while moving, is
  its own pull request.
- **Contracts and gates hold.** Every path contract (resource roots,
  `include_str!`/`include_bytes!`, CI path filters, `CODEOWNERS`, labeler,
  verify-gate manifest) moves in the same pull request, and no check is
  dropped or loosened. A test that moves out with its subject (the
  `repipe` tests) is not a loosened gate; the pull request says where it now
  runs.
- **One concern per pull request**, each verified on its own, none opened as
  a draft. Order, easiest first: `nix/` and `image/`; `tools/`; `skills/`;
  `bench/` and `benchmark/`; `utils/`; `scripts/repipe/`; `docs/` research.
- **Reproducibility.** A pull request that moves content to another
  repository names the commit there that holds it.

### 6. One source for the agent skill

`crates/fission-cli/SKILL.md` (moved from `skills/fission/`) is the source.
Every distributed copy is either generated from it or checked byte for byte
against it in CI; the Claude Code plugin's copy already is, and a new copy
comes with the same kind of check. `AGENTS.md` stays the source of the repository's
development rules; tool-specific guides carry only what that tool needs on
top.

### 7. A checker keeps the root from growing

`scripts/check/repo_layout.py` runs in CI on every pull request. A tracked
top-level directory must be standard (Decision 2) or listed in its explicit
baseline of the seven directories in Decision 4, each with its destination.
It fails when a pull request adds any other top-level directory, and when a
baseline directory is gone but its entry remains, so the baseline only
shrinks and a move pull request removes its own entry.

We will not:

- move `web/studio/` or `formal/` out under this ADR;
- rewrite `scripts/repipe/` into `xtask`;
- turn the patch validation pool into a crate fixture;
- combine a move with a behaviour change.

## Consequences

- The root reads as the product: twelve directories, each with one owner and
  a reason to be there.
- `docs/` keeps what is current; history lives in `fission-research` at a
  stable address instead of beside the current specification.
- Moving content out costs link rewrites and a pinned reference for each
  move. The research repositories must keep the moved history reachable.
- `AGENTS.md` points here for top-level layout; its `utils/` and `benchmark/`
  lines change in the pull requests that move those directories.
- Follow-ups: the internal structure of `scripts/` (what belongs in `xtask`,
  `scripts/scratch/` promoted or removed) and top-level files get their own
  changes under the same five questions.
