# Versioning policy

**Last verified:** 2026-12-16

## Supported external surfaces

Fission's supported external contract is the CLI `fission_cli`, not the
workspace's Rust crates ([ADR 0001](adr/0001-cli-first-external-surface.md)):

| Surface | Status | Promise |
|---|---|---|
| `fission_cli` subcommands, flags, argument syntax, exit codes, error codes, and `--contract v1` JSON output | Stable | Covered by this versioning and deprecation policy; the human-readable output is not covered |
| Committed JSON schemas in [`docs/schemas/`](schemas/) and `fission_cli schema` | Stable, versioned by schema name (`*.v1.schema.json`) | Additive changes only within a major version; field removals/type changes follow the deprecation policy |
| MCP server (`fission_cli mcp`) | Documented CLI feature | Its tools call the same `--contract v1` commands; tool names and arguments are listed in [`docs/CLI.md`](CLI.md#mcp-server-mcp), and its protocol/tool surface has its own tests rather than the `--contract v1` envelope schemas |
| `fission_cli fuzz` and the experimental `fission-causal` crate | Experimental | Semantics and output shapes may still change in minor releases, and an experimental command may be removed in one (see the [deprecation policy](#deprecation-policy)); treat them as evaluation features, not production-stable behavior |
| Workspace Rust crates (`crates/*`) | Internal implementation details | No stable Rust library API or crate-level semver promise; public items may change without notice unless a crate README or a later ADR says otherwise |
| [`fission-plugin-api`](https://github.com/fission-systems/fission-plugin-api) | Separate integration, experimental (protocol v0/v1) | Talks to Fission only through the CLI contract (`list`, `hex`, `info`, `strings`, `disasm`, `decomp`, `xrefs`); the fields it reads are pinned by `crates/fission-cli/tests/integration/plugin_api_contract_cli.rs`, and that repository pins a release in `fission.pin.json` |
| [`fission-python`](https://github.com/fission-systems/fission-python) | Independently maintained Python binding, not a supported core surface | Pins a Fission commit and calls workspace Rust libraries through its own adapter; compatibility is maintained in that repository, not promised by this versioning policy. Use the CLI contract for a supported external interface |
| Proposed `fission-sdk` 0.x facade over the CLI embed seam | Design only (ADR 0027, open) | Not present on `main`; if accepted it is intended to be experimental 0.x, not a stable 1.x library promise |

Minimal reproducible examples of the contract live in
[`docs/EVALUATION.md`](EVALUATION.md) (`setup`, `info`, `list`, `disasm`,
`decomp`, `decomp-json`); `fission_cli schema --list` and the files in
`docs/schemas/` are the machine-readable definition. Anything not listed in the
table above is an internal implementation detail.

## Semantic versioning

Fission follows **SemVer** (`MAJOR.MINOR.PATCH`), including during **`0.y.z`**:

- **`MAJOR`** (including `0` → `1`): Breaking changes to documented CLI contracts, artifact JSON schemas promised as stable in [`docs/EVALUATION.md`](EVALUATION.md), or installation/layout guarantees described in release notes.
- **`MINOR`**: Backward-compatible CLI additions, new optional flags, additive JSON fields (clients must tolerate unknown keys), performance improvements without contract breaks.
- **`PATCH`**: Bug fixes and internal refactors that do not change outward contracts.

While in `0.x`, **minor releases may still introduce significant behavior changes** if they are flagged in release notes and evaluation docs; patch releases should remain low-risk.

## Bump rule

The version of a release is set by the largest change merged since the
previous tag:

| A PR since the previous tag | Release notes section | Minimum bump |
| --- | --- | --- |
| labelled `risk:breaking`, or titled `type!: ...` | Breaking Changes | `MAJOR`, and only under the [deprecation policy](#deprecation-policy): the item was deprecated at least two minor releases and six months earlier |
| labelled `enhancement`, or titled `feat: ...`: a new command, flag, JSON field or MCP tool | New Capabilities | `MINOR` |
| anything else | any other section | `PATCH` |

The classification is the one the release notes use
(`scripts/release/draft_notes.py`, the sections of `.github/release.yml`):
the first matching label wins, a conventional title prefix decides only when
no managed label is present, and a `type!:` title is a breaking change
whatever its labels. PRs the notes exclude (bot authors, `skip-changelog`,
Release PRs) set no bump. **Prepare Release PR** refuses a version smaller
than the minimum and names the PRs that force it. If a PR is misclassified,
fix its label or title and re-run; do not pick a smaller version by hand.

A pre-release follows the rule on its base version: `v1.1.0-rc.1` needs what
`v1.1.0` needs, and after `v1.1.0-rc.1` the same changes allow `v1.1.0-rc.2`
and `v1.1.0`. To see the minimum before dispatching, from a checkout with
main and the tags fetched (`git fetch origin main --tags`):

```bash
python3 scripts/release/draft_notes.py bump --target origin/main
python3 scripts/release/draft_notes.py bump --target origin/main --version v1.0.1   # exit 1 if too small
```

`--target` is the candidate commit (default `HEAD`, the local checkout, which
need not be main). The previous tag is the nearest `v*` tag reachable from
that commit (`git describe`), not counting pre-release tags unless
`--version` is itself a pre-release; `--prev` overrides it. The PRs counted
are those whose merge commits are in `previous..target`, read with `gh api`,
the same range Prepare Release PR drafts the notes from.

## Cadence

- **P0 correctness fixes ship promptly as `PATCH` releases** (`1.0.1`,
  `1.0.2`, ...): a fix for wrong output, a false proof, a crash or a hang does
  not wait for the next feature release.
- **Features ship in `MINOR` releases** (`1.1.0`, ...), when the maintainer
  cuts one.

### Maintenance branch

A `release/1.0.x` branch is created **only when it is first needed**: when a
P0 fix must ship while main already holds a feature.

Until then there is no maintenance branch, and every release is cut from main.
`release-tag.yml` today accepts only the merge of a Release PR on main, on top
of a candidate that is itself on main. A patch release therefore contains
everything on main since the previous tag, and one feature merged since then
makes the bump rule refuse a patch version. **So while a patch batch is being
cut, feature merges are held**: nothing labelled `enhancement`, `risk:breaking`
or titled `feat:` / `type!:` merges between the previous tag and the patch
release's tag. Creating `release/1.0.x` means changing `prepare-release.yml`
and `release-tag.yml` to accept it, documented here and in
[`docs/RELEASE.md`](RELEASE.md) in the same PR.

## Additive changes

These are `MINOR` changes, not breaking ones, and clients must be written to
tolerate them (both accepted by the owner on 2026-12-08):

1. **A new error code.** Adding an error code to the contract is a minor
   change. A client must treat an error code it does not know as a generic
   failure (fission-plugin-api RFC 0001, Q12). Removing or renaming a code, or
   changing its meaning, is still breaking.
2. **A new value of an open string field.** Adding a value to an existing open
   string field (for example `backend`, `reason`, `requirements`, or a future
   `transport`) is a minor change. A client must treat a value it does not
   know as unknown, not as an error (ADR 0025, Q4; PR #2135). Removing a
   value, or changing what an existing value means, is still breaking.

New JSON fields were already additive: clients must tolerate unknown keys.

## Deprecation policy

This covers everything the 1.0 promise covers: subcommands, their flags and
argument syntax, exit codes, error codes, and the fields of `--contract v1`
JSON output (the envelope and each command's `data`). The human-readable form
is not covered and can change in any release.

**Experimental commands are the exception.** A command the table above lists
as experimental can be changed or removed, with its flags and its JSON schema,
in a `MINOR` release and without a deprecation period. The release notes say so
and [`CLI.md`](CLI.md#removed-after-10) records it. A `PATCH` release never
does it. `quotient` was removed this way after v1.2.0.

**Before 1.0.** There is no deprecation period. The last `0.x` release removes
what should not be promised instead of carrying it into 1.0: the flat syntax
(`fission_cli app.exe --info`) and the flags `decomp`/`inventory` accepted and
ignored (`--engine` with its `mlil-preview` alias, `--profile`,
`--compiler-id`, `--format`, `--layer`, `--dir`) went that way, as a breaking
change in the release notes ([`CLI.md`](CLI.md#removed-before-10)).

**After 1.0:**

1. **Removal or an incompatible change needs a major version.** A flag,
   subcommand, JSON field, exit code or error code is removed, renamed, or
   changed in type or meaning only in the next `MAJOR` release. A `MINOR` or
   `PATCH` release never does it, deprecated or not.
2. **Deprecate first, for at least two minor releases and six months.** An item
   is removed in a major release only if it was deprecated in a release at
   least two `MINOR` releases and six months before it, whichever is longer.
   Something deprecated later than that waits for the major release after.
3. **A deprecated item keeps working.** A deprecated flag still does what its
   documentation says, and a deprecated JSON field is still emitted with the
   same type and meaning. Accepting a flag and silently ignoring it is a
   breaking change, not a deprecation.
4. **How a deprecation is announced:**
   - the release notes of the release that deprecates it, under a
     *Deprecated* heading, naming the replacement (or saying there is none)
     and the earliest major release that may remove it;
   - [`CLI.md`](CLI.md) marks the flag or field *deprecated* where it is
     documented, and a JSON field's committed schema under `docs/schemas/`
     carries `"deprecated": true`;
   - **a deprecated flag or syntax prints one line on stderr each time it is
     used:**
     ``warning: `--old` is deprecated since 1.N and will be removed in 2.0; use `--new` ``.
     It goes to stderr only, never stdout: under `--contract v1` the stdout
     envelope, its `warnings` array and the exit code are exactly what they
     would be without the deprecated flag. It is not an error, and
     `--fail-on-partial` does not count it. A deprecated JSON field prints
     nothing at run time, since a caller cannot choose not to receive it; the
     notes and the schema announce it.
5. **Removal is announced too**, in the major release's notes under
   *Removed*. Once removed, a flag is a usage error (exit 2, `usage_error`
   under the contract) and a removed field is absent; neither is kept as a
   silent no-op.

## Tags and GitHub Releases

- Release tags match **`vMAJOR.MINOR.PATCH`** (for example `v0.4.2`).
- **Do not auto-tag every `main` push.** Tags are intentional promotions after
  layered gates (Fast Gate + Heavy + Release E2E). See
  [`docs/CI_RELEASE_GATES.md`](CI_RELEASE_GATES.md).
- Preferred path: Actions → **Release Tag (CI green)**
  ([`release-tag.yml`](https://github.com/fission-systems/Fission/blob/main/.github/workflows/release-tag.yml)).
- Continuous delivery builds from tag pushes per [`.github/workflows/cd.yml`](https://github.com/fission-systems/Fission/blob/main/.github/workflows/cd.yml).

## Branches

- **`main`** is the integration branch; tags are cut from commits that pass merge gates described in [`CONTRIBUTING.md`](https://github.com/fission-systems/Fission/blob/main/CONTRIBUTING.md).
- There is no maintenance branch yet; `release/1.0.x` is created only when first needed ([Maintenance branch](#maintenance-branch)). The `release/vX.Y.Z` branches **Prepare Release PR** pushes are the Release PRs' heads, not maintenance branches.

## Pre-releases

If you need `-alpha` / `-beta` suffixes, prefer **GitHub prerelease** toggles plus clear notes; keep tag names consistent with tooling expectations in `cd.yml`.

## Tag, binary and bundle identity

The tag without its `v` must equal the `[package]` version of
`crates/fission-cli/Cargo.toml`, prerelease suffix included: `v0.5.0-rc.1`
needs version `0.5.0-rc.1`. Other workspace crates are versioned in lockstep
but are not checked. A release build embeds the tag and commit
(`fission_cli --version`, `resources status --json`), and every packaged
resource bundle carries `fission-resources.json` naming the same release.
`release-tag.yml` refuses to tag or publish when the three disagree
(`scripts/release/check_identity.py`).
