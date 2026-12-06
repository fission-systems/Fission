# Versioning policy

**Last verified:** 2026-12-05

## Semantic versioning

Fission follows **SemVer** (`MAJOR.MINOR.PATCH`), including during **`0.y.z`**:

- **`MAJOR`** (including `0` → `1`): Breaking changes to documented CLI contracts, artifact JSON schemas promised as stable in [`docs/EVALUATION.md`](EVALUATION.md), or installation/layout guarantees described in release notes.
- **`MINOR`**: Backward-compatible CLI additions, new optional flags, additive JSON fields (clients must tolerate unknown keys), performance improvements without contract breaks.
- **`PATCH`**: Bug fixes and internal refactors that do not change outward contracts.

While in `0.x`, **minor releases may still introduce significant behavior changes** if they are flagged in release notes and evaluation docs; patch releases should remain low-risk.

## Deprecation policy

This covers everything the 1.0 promise covers: subcommands, their flags and
argument syntax, exit codes, error codes, and the fields of `--contract v1`
JSON output (the envelope and each command's `data`). The human-readable form
is not covered and can change in any release.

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
- Long-lived release branches are **optional**; if adopted later, document them here and in [`docs/RELEASE.md`](RELEASE.md).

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
