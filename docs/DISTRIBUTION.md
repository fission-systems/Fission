# Distribution channels

Every channel ships the same release bytes: the `fission-<target>` archives
that `cd.yml` builds, smokes and records in `SHA256SUMS`. A channel either
attaches a derived file to the release (a package, a manifest) or pulls one
from it. None of them rebuilds `fission_cli`.

Every channel installs the prefix layout the binary resolves on its own,
`<prefix>/bin/fission_cli` next to `<prefix>/share/fission`
(`crates/fission-core/src/core/resource_roots.rs`). The v0.2.x archives broke
exactly this outside a checkout, so each channel has an install smoke that
runs from an unrelated directory with no `FISSION_*` environment
(`scripts/release/smoke_installed.sh`): `--version`, `resources status`
resolving the channel's own `share/fission`, and `decomp`.

## Publishing model

Fission's workflows hold no credential for another repository or registry.
A downstream repository pulls the derived file from the latest release with
its own token, like the Homebrew tap's hourly `update-formula.yml`. A
channel whose registry only accepts a push (AUR, winget) gets the file
attached to the release, and the maintainer pushes it.

Nothing below publishes on a pull request: `ci.yml`'s "Package candidate
rehearsal" runs all of `cd.yml` as `v0.0.0-dryrun` whenever release files
change, and only `release-tag.yml` attaches the results to a release.

## Channels

| Channel | Release asset | Built and smoked in | Where users get it | Who publishes |
| --- | --- | --- | --- | --- |
| Archives | `fission-<target>.tar.gz` / `.zip` | `cd.yml` build-packages (`smoke_package.sh`) | Releases page | `release-tag.yml` |
| Install script | archives | `cd.yml` (`install.sh` smoke) | `install.sh` | `release-tag.yml` |
| Homebrew | `fission-cli.rb` | `cd.yml` resources-and-formula (`ruby -c`) | `fission-systems/homebrew-tap` | tap pulls hourly |
| Cargo | `fission-resources.tar.gz` | `cd.yml` resource bundle smoke | `cargo install --git` | `release-tag.yml` |
| cargo binstall | archives + `fission-resources.tar.gz` | `distribution-smoke.yml` binstall (against the published release) | `cargo binstall --git` | `release-tag.yml` |
| Nix | none (source build) | `distribution-smoke.yml` nix (`nix build` + smoke) | `nix run github:fission-systems/Fission` | the flake on `main` |
| Debian / Ubuntu | `fission-cli_{amd64,arm64}.deb` | `cd.yml` linux-packages: installed in Debian 12 | Releases page | `release-tag.yml` |
| Fedora / openSUSE | `fission-cli.{x86_64,aarch64}.rpm` | `cd.yml` linux-packages: installed in Fedora 43 | Releases page | `release-tag.yml` |
| Arch Linux (AUR) | `fission-cli-bin.PKGBUILD`, `.SRCINFO` | `cd.yml` aur: `makepkg` + `pacman -U` in Arch | AUR `fission-cli-bin` | maintainer pushes |
| Scoop (Windows) | `fission-cli.scoop.json` | `cd.yml` windows-manifests: `scoop install` from a local server | `fission-systems/scoop-bucket` (not created yet) | bucket pulls from the latest release |
| winget (Windows) | `FissionSystems.FissionCli*.yaml` | `cd.yml` windows-manifests: `winget validate` + portable layout | `microsoft/winget-pkgs` (not submitted yet) | maintainer opens a PR |
| Container | none (image) | `cd.yml` container: built and run per architecture | `ghcr.io/fission-systems/fission` | `release-tag.yml` container-image, when `FISSION_PUBLISH_GHCR` is `true` |

### cargo binstall

`[package.metadata.binstall]` in `crates/fission-cli/Cargo.toml` points at
the release archives. The crate is not on crates.io (its workspace
dependencies are path dependencies), so users name the repository with
`--git`, which clones the default branch (about 150 MB, the same clone
`cargo install --git` makes) and downloads the archive of the version that
branch names, instead of compiling. The archives ship only `fission_cli`, so
`--bin fission_cli` is required; the NIR worker binary is optional at run
time. Resources are not a binstall concept: unpack `fission-resources.tar.gz`
into `~/.cargo/share/fission` as for `cargo install`.

`distribution-smoke.yml` installs with this checkout's metadata against the
release whose tag equals the manifest's version (and with `--git` outside
pull requests), adds the resources and runs the install smoke. Between a
Release PR's merge and its tag that release does not exist yet, and the job
says so instead of failing.

### Nix

`flake.nix` builds `nix/package.nix` from source with
`rustPlatform.buildRustPackage` (dependencies from `Cargo.lock`) and installs
`utils/` resources into `$out/share/fission` with their manifest, so there is
no hash to bump per release. `nix/package.nix` is nixpkgs-style
(`callPackage`); upstreaming it to nixpkgs would need its source pinned to a
release tag with `fetchFromGitHub`. `distribution-smoke.yml` runs
`nix flake check --no-build`, `nix build` and the install smoke on
x86_64-linux when Nix files change, on release and weekly, because a
`Cargo.lock` change alone can break the vendored build.

### Debian, Ubuntu, Fedora, openSUSE

`scripts/release/build_linux_packages.sh` repackages the Linux archive under
`/usr`. The `.deb` declares `libc6 (>= 2.35)` and `libgcc-s1`, derived from
the binary's `DT_NEEDED` (an unknown library fails the build); the `.rpm`'s
requirements come from rpmbuild's ELF scan. glibc 2.35 is the Ubuntu 22.04
build host's, so RHEL 9 and its rebuilds (glibc 2.34) are not supported.

An apt or yum repository (signed metadata on GitHub Pages) is not built: it
needs a signing key stored as a secret, and `apt install ./file.deb` covers a
single package without one.

### AUR

The AUR accepts only a `git push` over SSH from the package maintainer's
account. Storing that SSH key in Fission would be the cross-repository
credential this model avoids, so the PKGBUILD and `.SRCINFO` (generated by
`makepkg --printsrcinfo` in Arch) are attached to the release instead.

### Scoop

`scripts/release/render_windows_manifests.py` writes `fission-cli.scoop.json`
(the Windows zip, `extract_dir` the archive's top directory, `bin`
`bin\fission_cli.exe`, plus `checkver`/`autoupdate`). Scoop's shim starts
the real executable inside `apps\fission-cli\current`, which finds
`share\fission` next to it. A bucket repository (`fission-systems/scoop-bucket`)
would pull the manifest from the latest release on a schedule with its own
token, exactly like the Homebrew tap's `update-formula.yml`:

```bash
scoop bucket add fission https://github.com/fission-systems/scoop-bucket
scoop install fission/fission-cli
```

The rehearsal installs Scoop from a digest-pinned `install.ps1`, installs the
manifest from a local server, runs the install smoke through the shim and
uninstalls.

### winget

The same script writes the three winget manifests (schema 1.6.0): a zip
installer with a portable nested installer, so winget unpacks the whole
archive into its package directory and links `fission_cli.exe` into its
Links directory. The binary resolves the link before looking for
`share\fission`. winget-pkgs accepts only pull requests from a fork; the
first submission is reviewed by hand, and an automated update would need a
token with access to that fork, which Fission does not hold. The rehearsal
runs `winget validate` when the runner image has winget and smokes the
portable layout through a symlink.

### Container image

`packaging/container/Dockerfile` copies an archive's prefix into
`/usr/local` on `debian:trixie-slim` (pinned by digest), runs as uid 65532
with `HOME=/tmp` and `/work` as the working directory:

```bash
docker run --rm -v "$PWD:/work:ro" ghcr.io/fission-systems/fission decomp ./a.out --all
```

There is no `RUN` step, so `release-tag.yml` builds linux/amd64 and
linux/arm64 on one runner without emulation and pushes with the workflow's
own token (`packages: write`). It does nothing until the repository variable
`FISSION_PUBLISH_GHCR` is `true`; the push happens after the release is
published and never gates it. The rehearsal builds and runs the image on each
architecture's own runner.

## Not built

**PyPI and npm wrappers.** `fission_cli` is a CLI that agents run through a
shell; it has no MCP server or library API that a `uvx`/`npx` launcher would
make easier to reach, and every agent environment that can run `pip` can run
`install.sh` or a package manager above. Each archive is about 106 MB, past
PyPI's default 100 MB file limit, and an npm wrapper would download the same
archive in a postinstall script. Revisit if Fission gains an MCP server,
where `uvx`/`npx` is how clients launch one.
