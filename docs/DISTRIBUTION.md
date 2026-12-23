# Distribution channels

Every channel ships the same release bytes: the `fission-<target>` archives
that `cd.yml` builds, smokes and records in `SHA256SUMS`. A channel either
attaches a derived file to the release (a package, a manifest) or pulls one
from it. None of them rebuilds `fission_cli`.

`fission_cli` carries every resource its default pipeline reads
([ADR 0022](adr/0022-one-binary-embedded-resources.md)), so every channel
installs the binary and its licence files, nothing else. There is no
`share/fission` and no separate resource bundle; FID databases stay an
optional per-user install (`fission-install-resources fid`, `resources.lock`).
Each channel has an install smoke that runs from an unrelated directory with
no `FISSION_*` environment (`scripts/release/smoke_installed.sh`):
`--version`, `resources status` reporting the embedded resources, and
`decomp`; it fails if a `share/fission` tree was installed. CI also copies the
release binary alone into an empty directory with a fresh HOME and requires
the same output as a run from the checkout
(`scripts/release/smoke_single_binary.sh`, with a negative control that
removes one embedded file).

The third-party licences and notices of the compiled-in data ship in
`NOTICE` / `THIRD_PARTY.md` in every archive and package, and
`fission_cli resources notices` prints them from the binary itself.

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
| Homebrew | `fission-cli.rb` | `cd.yml` formula-and-digests (`ruby -c`) | `fission-systems/homebrew-tap` | tap pulls hourly |
| Cargo | none (source build) | `cd.yml` formula-and-digests (bare Linux asset smoke) | `cargo install --git` | the crate on `main` |
| cargo binstall | archives | `distribution-smoke.yml` binstall (against the published release) | `cargo binstall --git` | `release-tag.yml` |
| Nix | none (source build) | `distribution-smoke.yml` nix (`nix build` + smoke) | `nix run github:fission-systems/Fission` | the flake on `main` |
| Debian / Ubuntu | `fission-cli_{amd64,arm64}.deb` | `cd.yml` linux-packages: installed in Debian 12 | Releases page | `release-tag.yml` |
| Fedora / openSUSE | `fission-cli.{x86_64,aarch64}.rpm` | `cd.yml` linux-packages: installed in Fedora 43 | Releases page | `release-tag.yml` |
| Arch Linux (AUR) | `fission-cli-bin.PKGBUILD`, `.SRCINFO` | `cd.yml` aur: `makepkg` + `pacman -U` in Arch | AUR `fission-cli-bin` | maintainer pushes |
| Scoop (Windows) | `fission-cli.scoop.json` | `cd.yml` windows-manifests: `scoop install` from a local server | `fission-systems/scoop-bucket` (not created yet) | bucket pulls from the latest release |
| winget (Windows) | `FissionSystems.FissionCli*.yaml` | `cd.yml` windows-manifests: `winget validate` + portable layout | `microsoft/winget-pkgs` (0.8.0 submitted as microsoft/winget-pkgs#499421) | maintainer opens a PR |
| Container | none (image) | `cd.yml` container: built and run per architecture | `ghcr.io/fission-systems/fission` | `release-tag.yml` container-image, when `FISSION_PUBLISH_GHCR` is `true` |
| MCP bundle | `fission-mcp.mcpb` | `cd.yml` mcp-bundle: `mcpb validate`, then the bundled server lists its tools | Releases page (Claude Desktop and other MCPB clients); the official MCP Registry | [fission-mcp-registry](https://github.com/fission-systems/fission-mcp-registry) `publish.yml`, which pulls the latest release |
| npm | archives | [npm-fission](https://github.com/fission-systems/npm-fission): installed and run on macOS, Linux and Windows | `npx -y @fission-systems/cli` | npm-fission `publish.yml` (trusted publishing) |

### cargo binstall

`[package.metadata.binstall]` in `crates/fission-cli/Cargo.toml` points at
the release archives. The crate is not on crates.io (its workspace
dependencies are path dependencies), so users name the repository with
`--git`, which clones the default branch (about 150 MB, the same clone
`cargo install --git` makes) and downloads the archive of the version that
branch names, instead of compiling. The archives ship only `fission_cli`, so
`--bin fission_cli` is required; the NIR worker binary is optional at run
time. Nothing else is needed: the resources are compiled in.

`distribution-smoke.yml` installs with this checkout's metadata against the
release whose tag equals the manifest's version (and with `--git` outside
pull requests) and runs the install smoke. For a published release from
before ADR 0022 it also adds that release's `fission-resources.tar.gz`, as its
users did. Between a
Release PR's merge and its tag that release does not exist yet, and the job
says so instead of failing.

### Nix

`flake.nix` builds `packaging/nix/package.nix` from source with
`rustPlatform.buildRustPackage` (dependencies from `Cargo.lock`) and installs
the binary with its licence files, so there is no hash to bump per release. `packaging/nix/package.nix` is nixpkgs-style
(`callPackage`); upstreaming it to nixpkgs would need its source pinned to a
release tag with `fetchFromGitHub`. `distribution-smoke.yml` runs
`nix flake check --no-build`, `nix build` and the install smoke on
x86_64-linux when Nix files change, on release and weekly, because a
`Cargo.lock` change alone can break the vendored build.

### Debian, Ubuntu, Fedora, openSUSE

`scripts/release/build_linux_packages.sh` repackages the Linux archive under
`/usr`: `/usr/bin/fission_cli` and its licence and notices under
`/usr/share/doc`, nothing else. The `.deb` declares `libc6 (>= 2.35)` and `libgcc-s1`, derived from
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
the real executable inside `apps\fission-cli\current`. A bucket repository (`fission-systems/scoop-bucket`)
would pull the manifest from the latest release on a schedule with its own
token, exactly like the Homebrew tap's `update-formula.yml`:

```bash
scoop bucket add fission https://github.com/fission-systems/scoop-bucket
scoop install fission/fission-cli
```

`fission_cli.exe` links the Visual C++ runtime dynamically (it imports
`VCRUNTIME140.dll`, `VCRUNTIME140_1.dll` and the `api-ms-win-crt-*` sets), so
it does not start on a machine without the VC++ 2015+ redistributable. The
manifest names it the way the Main and Extras buckets do,
`"suggest": {"vcredist": "extras/vcredist2022"}`: Scoop prints the
suggestion at install time and leaves the admin-only redistributable to the
user.

The rehearsal installs Scoop from a digest-pinned `install.ps1`, installs the
manifest from a local server, runs the install smoke through the shim and
uninstalls.

### winget

The same script writes the three winget manifests (schema 1.6.0): a zip
installer with a portable nested installer, so winget unpacks the whole
archive into its package directory and links `fission_cli.exe` into its
Links directory. The installer manifest declares
`Dependencies: PackageDependencies: Microsoft.VCRedist.2015+.x64` at root
level, so winget installs the VC++ runtime the binary imports (see Scoop
above) before the package. winget-pkgs accepts only pull requests from a fork; the
first submission is reviewed by hand, and an automated update would need a
token with access to that fork, which Fission does not hold. The rehearsal
runs `winget validate` when the runner image has winget and smokes the
portable layout through a symlink. The runner image already has the
redistributable, so neither install can notice a missing dependency; a
separate step checks that both manifests name it whenever the archived
binary imports `VCRUNTIME140.dll`.

### Container image

`packaging/container/Dockerfile` copies an archive's binary (and its
licence and notices, under `share/doc`) into `/usr/local` on `debian:trixie-slim` (pinned by digest), runs as uid 65532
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

### MCP bundle and the MCP Registry

`fission-mcp.mcpb` packages `fission_cli mcp` as an
[MCP bundle](https://github.com/modelcontextprotocol/mcpb): a zip with a
`manifest.json` that Claude Desktop and other MCPB clients install in one
step. It holds one binary per OS key MCPB selects on: a universal macOS
binary (arm64 and x86_64, joined with `lipo`), Linux x86_64 and Windows
x86_64. MCPB picks by OS, not by CPU, so Linux arm64 users install
`fission_cli` another way and add `fission_cli mcp` to their client by hand.
`scripts/release/build_mcpb.py` declares in the manifest exactly the tools the
bundled server returns from `tools/list`, so the two cannot drift.

The [official MCP Registry](https://registry.modelcontextprotocol.io) lists
the server as `io.github.fission-systems/fission`, pointing at that release
asset with its SHA-256. The entry is published from its own repository,
[fission-systems/fission-mcp-registry](https://github.com/fission-systems/fission-mcp-registry),
whose `publish.yml` pulls the latest release like the Homebrew tap does:
when the registry does not list that version yet, it checks the bundle
against `SHA256SUMS`, renders the entry and publishes it with `mcp-publisher`
(pinned, its Sigstore bundle verified) and its own OIDC token, which the
registry grants the whole `io.github.fission-systems` namespace. No
credential is stored, and pre-releases are never listed. Glama reads
`glama.json` and the Claude Code plugin marketplace reads
`.claude-plugin/marketplace.json`, so both stay in this repository.

## Releases before v0.8.0

Before v0.8.0 the binary looked for its resources in `share/fission/` next to
itself instead of carrying them. An install on Android cannot discover that
prefix, so pass `--resource-root <prefix>/share/fission`. A `cargo install`
from a tag before v0.8.0 also needs that release's `fission-resources.tar.gz`
unpacked under `~/.cargo/share/fission`:

```bash
mkdir -p ~/.cargo/share/fission
curl -fsSL "https://github.com/fission-systems/Fission/releases/download/$TAG/fission-resources.tar.gz" \
  | tar -xz -C ~/.cargo/share/fission
```

`cargo binstall` from a pre-v0.8.0 release needs the same resources step.

## Not built

**A PyPI wrapper.** MCP clients that launch servers with `uvx` can use the npm
package, the MCP bundle above, or run `fission_cli mcp` from any channel in
this table.
