# fission_cli built from source, with its resources installed the way every
# other channel installs them: `$out/bin/fission_cli` next to
# `$out/share/fission`, which the binary resolves as
# `exe_parent/../share/fission` (crates/fission-core/src/core/resource_roots.rs).
#
# nixpkgs-style: `callPackage ./nix/package.nix { }`. No release archive or
# hash to bump per release: the version comes from crates/fission-cli's
# manifest and the dependencies from Cargo.lock.
{
  lib,
  pkg-config,
  rustPlatform,
  python3,
  zstd,
}:

let
  root = ../.;
  manifest = lib.importTOML ../crates/fission-cli/Cargo.toml;
in
rustPlatform.buildRustPackage {
  pname = "fission-cli";
  inherit (manifest.package) version;

  # Only what the build reads: the workspace (every member must be present for
  # Cargo to load it), the resources, the manifest writer, and the files
  # fission-cli compiles in with `include_str!` (`fission_cli skill` and
  # `schema`). Not the `vendor` reference link, the rest of docs, benchmarks
  # or scratch target dirs.
  src = lib.fileset.toSource {
    inherit root;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../.cargo/config.toml
      ../crates
      ../xtask
      ../utils/sleigh-specs
      ../utils/ghidra-data
      ../scripts/release/resource_manifest.py
      ../skills
      ../docs/schemas
      ../docs/CLI.md
      ../docs/CRACKME_WORKFLOW.md
      ../docs/EVALUATION.md
      ../docs/VERIFY_REPLAY.md
      ../LICENSE
      ../NOTICE
      ../README.md
      ../README.ja.md
      ../README.ko.md
      ../README.zh-CN.md
    ];
  };

  cargoLock.lockFile = ../Cargo.lock;

  cargoBuildFlags = [
    "--package"
    "fission-cli"
    "--bin"
    "fission_cli"
  ];

  # The workspace test suite runs in CI; here it would only lengthen the build.
  doCheck = false;

  nativeBuildInputs = [
    pkg-config
    python3
  ];
  buildInputs = [ zstd ];

  postInstall = ''
    mkdir -p $out/share/fission
    cp -R utils/sleigh-specs utils/ghidra-data $out/share/fission/
    python3 scripts/release/resource_manifest.py $out/share/fission --root .
    install -Dm644 -t $out/share/doc/fission-cli LICENSE NOTICE README.md
  '';

  meta = {
    description = "Agent-first binary analysis and decompilation CLI";
    homepage = "https://github.com/fission-systems/Fission";
    license = lib.licenses.asl20;
    mainProgram = "fission_cli";
    platforms = lib.platforms.linux ++ lib.platforms.darwin;
  };
}
