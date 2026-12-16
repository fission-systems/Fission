# fission_cli built from source. The binary carries every resource its default
# pipeline reads (ADR 0022), so the package is `$out/bin/fission_cli` and its
# licences in `$out/share/doc/fission-cli`.
#
# nixpkgs-style: `callPackage ./packaging/nix/package.nix { }`. No release archive or
# hash to bump per release: the version comes from crates/fission-cli's
# manifest and the dependencies from Cargo.lock.
{
  lib,
  pkg-config,
  rustPlatform,
  zstd,
}:

let
  root = ../../.;
  manifest = lib.importTOML ../../crates/fission-cli/Cargo.toml;
in
rustPlatform.buildRustPackage {
  pname = "fission-cli";
  inherit (manifest.package) version;

  # Only what the build reads: the workspace (every member must be present for
  # Cargo to load it; the resources live in crates/), the files fission-cli
  # compiles in with `include_str!` (`fission_cli skill`, `schema` and
  # `resources notices`), and the licences installed beside the binary. Not the `vendor` reference link, the rest of docs, benchmarks
  # or scratch target dirs.
  src = lib.fileset.toSource {
    inherit root;
    fileset = lib.fileset.unions [
      ../../Cargo.toml
      ../../Cargo.lock
      ../../.cargo/config.toml
      ../../crates
      ../../xtask
      ../../skills
      ../../docs/schemas
      ../../docs/CLI.md
      ../../docs/CRACKME_WORKFLOW.md
      ../../docs/EVALUATION.md
      ../../docs/VERIFY_REPLAY.md
      ../../LICENSE
      ../../NOTICE
      ../../THIRD_PARTY.md
      ../../README.md
      ../../README.ja.md
      ../../README.ko.md
      ../../README.zh-CN.md
    ];
  };

  cargoLock.lockFile = ../../Cargo.lock;

  cargoBuildFlags = [
    "--package"
    "fission-cli"
    "--bin"
    "fission_cli"
  ];

  # The workspace test suite runs in CI; here it would only lengthen the build.
  doCheck = false;

  nativeBuildInputs = [ pkg-config ];
  buildInputs = [ zstd ];

  postInstall = ''
    install -Dm644 -t $out/share/doc/fission-cli LICENSE NOTICE README.md THIRD_PARTY.md
  '';

  meta = {
    description = "Agent-first binary analysis and decompilation CLI";
    homepage = "https://github.com/fission-systems/Fission";
    license = lib.licenses.asl20;
    mainProgram = "fission_cli";
    platforms = lib.platforms.linux ++ lib.platforms.darwin;
  };
}
