{
  description = "Fission: agent-first binary analysis and decompilation CLI";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      # nix run github:fission-systems/Fission -- decomp ./a.out --all
      # nix profile install github:fission-systems/Fission
      packages = forAllSystems (pkgs: rec {
        fission-cli = pkgs.callPackage ./packaging/nix/package.nix { };
        default = fission-cli;
      });

      apps = forAllSystems (pkgs: {
        default = {
          type = "app";
          program = "${self.packages.${pkgs.stdenv.hostPlatform.system}.default}/bin/fission_cli";
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
