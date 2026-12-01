{
  description = "ssync — p2p sync of coding-agent session files";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    nixbot.url = "github:Mic92/nixbot";
    nixbot.inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs =
    {
      self,
      nixpkgs,
      nixbot,
      ...
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forEachSystem = nixpkgs.lib.genAttrs systems;
      pkgsForEach = nixpkgs.legacyPackages;
      treefmt = forEachSystem (system: pkgsForEach.${system}.treefmt.withConfig ./nix/treefmt.nix);
    in
    rec {
      packages = forEachSystem (system: {
        default = pkgsForEach.${system}.callPackage ./nix/package.nix { };
      });

      devShells = forEachSystem (system: {
        default = pkgsForEach.${system}.callPackage ./nix/devshell.nix { };
      });

      nixosModules.default = import ./nix/nixos-module.nix { inherit self; };
      homeManagerModules.default = import ./nix/hm-module.nix { inherit self; };
      # clan resolves external services via the `clan.modules.<name>` output.
      clan.modules.ssync = import ./nix/clan-service.nix { inherit self; };

      formatter = treefmt;

      # nixbot scheduled effects (flake input updates via nixfiles' updater)
      herculesCI = import ./nix/effects.nix {
        pkgs = pkgsForEach.x86_64-linux;
        inherit nixbot;
      };

      checks = forEachSystem (
        system:
        import ./nix/checks.nix {
          inherit self system;
          pkgs = pkgsForEach.${system};
          treefmt = treefmt.${system};
        }
      );

      hydraJobs = packages;
    };
}
