{
  lib,
  pkgs,
  ...
}:
let
  statix-fix = pkgs.writeShellScriptBin "statix-fix" ''
    for file in "$@"; do
      ${lib.getExe pkgs.statix} fix "$file"
    done
  '';
in
{
  runtimeInputs = [
    pkgs.deadnix
    pkgs.nixfmt-rs
    pkgs.rustfmt
    pkgs.taplo
    statix-fix
  ];

  settings.global.excludes = [
    "*.lock"
    ".envrc"
    "LICENSE*"
    "result"
    "*.jsonl"
  ];

  settings.formatter = {
    nixfmt = {
      command = "nixfmt";
      includes = [ "*.nix" ];
    };
    rustfmt = {
      command = "rustfmt";
      options = [
        "--config"
        "skip_children=true"
        # match the crates' edition so treefmt's rustfmt sorts imports the same
        # way `cargo fmt` does (otherwise they fight over import order).
        "--edition"
        "2024"
      ];
      includes = [ "*.rs" ];
    };
    # TOML (Cargo.toml, config examples)
    taplo = {
      command = "taplo";
      options = [ "format" ];
      includes = [ "*.toml" ];
    };
    # nix linters: dead code and anti-patterns
    deadnix = {
      command = "deadnix";
      options = [ "--edit" ];
      includes = [ "*.nix" ];
    };
    statix = {
      command = "statix-fix";
      includes = [ "*.nix" ];
    };
  };
}
