{
  mkShell,
  rust-analyzer,
  rustfmt,
  clippy,
  cargo,
  rustc,
  pkg-config,
}:
# Plain toolchain shell (not the package derivation, whose build env leaks vars
# like `version` into the shell).
mkShell {
  packages = [
    cargo
    rustc
    clippy
    rustfmt
    rust-analyzer
    pkg-config
  ];
}
