{
  rustPlatform,
  lib,
}:
rustPlatform.buildRustPackage {
  pname = "ssync";
  version = (lib.importTOML ../Cargo.toml).workspace.package.version;

  src = ../.;
  cargoLock.lockFile = ../Cargo.lock;

  # The two-node tests spin up in-process iroh nodes; running them in parallel
  # starves each other and they time out under sandbox/CI load. Serialize the
  # test threads so convergence is reliable.
  dontUseCargoParallelTests = true;
  checkFlags = [ "--test-threads=1" ];
}
