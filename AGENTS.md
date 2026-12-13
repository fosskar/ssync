# ssync agent playbook

Leaderless peer-to-peer sync of coding-agent session files across a user's machines over iroh, encrypted at rest with `age`.

## rules

- design rationale is in `docs/DECISIONS.md` (§0 to §12); cite by section instead of restating it
- store session files as opaque bytes (§2): reading a header field is fine, parsing entry lines is not
- watch-and-import with atomic temp+rename, never sync in place or symlink into the engine (§10)
- `age` encryption is mandatory and never deferrable (§7)
- stay leaderless with no user-run server (§4, §6)
- read actual crate docs or source for `iroh`, `iroh-docs`, `iroh-blobs`, and `age` instead of coding from memory
- use `jj` for VCS; do not commit or push unless the user asks explicitly
- commit messages use Linux-kernel style with area prefixes (`core:`, `net:`, `nix:`, `cargo:`) and no trailers

## architecture

Source routing:

- CLI & daemon wiring: `crates/ssync/` (`src/main.rs`, `systemd.rs`, `cluster.rs`)
- sync engine & pure decision cores: `crates/ssync-core/` (`lib.rs`, `reconcile.rs`, `session_filesystem.rs`, `session_store.rs`, `config.rs`)
- iroh networking & blob GC: `crates/ssync-net/` (`Node`, `IndexRecord`, `publish`, `blob`, `signals`)
- encryption: `crates/ssync-crypto/` (`AgeIdentity`, PQ-hybrid `age1pq1...` and classical via `age` 0.13+)
- agent adapters: `crates/ssync-adapters/` (`Adapter` trait + `adapter_for`; `pi`/`omp` share `PiAdapter`, others newest-wins by policy §8)
- Nix packaging, modules & VM tests: `nix/` (`package.nix`, `devshell.nix`, `checks.nix`, `nixos-module.nix`, `hm-module.nix`, `clan-service.nix`, `effects.nix`)

## code conventions

- use `anyhow` everywhere (`Context` with file paths, `bail!`, `ensure!`); do not add `thiserror`
- use constructor injection (`SessionFilesystem` -> `Engine::with_filesystem`) and production test seams (`set_resync_interval`, `spawn_with_gc`, `disable_auto_download`), not globals or mocks
- split pure decision cores into submodules with inline `#[cfg(test)]` tests; avoid `util`/`helpers` grab-bags
- name CLI handlers `cmd_*`, state transitions `settle_*`, and derived lookups `*_of`
- write key files with `0600` (`write_secret`) and reject group/world-readable keys; never commit keys or `.tmp/`

## verification & testing

```bash
nix develop -c cargo clippy --workspace --all-targets -- -D warnings
nix develop -c cargo test --workspace
nix fmt
nix build --no-link -L .#checks.x86_64-linux.{formatting,default,module-contract,vm-sync,vm-mdns,vm-module}
```

- follow TDD for new behavior: write a failing test first, make the minimal fix, and never weaken tests
- use deterministic in-process iroh nodes and poll convergence (`eventually()`/`converge()`), never fixed sleeps
- run `cargo test -- --test-threads=1` if multi-node iroh tests flake under load
- never run `nix shell nixpkgs#cargo` (registry nixpkgs drifts from `flake.lock`)
- skip `nix flake check` on `x86_64-linux` hosts with `aarch64-linux` `binfmt` enabled (multi-arch `checks`)

## releases

- root `Cargo.toml` `[workspace.package] version` is the source of truth (`nix/package.nix` reads it via `lib.importTOML`)
- while pre-1.0, bump MINOR for features/breaking changes and PATCH for fixes, then run `cargo check` and commit `Cargo.lock`
- never tag by hand: `nix/effects.nix` tags `v0.x.y` and creates the GitHub Release via `--generate-notes` after `nixbot` builds `main` green
- route user-visible work through PRs so it appears in generated release notes

## sharp edges

- keep `iroh-docs` LiveEvents drained on a dedicated task with an unbounded channel (bounded channels deadlock the actor)
- `Node::publish` is the only write path (temp-tag prevents the GC race)
- `Node::blob` fetches from peers on local miss because `iroh-docs` never retries missed downloads (`iroh-docs#88`)
- `SessionStore` splits `local_plaintext` (required for all-or-skip lossless line-union merges on pi/omp) from `fetch_plaintext`
- per-key errors log via `eprintln!("ssync: ...")` and retry next tick so one bad key never kills the daemon
- `pi` appends JSONL in place (keep imports debounced) and keys on absolute `cwd` (`[[path_map]]` is the sanctioned header/dir rewrite, §3)
- `omp` puts session headers on line 2 after `type:title` and syncs each session's artifact dir (§9); full format reference in `docs/pi-format-notes.md`
