# ![ssync logo](docs/logos/ssync-logo-small.svg) ssync

Peer-to-peer sync of coding-agent session files across your machines. Start a session on your desktop, walk away, and resume the same session on your laptop without manual commands or a central server.

ssync watches where your agent stores sessions, encrypts them with [age](https://github.com/FiloSottile/age), and syncs them directly between peers over [iroh](https://iroh.computer). Incoming sessions are written back so the agent can `--resume` them anywhere.

## Status

Early and under active development. Supports **pi** and **omp** (lossless line-union merge) plus **Claude Code** and **Codex** (newest-wins by policy, see [docs/DECISIONS.md](docs/DECISIONS.md) §8).

## Scope

What ssync does:

- Syncs session files across your machines peer-to-peer, automatically.
- Encrypts at rest by default with `age` (post-quantum hybrid keys: ML-KEM-768 + X25519).
- Merges diverged append-only sessions losslessly and propagates deletions.
- Runs without a central server or VPS. Internet sync uses iroh's public discovery and NAT hole-punching, which see only ciphertext.

What ssync is not:

- Not a live process-migration tool for running sessions.
- Not an agent orchestrator or dashboard.

## How it works

Each machine runs the same daemon with no hub. The daemon watches the agent's session directory and encrypts changed sessions with `age`. It publishes metadata into a shared index ([iroh-docs](https://github.com/n0-computer/iroh-docs)) and stores file contents as content-addressed blobs ([iroh-blobs](https://github.com/n0-computer/iroh-blobs)). Sessions are keyed by the agent's own session ID. Peers connect from a shared cluster file (recommended) or an ad-hoc pairing ticket. With [clan](https://clan.lol), the cluster file is assembled automatically from generated per-machine keys and node IDs.

```mermaid
flowchart LR
    A["<b>Machine A</b><br>ssync daemon + full replica<br>⇄ session dirs (~/.pi, ~/.omp, …)"]
    B["<b>Machine B</b><br>ssync daemon + full replica<br>⇄ session dirs"]
    C["<b>Machine C</b><br>ssync daemon + full replica<br>⇄ session dirs"]

    A <--> B
    B <--> C
    A <--> C
```

## Install

1. **From source** (Rust workspace, no extra runtime binaries):

   ```bash
   cargo build --release && ./target/release/ssync --help
   ```

   Or with Nix flakes:

   ```bash
   nix run github:fosskar/ssync -- --help
   ```

2. **NixOS or Home Manager module**: add `inputs.ssync.url = "github:fosskar/ssync";` and import `nixosModules.default` or `homeManagerModules.default` to run a hardened systemd service.
3. **[clan](https://clan.lol) service** (`clan.modules.ssync`): wraps the NixOS module, generates and distributes keys via Clan vars, and assembles the cluster file on each machine from a peer list.

Full setup instructions: [docs/setup.md](docs/setup.md).

## Quick start

Each synced project must use the same absolute path across machines, or map differing paths via `[[path_map]]` (see [docs/identity.md](docs/identity.md)).

**With [clan](https://clan.lol):** list the peer machines in your inventory. The service generates per-machine age keys, a shared namespace secret, and node IDs, and connects peers without manual pairing.

**Standalone** (cluster file, recommended):

```bash
# machine A
ssync init          # writes config.toml, generates age key, prints recipient + node-id
ssync cluster init  # creates cluster.toml and points config.toml at it
ssync daemon

# machine B
ssync init          # prints recipient and node-id

# machine A: add machine B and copy cluster.toml over a private channel
ssync cluster add <recipient-from-B> --node-id <node-id-from-B>
scp ~/.config/ssync/cluster.toml machineB:...

# machine B
ssync cluster join cluster.toml
ssync daemon
```

For ad-hoc pairing without a cluster file, run `ssync ticket` on a running daemon and `ssync join '<ticket>'` on the second machine (see [docs/pairing.md](docs/pairing.md)).

Day-to-day commands:

```bash
ssync status                      # namespace, session count, conflicts
ssync conflicts                   # sessions that diverged across machines
ssync cleanup --keep 3m           # dry-run sessions older than 3 months
ssync cleanup --keep 3m --apply   # delete and propagate to peers
```

`cleanup` filters by session creation time from the filename (because sync rewrites `mtime`), and also supports `--agent`, `--before`, and `--unnamed`. It refuses to delete an agent's last session so empty directories do not suppress propagation.

## Security

Sessions are encrypted with `age` (ML-KEM-768 + X25519) before leaving the machine, so peers and relays see only ciphertext. The NixOS module runs the daemon under a strict systemd sandbox. See [docs/threat-model.md](docs/threat-model.md) and [docs/DECISIONS.md](docs/DECISIONS.md) §12.

## License

[MIT](LICENSE)
