# agent-sign

[![CI](https://github.com/taylor-made-labs/agent-sign/actions/workflows/ci.yml/badge.svg)](https://github.com/taylor-made-labs/agent-sign/actions/workflows/ci.yml)

**Give AI coding agents their own local SSH commit-signing identities so they never sign commits as you.**

When you sign git commits with Touch ID, 1Password, or a hardware key, coding agents (`Claude Code`, `Codex`, `Gemini CLI`, `Cursor`, `Aider`, etc.) either interrupt you on every commit or force ugly workarounds like turning signing off or handing the agent your personal key.

`agent-sign` runs a small local Rust daemon (`agent-signd`) holding an internal OpenSSH Certificate Authority and a `git` wrapper (`agent-git`) that intercepts agent commits, issues short-lived per-session SSH certificates (`<agent>.<session>@agents.local`), and enforces local guardrails — while leaving your own interactive commits untouched on your personal signer.

- **Status:** `v0.2.0` (macOS & Linux, MIT OR Apache-2.0; runtime uses OpenSSH `ssh-keygen`, plus optional `bwrap` for Linux `launch`, `secret-tool` for Linux `ca_storage = "keychain"`, and `python3` in `install.sh`).
- **Your commits stay yours:** Interactive terminal commits pass straight through to your normal `git` and signing key. Agent commits going through `agent-git` are authored, committed, and signed under `@agents.local` — never with your personal signing key.
- **No private keys in plain files:** By default (`ca_storage = "memory"`), the CA and every session key live strictly in `agent-signd`'s non-dumpable memory (`RLIMIT_CORE=0`, Linux `PR_SET_DUMPABLE=0`). Optional OS keychain persistence (`ca_storage = "keychain"`) keeps one CA across restarts (see [CA storage tradeoffs](#ca-storage-memory-vs-keychain)).
- **Local guardrails:** Blocks signed agent commits on `main`/`master` (configurable), blocks edits to `.github/workflows/*`, `.circleci/*`, `*.pem`, `*.key`, `id_rsa*`, `id_ed25519*` at any directory depth, and enforces per-minute rate limits.

## Try the 30-second sandbox demo

Runs a throwaway `agent-signd` and git repo in `/tmp` without touching your `$HOME`, git config, or keys:

```sh
git clone https://github.com/taylor-made-labs/agent-sign.git
cd agent-sign
cargo build --release --locked
./scripts/demo-sandbox.sh
```

The demo starts an isolated daemon, makes two real signed agent commits under `sandbox-demo.<session>@agents.local`, verifies both with `git log --show-signature`, and confirms a commit touching `.github/workflows/` is refused.

## Quick start

### 1. Install

Build from source (requires Rust 1.98.1, pinned in `rust-toolchain.toml`) or download a verified archive from [GitHub Releases](https://github.com/taylor-made-labs/agent-sign/releases):

```sh
./scripts/install.sh
```

Open a new terminal (so `~/.agent-sign/bin` is first on `PATH`) and verify:

```sh
agent-sign doctor
```

For full installer details, unattended options (`--yes`, `--person`), and release provenance verification (`gh attestation verify`), see [docs/INSTALL.md](docs/INSTALL.md).

### 2. Commit normally with an agent

Start `claude`, `codex`, `gemini`, or another coding agent from that shell and let it commit on a feature branch:

```sh
git checkout -b feat/my-change
# Agent runs: git commit -m "feat: implement change"
git log -1 --show-signature
```

You should see:
- `Author: Claude Code <claude-code.<session>@agents.local>`
- `Good "git" signature for claude-code.<session>@agents.local with ED25519-CERT key ...`

Your own commits from an interactive terminal continue using your personal git name, email, and signer (1Password, YubiKey, `ssh-keygen`, etc.) with no changes.

*(Note: GitHub shows `@agents.local` certificate signatures as **Unverified** by design — GitHub does not evaluate custom OpenSSH CAs, and agent commits should never display a Verified badge under your personal GitHub account.)*

### 3. Optional Touch ID / device-owner lease approval (macOS)

By default (`approval = "none"`), agents sign under their own `@agents.local` identity without prompting you. If you want an explicit biometric/password lease per repository/branch on macOS, edit `~/.agent-sign/config.toml` and restart `agent-signd`:

```toml
[security]
approval = "device-owner"
```

macOS prompts once via Touch ID / Apple Watch / login password per repo+branch lease; subsequent commits on that branch proceed silently until the branch is merged, deleted, idle, or revoked (`agent-sign revoke <repo>`).

## Verifying commits

Use `agent-sign verify` (not raw `git verify-commit`) to inspect signatures, certificate validity windows, principal binding, and attestation level:

```sh
agent-sign verify HEAD
agent-sign verify --json HEAD
```

### Merge gates

Anything that decides — a merge gate, a server-side check, or a git hook — must use `agent-sign verify` (never git's `%G?` or `git verify-commit`). OpenSSH 10.0p2 has a local-timezone bug when git invokes `ssh-keygen` without a `Z` UTC suffix, whereas `agent-sign verify` passes explicit UTC timestamps, re-hashes the raw commit object (`--no-replace-objects`), ignores repository-controlled git configs, and verifies the signature before reading any certificate extensions.

In JSON mode (`agent-sign verify --json --allowed-signers /abs/path/allowed_signers <rev>`), a merge gate that requires the commit author to match the certified agent must require `verified == true`, `attested == true` (when launcher attestation is required), and `author_matches_signer == true`.

## Threat model

`agent-sign` is a **local attribution and guardrail tool** — not a process sandbox. Be explicit about what each mode proves:

| Mode | What it enforces | What it does NOT defend against |
|---|---|---|
| **Default (same OS account, shell agent)** | Separates cooperating agent commits from your personal key; signs with short-lived unattested (`claimed`) `@agents.local` certs; blocks `main`, forbidden paths, and person names; fails closed if daemon stops. | A hostile agent in the same OS account can invoke `/usr/bin/git` directly, edit `~/.agent-sign/config.toml`, or make unsigned commits. |
| **Linux `agent-sign launch --agent <name> -- <cmd>`** | Issues `launcher`-attested certificates over an inherited Unix socketpair (distinguished by `agent-sign verify`), isolates launched sessions from each other via `bwrap` + seccomp (`AF_UNIX` restricted, read-only root except worktree & `/tmp`). | Other processes in the same OS account outside the sandbox; note that read-only `$HOME` and `AF_UNIX` restrictions may conflict with interactive agents that write under `~/.claude` or `~/.codex`. |
| **Host `agent-sign` + microVM sandbox (e.g. Docker Sandboxes `sbx`)** | Real hardware isolation: agent runs inside a KVM microVM with no access to `~/.agent-sign`, signing keys, or GitHub push tokens; the host verifies and commits via `agent-sign`. | Host kernel / root compromise. |

## CA storage: `memory` vs. `keychain`

In `~/.agent-sign/config.toml`:

```toml
[identity]
# "memory" (default): fresh CA on every restart; never written anywhere;
#   protected from same-account memory reads on Linux via PR_SET_DUMPABLE=0.
# "keychain": persists the 32-byte CA seed in macOS Keychain (/usr/bin/security)
#   or Linux Secret Service (secret-tool) so one CA survives restarts.
ca_storage = "memory"
```

**Security tradeoff:** `ca_storage = "memory"` keeps the CA private seed strictly inside `agent-signd`'s non-dumpable memory. Enabling `ca_storage = "keychain"` avoids running `agent-sign trust install` after restarts, but on Linux (Secret Service) and macOS (default login keychain ACL), **other processes running as the same OS user may be able to read that keychain entry**. Keep `ca_storage = "memory"` (or isolate agents in a separate OS user / microVM) if you want same-account processes unable to read the CA seed.

## Configuration highlights (`~/.agent-sign/config.toml`)

```toml
[identity]
# Optional machine label -> principals become <agent>.<session>@<machine>.agents.local
machine = "workstation"
# Extra agent slugs beyond built-ins (claude-code, codex, gemini-cli, cursor, aider, ...)
allowed_agents = ["my-agent"]
# Human names that may never be certified as agents, regardless of allowed_agents
people = ["Alice"]
ca_storage = "memory"

[security]
approval = "none" # or "device-owner" (macOS Touch ID / password)
block_branches = ["main", "master"]
forbidden_paths = [".github/workflows/*", ".circleci/*", "*.pem", "*.key", "id_rsa*", "id_ed25519*"]
max_commits_per_minute = 10
```

## Common commands

```sh
agent-sign doctor                          # Health check (daemon, trust, clock-zone probe)
agent-sign trust install                   # Add running CA to git's allowed_signers
agent-sign verify [--json] HEAD            # Verify signature, window, author, attestation
agent-sign leases                          # List active leases
agent-sign revoke <repo> [--branch <b>]    # Revoke a lease (or --all)
agent-sign launch --agent codex -- <cmd>   # Linux: run a launcher-attested session
./scripts/uninstall.sh                     # Cleanly restore your original git config
```

## Documentation & Security

- [Installation & verification guide](docs/INSTALL.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)
- [Security policy & vulnerability reporting](SECURITY.md)

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
