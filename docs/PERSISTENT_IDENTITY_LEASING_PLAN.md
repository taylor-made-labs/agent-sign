# Architecture & Implementation Plan: Persistent Identity-Based Leasing

- **Document Version**: 1.0.0
- **Status**: Proposed / Approved for Implementation
- **Target Release**: `v0.2.0`
- **Related Specs**: [SPEC.md](SPEC.md), [VALUE_PROP.md](VALUE_PROP.md)

---

## 1. Executive Summary & Problem Definition

### 1.1 The Problem with Wall-Clock TTL Leasing
In `v0.1.0`, `agent-sign` used an in-memory 2-hour wall-clock session lease (`default_lease_duration = "2h"`). While this eliminated repetitive per-commit prompts, it suffered from a fundamental impedance mismatch with autonomous AI agents:

1. **Context Resumes & Crashes Halt Execution**: If a long-running agent task crashes, hits a rate limit, or resumes after a context compaction or machine sleep, the in-memory lease is lost or expired. An agent operating overnight or while the user is away freezes indefinitely waiting for human re-approval on a task that was already approved.
2. **Artificial Time Bounds**: Real-world agent trajectories do not operate on fixed 120-minute kitchen timers. A task may take 15 minutes or 6 hours across multiple self-healing iterations.
3. **Flawed Security Model**: Security does not come from repeatedly tapping a fingerprint every 120 minutes. Security comes from **strict guardrails** (branch protection, rate limiting, forbidden paths, and zero-blast-radius key scoping).

### 1.2 The Solution: Delegated Worker Mandate
We replace the ephemeral "sudo timer" with a **Persistent Delegated Identity Lease**:
- When the human authorizes an agent to work on a repository and branch/trajectory, that mandate is **cryptographically bound and persisted to disk**.
- If the agent crashes, the daemon restarts, or the developer closes their laptop and opens it tomorrow, the agent is recognized as the same authorized worker resuming an approved trajectory.
- The user retains **fine-grained configurability**: users who prefer timed leases, repo-wide leases, or strict ceiling policies can configure them precisely via `config.toml`.

---

## 2. Core Architectural Design

### 2.1 Lease Modes (`lease_mode`)

We introduce three configurable lease modes in `config.toml`:

| Mode | Behavior | Persistence | Expiration Trigger | Ideal For |
| :--- | :--- | :--- | :--- | :--- |
| **`identity`** *(Default)* | Bound to Agent Identity + (Repo, Branch). | Persisted to disk (`leases.json`). | Explicit revocation, branch completion, or optional safety ceiling. | Autonomous agents (Claude Code, Antigravity, Cursor, Aider). |
| **`timed`** | Traditional wall-clock lease (e.g. `2h`, `8h`, `30m`). | Persisted or in-memory. | Clock expiry (`now >= expires_at`). | Shared workstations, high-security enterprise environments. |
| **`process`** | Bound to root agent process PID. | In-memory. | Process termination (`kill(pid, 0)` fails). | Single-shot CLI runs where process fate-sharing is desired. |

### 2.2 Scope Granularity (`lease_scope`)

| Scope | Description |
| :--- | :--- |
| **`branch`** *(Default)* | The lease is scoped to `(repo, branch)`. If the agent attempts to commit to a new branch, branch-switching policy applies (seamless switch if allowed, or one-touch approval). |
| **`repo`** | The lease is scoped to `repo` across all non-protected branches. The agent can create feature branches freely without re-prompting. |

---

## 3. Data Schemas & State Storage

### 3.1 Persistent Lease File (`~/.agent-sign/leases.json`)

The daemon will persist active leases in `~/.agent-sign/leases.json` with strict `0600` permissions and atomic rename writes (`leases.json.tmp -> leases.json`).

```json
{
  "version": 1,
  "leases": {
    "agent-commits": {
      "lease_id": "7f8b9c2a-4d1e-4a6f-8b2c-1e3d5a7f9b0c",
      "agent_id": "claude-code",
      "repo": "agent-commits",
      "branch": "feat/identity-leases",
      "intent": "Implement persistent identity-based lease engine",
      "lease_mode": "identity",
      "granted_at": 1727382000,
      "last_used_at": 1727385600,
      "expires_at": null,
      "max_ceiling": null,
      "commit_count": 14,
      "status": "active"
    }
  }
}
```

### 3.2 Configuration Schema Updates (`~/.agent-sign/config.toml`)

```toml
[security]
# Lease mode: "identity" (default: persistent worker mandate), "timed", or "process"
lease_mode = "identity"

# Scope granularity: "branch" (default) or "repo"
lease_scope = "branch"

# For "timed" mode: duration before re-approval is needed (e.g. "30m", "2h", "1d")
default_lease_duration = "2h"

# Optional safety ceiling for "identity" mode (e.g. "none", "24h", "7d", "30d")
max_lease_ceiling = "none"

# Auto-revoke conditions
auto_revoke_on_branch_delete = true
auto_revoke_on_merge = false

# Unchanged guardrails:
allow_main_branch = false
block_branches = ["main", "master", "release/*"]
max_commits_per_minute = 10
allow_branch_switching = true
```

---

## 4. Lifecycle & State Machine

```
                        [Agent Commit Request]
                                  │
                                  ▼
                     ┌──────────────────────────┐
                     │ Check Persistent Leases  │
                     │  (~/.agent-sign/leases)  │
                     └────────────┬─────────────┘
                                  │
                  ┌───────────────┴───────────────┐
                  ▼                               ▼
          [No Active Lease]              [Active Lease Found]
                  │                               │
                  ▼                               ▼
       ┌─────────────────────┐        ┌───────────────────────┐
       │ Request One-Touch   │        │ Verify Scope & Policy │
       │ Human Approval      │        │ - Protected branch?   │
       └──────────┬──────────┘        │ - Ceiling exceeded?   │
                  │                   │ - Rate limit check?   │
          ┌───────┴───────┐           └───────────┬───────────┘
          ▼               ▼                       │
      [Approved]      [Denied]                    ▼
          │               │                   [Valid]
          ▼               ▼                       │
    ┌───────────┐    ┌─────────┐                  ▼
    │ Persist   │    │ Reject  │         ┌─────────────────┐
    │ Lease to  │    │ Commit  │         │ Sign Buffer     │
    │ Disk      │    └─────────┘         │ (Sub-Key)       │
    └─────┬─────┘                        │ Update Stats    │
          │                              └─────────────────┘
          ▼
    [Execute Commit]
```

### 4.1 Revocation Mechanisms
1. **Explicit CLI Revocation**:
   ```bash
   # Revoke lease for current repository
   agent-sign revoke

   # Revoke lease for specific repository
   agent-sign revoke agent-commits

   # Revoke all active leases across all repositories
   agent-sign revoke --all
   ```
2. **Interactive Revocation via `agent-signd status`**:
   Shows all active worker identities and scopes with quick revoke commands.
3. **Automatic Lifecycle Revocation**:
   When Git branch deletion is detected, associated branch leases transition to `revoked`.

---

## 5. Step-by-Step Implementation Roadmap

### Phase 1: Configuration & Protocol Enhancements
- [ ] Update [`src/config.rs`](src/config.rs):
  - Add `LeaseMode` enum (`Identity`, `Timed`, `Process`).
  - Add `LeaseScope` enum (`Branch`, `Repo`).
  - Add `lease_mode`, `lease_scope`, and `max_lease_ceiling` fields with serde defaults.
- [ ] Update [`src/protocol.rs`](src/protocol.rs):
  - Add `Request::RevokeLease { repo: String, branch: Option<String> }`.
  - Add `Request::ListLeases`.
  - Add `Response::LeaseList { leases: Vec<LeaseInfo> }`.

### Phase 2: Persistent Lease Engine Implementation
- [ ] Refactor [`src/lease.rs`](src/lease.rs):
  - Create `PersistentLeaseStore` struct with atomic disk synchronization.
  - Implement JSON serialization/deserialization with Unix file locking (`flock`).
  - Update `LeaseEngine` to support `LeaseMode::Identity` (indefinite until revoked or ceiling reached).
  - Track `last_used_at` timestamp and `commit_count` telemetry.

### Phase 3: Daemon Integration & Crash-Resilience
- [ ] Update [`src/bin/agent_signd.rs`](src/bin/agent_signd.rs):
  - On daemon startup: load existing leases from disk, purge stale/expired ones, and maintain state.
  - On lease grant/revoke/switch: immediately persist changes to disk.
  - Update IPC request handlers for `RequestLease`, `RevokeLease`, and `ListLeases`.

### Phase 4: CLI Ergonomics & Management Commands
- [ ] Update [`src/bin/agent_sign.rs`](src/bin/agent_sign.rs):
  - Implement `agent-sign leases`: formatted table listing active agent mandates, scopes, and commit statistics.
  - Implement `agent-sign revoke [repo] [--all]`: clean lease revocation.
  - Update `agent-sign doctor`: verify lease file permissions (`0600`) and persistence health.

### Phase 5: Comprehensive Automated Testing
- [ ] Create `tests/test_persistent_identity_leases.rs`:
  - **Crash/Restart Test**: Grant an `identity` lease, kill the daemon (`kill -9`), restart daemon, verify subsequent agent commit succeeds without prompts.
  - **Branch-Switching Persistence Test**: Verify identity mandate persists across feature branch switches.
  - **Revocation Test**: Verify `agent-sign revoke` immediately halts subsequent commits and triggers a fresh prompt.
  - **Ceiling & Policy Test**: Verify optional ceilings and guardrail enforcement.
- [ ] Run full test suite (`cargo test`) to ensure all existing 23 tests pass without regression.

### Phase 6: Documentation & Installer Updates
- [ ] Update [`README.md`](README.md): Document `lease_mode = "identity"`, the delegated worker mandate, and the `agent-sign revoke` command.
- [ ] Update [`SPEC.md`](SPEC.md) & [`VALUE_PROP.md`](VALUE_PROP.md): Update formal invariants and product commitments to reflect persistent identity leasing.
- [ ] Update [`scripts/install.sh`](scripts/install.sh): Ensure clean directory setup and default config generation with `lease_mode = "identity"`.

---

## 6. Security Invariant Verification

| Invariant | How Persistent Identity Leasing Preserves It |
| :--- | :--- |
| **[INV-1] Human Isolation** | Untouched. Interactive TTY detection (`is_terminal()`) and IDE GUI bypass run before lease checking. Human commits *never* touch persistent agent leases. |
| **[INV-2] Deterministic Interception** | Untouched. `agent-git` intercepts all agent commits automatically. |
| **[INV-3] Gated Session Lease** | Enforced. An agent cannot sign without an authorized record in `leases.json`. |
| **[INV-4] Single-Touch Approval** | Enhanced. You approve the agent once when assigned to the project/branch; it persists across crashes, reboots, and compactions until revoked. |
| **[INV-5] Configurable Attribution** | Untouched. `split`, `trailers`, and `alias` modes function identically. |
| **[INV-6] Cryptographic Validity** | Untouched. Signatures remain standard RFC 4251 SSHSIG generated in pure Rust. |
| **[INV-7] Fail-Closed Security** | Strengthened. If `leases.json` is corrupted or tamper-detected, the daemon refuses to sign and fails closed. |
