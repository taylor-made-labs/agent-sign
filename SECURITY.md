# Security

## Reporting a vulnerability

Please report it privately, through GitHub: on this repository's
**Security** tab, choose **Report a vulnerability**. Don't open a public
issue for it.

Say what you found, how to reproduce it, and what it lets someone do. A fix
is released as soon as it's ready, and credits you unless you'd rather it
didn't.

## What agent-sign does and doesn't defend against

agent-sign separates AI agent commits from your personal git signing key and
adds local guardrails for cooperating agents. In a single OS account, it is not
a process sandbox against an actively hostile agent: a process running as your
user account can bypass the `git` wrapper or modify files in your home folder.
See [Threat model](README.md#threat-model) for the full boundary table.

A way around a stated single-account limit is known and not a vulnerability; a
way to violate an enforced guarantee is one. For example:

- a commit signed with the agents' CA when no valid lease covered it
- a lease that covers more than approved, or lasts longer than its ceiling
- your own personal signing key used for an identified agent's commit
- a signed agent commit on a protected branch or forbidden path passing through the wrapper
- a refusal that leaves a commit signed with another key
- `agent-sign verify` accepting a forged, expired, untrusted, or unverified commit

## Supported versions

Only the latest release gets fixes while agent-sign is before 1.0.
