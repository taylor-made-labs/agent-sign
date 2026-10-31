# Which of today's code is which "L" number

The plan's table rows 1 to 12 plus the one added since. Commits are each repo's `main` at step 0. The test examples use
the `L` number, so the examples themselves need not name products.

| L | Plan row | Repo and file | What it does | Example families |
|---|---|---|---|---|
| L01 | 1 | unharness `src/ids.ts` | canonical JSON; ES256 sign/check of `{id, conversation, data}` | `device-es256`, `encoding`, `cross-use` |
| L02 | 2 | unharness `src/acts.ts` (+ `src/node.ts`, `src/names.ts`) | `ActVerifier`: passkey and device-key check, registrations, names | `passkey-act`, `names` |
| L03 | 3 | unharness `src/person-keys.ts` | first key per party wins | `device-es256` |
| L04 | 4 | unharness `src/publisher.ts` (+ `src/server-config.ts`) | publisher signature on every stream event, key registry by period | `stream-publisher`, `cross-use` |
| L05 | 5 | unharness `listeners/src/team-lead/signed.ts` (+ `team-lead.ts`) | signed commitments and review verdicts | `team-record`, `encoding` |
| L06 | 6 | ntaild `src/ntaild/acts.py` | acts: Ed25519 over `ntaild-act-v1\n` + canonical JSON; registry | `act-v1`, `cross-use` |
| L07 | 7 | ntaild `src/ntaild/canonical.py` | canonical JSON bytes and digest | `encoding` |
| L08 | 8 | ntaild `src/ntaild/review.py` | the reviewer's signed acts | `act-v1` |
| L09 | 9 | agentic-credentials `src/entitlement/acts.ts` | TypeScript port of L06/L07 | `act-v1`, `encoding`, `cross-use` |
| L10 | 10 | agentic-credentials `src/approvals/relay.ts` | approval answers (`ac-approval-v2`) | `approval-v2`, `cross-use` |
| L11 | 11 | agentic-credentials `src/admin/acts.ts` | the warrant tool: signs with a key piped in | `act-v1` |
| L12 | 12 | work-loop `src/log/canonical.ts` | canonical JSON for the log's hash chain | `log-chain`, `encoding` |
| L13 | (new) | unharness `listeners/src/model-layer/signing.ts` | record signing stand-in, certificates, `canonicalJson` | `record-ns`, `encoding` |

Heads at step 0: unharness `c3d99fc`, ntaild `32e7fc4`, agentic-credentials `bee1f5c`, work-loop `ace5d0f`, agent-sign `d5e271f`.
