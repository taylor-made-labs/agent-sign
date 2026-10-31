# Signing consolidation, step 0: the checks before any building

Branch `step0/checks`, based on agent-sign `main` (d5e271f). It adds checks and records only; no product code changes.
Plan: `records/plans/turn-12-product-map/signing-consolidation.md` (in the suite repo). This is the "eval before the build".

## What is here

| What | Where |
|---|---|
| The check script | `scripts/check-one-signer.sh`, its baseline `scripts/one-signer-baseline.tsv`, its tests `scripts/check-one-signer-selftest.sh` |
| The shared test examples (201, count fixed) | `test-vectors/` (start at its `README.md`); `test-vectors/check-count.sh` |
| Captured real records (by hash and path, no content) | `test-vectors/captured/` (start at `INDEX.md`) |
| The key list | `docs/signing-step0/key-list.md` |
| Which of today's code is which `L` number | `docs/signing-step0/legacy-map.md` |
| The check script's exact output at step 0 | `docs/signing-step0/check-one-signer.output.txt` |

## The check script finds 13, not 12, and why

Run on the main of each repo (unharness `c3d99fc`, ntaild `32e7fc4`, agentic-credentials `bee1f5c`, work-loop `ace5d0f`):
**13 pieces outside agent-sign.** All 12 of the plan's pieces are there, at the files the plan names. The thirteenth is
`unharness/listeners/src/model-layer/signing.ts`, added to unharness main on 31 Oct (`c197285`, turn 13 step 2b), after the
plan's 29 Oct read. It is an in-memory stand-in for agent-sign's record signing, and it has its own canonical-JSON
encoder, certificates and checks, so it counts. It is `L13` and has examples (`record-ns`). The plan's "0 of the 12"
therefore needs to say 13 (or the model layer's step must retire it with the others); that is for the plan's owner.

Taylor's own passkey and browser-key check (`unharness/src/acts.ts`, piece 2) is counted as a piece because it is
hand-written WebAuthn (its own CBOR reading, authenticator-data parsing and ECDSA check) and no WebAuthn library is a
dependency of unharness. The script stops counting it only when that file imports a listed standard library
(`@simplewebauthn/server`, the baseline's `@webauthn-libs`), the library is in `package.json`, and the file does no
signature verification of its own. `check-one-signer-selftest.sh` shows both: allowed with the library alone, still
counted with the library plus its own `crypto.subtle.verify`.

## Why the script can't be fooled by renaming

It looks for what code does, not what it is called: signing and checking primitives, hand-written canonical-JSON
encoders (a sorted-keys emitter, `sort_keys=True`, a function named canonical...), key-trust rules (first key wins, trust
lists, registries). A file it finds that is not in the baseline is **NEW** and fails the run (exit 2). The self-test
renames a piece's file and function and checks it is still found, and adds new signers in TypeScript, Python and shell,
a new encoder under a new name, and production code reaching into a test folder. It also checks that the script fails closed: an empty baseline, one with no `@repo`, no `@piece` (while code still matches) or no numeric `@expect`, a blank or glob repo name, or a listed repo that was not scanned, all exit 2 and never read as "0 pieces". **27 of 27 pass.**
A git failure stops the run (exit 2) rather than reading as "nothing found". One earlier run of the self-test, before
that change, gave a short count that I could not reproduce in the runs after it; the change makes that kind of failure loud.

It is a pattern check, not a proof: code written deliberately to avoid every pattern would not be found. The sized
security review of each step is the backstop. Test-only code (41 files) is listed, not counted.

## The examples, in numbers

201 fixed examples: 46 positive, 155 negative (table by family in `test-vectors/README.md`).
All 201 reproduce today's recorded answer when replayed from their files (`tools/replay-today.mjs`).
In 24 of them today's code is *not* what the requirement asks for; those are the divergences, kept as examples.
Probes: P1 (1), P2 (2), P3 (1), P4 (1), P5 (1), P6 (1), P7 (1), P8 (52: 44 on names, 8 on acts), P12 (2).
Probes P9 to P11 do not touch the checker. A key enrolled for Taylor by anything but their passkey: 5 examples
(`PASS-N-P7`, `PASS-N-K1` to `K4`) plus `DEV-N08` and `ACT-N09`.

## Things worth knowing that the plan did not say

1. **13, not 12** (above).
2. **Agents' ES256 keys do not exist in unharness.** The plan's open question ("where unharness keeps agents' ES256 private
   keys") has the answer: nowhere. ES256 device keys are the browsers' (chat-app); agents sign stream events with NATS keys
   (Ed25519) and acts with Ed25519. See the key list.
3. **Two key-trust rules disagree on real data** (`test-vectors/captured/INDEX.md`): of the person's 20 real signed
   records, the first-key-wins ring accepts 2 or 18 depending on which streams feed it; the act verifier accepts all 20.
4. **ntaild's own check and its signing path use different encoders.** `acts.py` signs with `canonical_bytes` (refuses
   floats, catches non-JSON) but checks with a direct `json.dumps` after a shape check; they agree today only because the
   shape check rejects floats first.
5. **Python counts what TypeScript can't encode.** An act with a sequence number of 2^60 is signed and counted by ntaild
   and cannot be signed by the TypeScript port (`ACT-N06`); a lone surrogate in text is the reverse (`ACT-N08`).
6. **No passkey is pinned on the Mac**: (`~/.config/suite/nats/pinned-passkeys.json` is absent),
   so no presence-strength act has been accepted there; the first proof "an act you device-signed before the switch still
   checks out" has real records to use (`captured/`), but the finger-signed half has only synthetic ones.
7. **Signing code in repos the plan does not list**, found by running the script on the Mac checkouts (not counted, not
   widened into): `machine-mesh/src/events.ts` and `src/keystore.ts` (their own event signature, a copy of the publisher
   approach), `chat-app/src/identity/{passkey,signing}.ts` (the browser's side: it makes the signatures), and
   `flow-commitments/src/store.ts` (a sorted-keys encoder). The Mac run flagged 10 files in all. Whether they belong in the
   plan is the plan owner's call.
8. **Secret scans.** agent-sign's CI runs gitleaks and its own history scan, and the examples (hashes, public keys) trip both. The history scan allows the 32 files with hex digests one by one by blob hash. gitleaks (`.gitleaks.toml`) allows only three shapes of public data (NATS public keys, Ed25519 SPKI public keys, WebAuthn authenticator data), only under `test-vectors/vectors`, `captured` and the manifest, only for its generic rule; `test-vectors/tools/` stays fully scanned. Two rules were added for the secrets this project handles (`nats-seed`, `json-private-key-field`, `json-jwk-private-d`). `test-vectors/tools/plant-secrets-test.sh` plants fake seeds in a throwaway clone and shows each is caught by one of the two scans, except one documented gap: a seed placed in a field that holds public keys (e.g. `rawB64`) cannot be told from a public key by shape and is left to review.
9. **The plan's layering rule vs this step.** The check script, its baseline, the examples' tools and these docs have to
   name the other products. The product-names check must exempt exactly `scripts/check-one-signer*`, `test-vectors/` and
   `docs/signing-step0/`, or they go when the count reaches 0.

## Repeating it

```
scripts/check-one-signer.sh --root <folder holding the four checkouts>        # default root: the parent of this repo
scripts/check-one-signer.sh --root ~/dev/suite --repo work-loop=$HOME/dev/work-loop     # the Mac's layout
scripts/check-one-signer-selftest.sh --root <same>
test-vectors/check-count.sh
LEGACY_ROOT=<same folder> node test-vectors/tools/replay-today.mjs test-vectors
```

Step 0 was run in `~/work/signing-step0/` on the agents host, with each repo cloned from the Mac's `main` by git bundle.
The vectors' commitments decisions and the real-record indexes were made as described in `test-vectors/README.md`
and `test-vectors/captured/INDEX.md`; the only things run on the Mac were read-only: ntaild's `decide-act` for the 15
policy questions, and the two capture tools (they read the local stream store and the frozen work log).
