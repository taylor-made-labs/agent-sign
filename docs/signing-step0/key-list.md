# Step 0 key list: every private key the signing pieces use, and where it lives

Part of step 0 of the signing consolidation (`records/plans/turn-12-product-map/signing-consolidation.md`). It names
places only. No key, seed or token was read, printed or copied to make it, and nothing was rotated.

Piece numbers are the plan's rows 1 to 12, plus 13 (the model layer's stand-in, added to unharness main on 31 Oct).
Where a key lives is one of: OpenBao, an OS or hardware keystore, a password manager, process memory, a browser's
storage, or a plain file. "Verified" means seen on a machine in this step; "from the code" means what the code does,
not what any machine holds today.

## The list

| # | Key | Algorithm | Used by piece | Where it lives | Plain file now, or ever? |
|---|---|---|---|---|---|
| K1 | The browser's device key (one per browser) | ES256 (P-256) | 1, 3 (checked in 2) | The browser's IndexedDB as a non-extractable key, made by chat-app (`src/identity/device-key.ts`). In memory only when the browser has no IndexedDB. | No. No code path writes it out. |
| K2 | Taylor's passkey | WebAuthn ES256 | 2 | The authenticator (Touch ID, the Mac's secure hardware). unharness holds only the public key and the credential id. | No. Hardware keystore. |
| K3 | Each service's and agent's stream key (a NATS user seed) | Ed25519 | 4 (and any service that signs acts with its seed: 6, 9) | By setup choice (`bin/setup-credentials.ts --store`): OpenBao (the suite's own deployment), 1Password with varlock handing it over at start, or a plain file `~/.config/suite/credentials/<name>.nk` (mode 0600). A seed read from the environment variable is removed from it and kept in memory. | **Yes, in both senses.** The file store is still an option on main (`--store file`), and until 30 Oct (`5da576a`) it was the default. The 30 Oct key audit records that someone who ran setup got seven plain seeds. Whether any such file ever existed on Taylor's machines cannot be shown from the repos. Treat every service seed as having been a file. **Rotate in unharness's step.** |
| K4 | The browser's own stream key | Ed25519 | 4 | A seed stored in the browser's IndexedDB (chat-app README, "What remains"): readable by script in the page and by any process of Taylor's that can read the browser profile. | Not a file, but weaker than K1. **Rotate or replace in unharness's step**, with the chat-app change. |
| K5 | The keys behind `trust.taylor` and `trust.reviewers` (public keys of the enrolled device keys and reviewers) | Ed25519 | 5 | The public halves come from the deployment's enrolled-device store. **Where the private halves live was not found.** No signing code for commitments or review verdicts exists in the four repos' main (only tests sign them). | Unknown. **Open item for unharness's step**: find who signs, or retire the unsigned path. |
| K6 | Taylor's ntaild signing key (signs warrants) | Ed25519 | 11 (checked by 6) | Taylor's password manager, as a document ("ntaild signing key (Taylor)"). The tool (`agentic-credentials acts`) only ever reads it from, and writes it to, a pipe (`requirePipe`), and holds it in memory while signing. | No, by design. The plan moves this to the passkey in step 3, and K6 should be retired then. |
| K7 | Agents' and services' act-signing keys (for requests) | Ed25519 | 9 (and 6, 8 for the reviewer) | Not persisted by any code in the four repos: callers pass a key object, which in tests is made in memory. The reviewer's key (piece 8) is likewise handed in. Whether a deployment keeps one in a file is not visible from the repos. | Unknown for deployments. **Check in the ntaild and agentic-credentials steps.** |
| K8 | The approval device key (signs the person's answers to "may this credential be used") | Ed25519 | 10 | Does not exist yet: the approval app is not built. The relay holds only a public key given by the admin process. | No key exists. |
| K9 | The model layer's stand-in authority and identity keys | Ed25519 | 13 | Process memory only, made when the layer starts, never written (`inMemoryRecordSigning`). Certificates last 12 hours. A test-only hook can hand them to a test. | No. Memory. Replaced when agent-sign offers record signing. |
| K10 | Test keys made from a public label (ntaild's conformance keys; this step's test vectors) | Ed25519, P-256 | tests only | Derivable by anyone from the label. They protect nothing and must never be given a role outside tests. | Derivable, so effectively public. Not a finding, listed so nobody mistakes them for secrets. |
| K11 | work-loop | none | 12 | The work log's chain hashes entries; nothing is signed. | No key. |

## What was verified on a machine

- The Mac (`~/.config/suite`): no `credentials/` folder, so no plain seed file there today. No `pinned-passkeys.json`,
  so no passkey is pinned on the Mac yet and no presence-strength act can have been accepted there. The stream
  server's authorization files hold public keys only.
- The agents account on the hetzner host: no `~/.config/suite` at all.
- The other service accounts on the hetzner host and the server's files (`/var/lib/suite-nats`) are not readable
  from the agents account, so seeds there are **not verified either way**.

## Flags, in the order the plan will meet them

1. **K3, plain-file seeds** (unharness step 4): rotate every service seed that setup could have written to a file.
   Rotation needs the OpenBao path and a registry update (the publisher registry keeps replaced keys listed for their
   period), so it belongs to that step, not to this one.
2. **K4, the browser's stream key in IndexedDB** (unharness and chat-app, step 4).
3. **K5, no signer found** (unharness, step 4): decide whether commitments and reviews are still signed by anyone.
4. **K7, deployment act keys** (ntaild and agentic-credentials, steps 2 and 3): confirm none is a file.
5. **K6** retires with the move to the passkey (step 3).

## Not signing keys, found on the way (outside the 13 pieces, listed so they are not lost)

- The 30 Oct audit found `work-loop/deploy/deploy.sh` once made `~/.ssh/id_ed25519` with an empty passphrase on every
  node. main no longer does ("No SSH key is made here"), but any key it made before that is a plain file: an SSH key
  used for git and login, not for these pieces. It needs its own rotation.
- OpenBao's unseal key and TLS server key were plain files (agentic-credentials deploy scripts shred them); not part
  of this list.
- machine-mesh (not one of the four repos) keeps its keys in an OS keystore or systemd credentials, never in a plain
  file (its `src/keystore.ts`), and signs its own events with NATS keys. It is a fourteenth piece of signing code.
  See the notes in README.md.
