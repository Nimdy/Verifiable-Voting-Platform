# Reusable trust foundation

This note lists capabilities the voting platform has already demonstrated. A later Verifiable Fiscal Ledger could use the same contracts. This file does not start that ledger, and it does not extract a new library out of the voting code.

Each row is a contract that exists in this repository today. A possible later use is not an implementation.

## Canonical record encoding

The bulletin hashes payload bytes. Acceptance signs `vvp-accept-v1` plus the SHA-256 of those bytes. The closed root signs `vvp-board-root-v1`, the size, the root, and the anchor time. The research harness hashes a canonical JSON spec before an experiment runs.

The Lean length-prefix theorem is about lists of natural numbers. It does not wrap at 2^32, and it does not prove that the 4-byte encoder in `reference/src/group.ts` or `crates/vvp-crypto` is injective.

A later ledger can reuse a domain-separated, length-delimited byte encoding and a canonical JSON hash for evidence. It would need its own byte-level proof if it wants one. The voting encoder is not that proof.

## Cryptographic verification

Profile `vvp-ristretto-1` is ristretto255 exponential ElGamal, Chaum–Pedersen bit proofs, a Chaum–Pedersen sum proof, SHA-512 Fiat–Shamir with domain `vvp-fs-v1`, and SHA-256 RFC 6962 Merkle. The TypeScript reference, the Python verifier, and the Rust crate check these objects. The browser calls the Rust/WASM exports for bit encryption, bit proofs, and the sum proof. The TypeScript `verifySumEqual` checks the Rust sum proof and does not replace it. A missing WASM export throws.

This is not an ElectionGuard transcript. It is not a novel cipher. Ballot encryption is not quantum-resistant. The Rust crate does not read the operating-system random-number generator. There is no second voting profile behind this name.

## Signed commitments

Ed25519 signatures bind an acceptance, a board root, a frozen roll (`vvp-roll-v1`), and a local witness (`vvp-witness-root-v1`). The acceptance signature is produced by the casting process. The roll signature is produced by the registrar process. The coordinator signs the local anchor witness. Those are different keys.

A signature shows that the named key signed those bytes. It does not show that the signer published every ballot, or that a later fiscal record is complete.

## Merkle inclusion and consistency

`packages/host/src/board.ts` builds an RFC 6962 tree and checks an RFC 9162 consistency proof. An inclusion proof shows that one payload is a leaf of one committed root. `acceptedButOmitted` is an acceptance that verifies and is absent from a supplied leaf list. `conflictingHistory` is two signed roots with the same size and different roots.

The Lean Merkle module uses an inductive hash constructor. `native_decide` on the closed examples depends on `Lean.ofReduceBool`. That is not a proof that SHA-256 is collision resistant. A one-ballot consistency check has an empty proof because the sizes are equal. It is not a demonstration of a multi-size append.

## Witnessed ledger checkpoints

Close writes `anchoredAt` and a local file under `anchor/`. The cast process then writes `checkpoint.json`, signed by the board signer. A reader returns that checkpoint only when the root, size, and anchor time match and the signature verifies.

The local anchor is written by the coordinator on this host. It is not an independent witness, not a blockchain, and not truncation detection unless a reader holds the root out of band. The same-user account can read the 0600 files. `trustBoundary` remains `shared-host`.

## Independent verification interfaces

Public HTTP reads do not take the registrar bearer, the casting bearer, or the coordinator key. The Python verifier checks a published transcript without holding those keys. `verifyOffline` checks an exported PostgreSQL board without a database connection. The research and adversary handlers do not open an election directory.

The default `npm test` path is still one orchestrator process, and that process holds both service bearers. The split supervisor is a different entry shape. Neither one is Belenios separation or a separate machine.

## Formal invariant verification

`formal/VvpFoundations` has 26 theorems. The catalog labels every row `abstract-model`, with `conformance` `not-checked` and `refinesImplementation` false. Twelve statements are narrow examples or fixed constants. None concludes `True`. `npm run test:formal` runs `lake clean`, `lake build`, and `#print axioms`. The printed axioms are `propext`, `Quot.sound`, and `Lean.ofReduceBool`. `sorryAx` did not appear. Three fixed invalid files are rejected: Lean rejects `1 = 2`; Lean accepts a `sorry` and a theorem of `True`, and the checker rejects those two anyway. The HTTP body cannot choose the file or the command.

These theorems do not prove that the TypeScript, Rust, or PostgreSQL code refines the model. An abstract-model proof, an implementation proof, an empirical test, and a computational assumption are different labels. This repository has the first and the third. It does not have a refinement proof.

## Governed mathematical research

An experiment runs only after a frozen hypothesis. The handler refuses a request that touches a live election or that uses a seed as secret material. Recorded samples include a Miller–Bach comparison that is not a proof of the extended Riemann hypothesis, a hybrid checkpoint that is not activated in voting, one gzip measurement that is not an assurance result, and a primality sample. In that sample, deterministic Miller–Rabin agreed with trial division on 9999 odd integers from 3 through 19999, `isPrime(2^64)` threw, and 12 fixed bases called `2^255-19` a probable prime. That call is probabilistic. It is not a certificate, and it does not change the voting scalar field.

A small zeta magnitude is not a proof of the Riemann hypothesis. Prime counts are not secret entropy and not a cipher.

## Evidence lineage

`docs/engineering/LEDGER.md` records commands that were run and the results they printed. `working-tree-disposition.json` keeps issue evidence separate from the frozen `completion-matrix.json`. Research specs are hashed before execution. Generated WASM packages, Lean build output, and election databases are not source.

A ledger entry is evidence that a command was run on this machine. It is not an external audit.

## Reproducible adversarial qualification

`POST /api/adversary/run` builds a synthetic transcript in memory. The suite checks a known tally, a duplicated ballot, a replaced bit proof, and a single trustee share. It reports `coercionResistant: false` and `softwareIndependent: false`. It does not model every fault, and it does not model a lying voter device.

The same shape, a frozen scenario and a synthetic store, is what a later ledger would need for its own tests. The voting scenarios are not fiscal scenarios.

## Cryptographic agility

The profile name, group, hash, and Merkle prefixes are readable from `GET /api/research/parameters`. They are constants of `vvp-ristretto-1`. The code does not load a second algorithm at runtime. Replacing the group would be a new profile with its own transcripts, tests, and verifiers. This repository does not have that switch.

## What this note does not authorize

PostgreSQL is exercised by `npm run test:pg` against a disposable server. It is not the host ballot store. `PgBoard` still holds a signing secret inside the process that calls it. The Docker image has not been rebuilt against the supervisor in this slice. Governance settlement, EIP-712, and oSnap are not implemented. The paper check is an illustrative BRAVO comparison. It is not Arlo, and it refuses Borda and structured elections. Digital-only ballots are not software-independent and are not for binding government elections.
