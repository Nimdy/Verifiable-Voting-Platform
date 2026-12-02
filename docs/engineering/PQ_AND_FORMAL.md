# Post-quantum and formal-verification notes

Date: 2026-12-01. These are research notes. They do not change the production profile `vvp-ristretto-1`.

## Post-quantum integrity is not ballot secrecy

Issue #70 asks for a spike on post-quantum integrity, separate from the everlasting-privacy trail in ADR-0010.

What was concluded:

- A post-quantum signature on a published Merkle root would protect that checkpoint against a later quantum forgery of the board operator's ed25519 signature. It would not make exponential ElGamal, Chaum–Pedersen proofs, or trustee shares quantum-resistant.
- Hash-based signatures (SPHINCS+ or a similar standardized scheme) are the conservative checkpoint candidate because verification is public and the artifact is a signature over an already-public root. No such signature is implemented here.
- Lattice proofs that could replace the ballot-validity argument are a different protocol. They need a new transcript version, new vectors, and an independent verifier. They were not started.
- Everlasting privacy in the reference trail still publishes both layers in the demo artifact, so that artifact is only computationally private. ADR-0010 is unchanged. Ciphertext retention remains a harvest-now-decrypt-later risk for ElGamal ballots.
- Hybrid signatures must be bound so an attacker cannot strip the post-quantum half and present the classical signature as sufficient. On 2026-12-01 no hybrid verifier existed. The 2026-12-02 research adapter below is experimental and is not the board signer.
- The platform is not quantum-resistant.

Zeta zeros and prime tables are public. They are not secret entropy and they are not a post-quantum assumption.

## Update 2026-12-02 — measured hybrid checkpoint, not a voting default

`packages/research/src/checkpoint-pq.mjs` signs one public root with ed25519 and ML-DSA-65 (FIPS 204, `@noble/post-quantum` 0.7.0). `hybridVerify` returns true only when `alg` is exactly `hybrid-ed25519-ml-dsa-65` and both signatures verify. An ed25519-only bundle, a missing ML-DSA half, and a flipped last nibble of either signature return false.

One Node measurement: ML-DSA public key 1952 bytes, signature 3309 bytes, ed25519 signature 64 bytes, sign about 49 ms, verify about 3.4 ms. One Chromium run of the same adapter: sign 28.70 ms, verify 3.90 ms. The Research tab displayed those browser figures. The module sets `activatedInVoting` and `quantumResistantBallots` to false. The election host does not import it. SPHINCS+ was not implemented. Lattice ballot proofs were not started.

`packages/research/src/compression.mjs` gzip- and brotli-compressed one 32-record synthetic transcript (5987 raw bytes, 366 gzip bytes, 272 brotli bytes) and restored the canonical bytes. The browser gzip path restored the same 5987-to-366 pair. Assurance is unchanged. This is not adaptive-pcm and not a general election codec.

The Lean 4.16.0 check of `formal/VvpFoundations` is recorded in the ledger. It is an abstract model. The sentence below that no proof assistant had run describes 2026-12-01 only.

## Formal checks that actually ran on 2026-12-01

Issue #71 asks for machine-checked proofs. On that date Lean, Coq, hax/F*, Cryptol/SAW, Tamarin, and ProVerif had not been run, and the donor Lean exports were not re-run. Nothing in that pass was a formal proof. The later Lean model is the 2026-12-02 update above, and it still does not refine the implementation.

`packages/research` executed these property checks (9 tests, 0 failures):

- Odd integers below 2^64 match a deterministic Miller–Rabin witness set against trial division below 10^6. The field prime 2^255-19 is only a probabilistic check. It does not retune the voting group.
- Cited zeta-zero heights have small Dirichlet-eta magnitudes. `t = 10` does not. This is not a proof of the Riemann hypothesis.
- Experiment specs refuse live elections and refuse seeds for secrets.
- The six legal forward phase edges are the only ones accepted by the research copy of the lifecycle rule.
- Duplicate published nullifiers are detected.
- RFC 6962 inclusion fails when a leaf is mutated.
- Atlas entries do not claim a proof or a cipher.

The host qualification and the HTTP rehearsal add executable checks for the phase kernel, Merkle inclusion, spoiled ballots, duplicate credentials, threshold tally, and a Python rejection of a rewritten total. Those are tests. They do not establish computational security or protocol security.

A proof of one layer does not establish the others:

| Layer | What would count | What exists |
| --- | --- | --- |
| Algebraic correctness | A checker accepts a statement with no admitted holes | Not run on this date. The later Lean model is abstract and is not this row's refinement. |
| Implementation refinement | The Rust or TypeScript code is related to that statement | One differential bit-proof vector, not a refinement proof |
| Computational security | A reduction in a stated model | Not claimed |
| Protocol security | A symbolic or computational proof of the voting protocol | Not run |

Vacuous proofs, unapproved axioms, and admitted holes are rejected. The 2026-12-01 pass had no proof assistant output to accept. The later Lean build has no `sorry` and still does not refine the deployed code.
