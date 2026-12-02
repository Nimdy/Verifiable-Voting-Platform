# Post-quantum and formal-verification notes

Date: 2026-12-01. These are research notes. They do not change the production profile `vvp-ristretto-1`.

## Post-quantum integrity is not ballot secrecy

Issue #70 asks for a spike on post-quantum integrity, separate from the everlasting-privacy trail in ADR-0010.

What was concluded:

- A post-quantum signature on a published Merkle root would protect that checkpoint against a later quantum forgery of the board operator's ed25519 signature. It would not make exponential ElGamal, Chaum–Pedersen proofs, or trustee shares quantum-resistant.
- Hash-based signatures (SPHINCS+ or a similar standardized scheme) are the conservative checkpoint candidate because verification is public and the artifact is a signature over an already-public root. No such signature is implemented here.
- Lattice proofs that could replace the ballot-validity argument are a different protocol. They need a new transcript version, new vectors, and an independent verifier. They were not started.
- Everlasting privacy in the reference trail still publishes both layers in the demo artifact, so that artifact is only computationally private. ADR-0010 is unchanged. Ciphertext retention remains a harvest-now-decrypt-later risk for ElGamal ballots.
- Hybrid signatures must be bound so an attacker cannot strip the post-quantum half and present the classical signature as sufficient. No hybrid verifier exists in this tree, so downgrade resistance is not implemented.
- The platform is not quantum-resistant.

Zeta zeros and prime tables are public. They are not secret entropy and they are not a post-quantum assumption.

## Formal checks that actually ran

Issue #71 asks for machine-checked proofs. Lean, Coq, hax/F*, Cryptol/SAW, Tamarin, and ProVerif are not installed. The donor Lean exports were not re-run. Nothing in this session is a formal proof.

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
| Algebraic correctness | A checker accepts a statement with no admitted holes | Not run |
| Implementation refinement | The Rust or TypeScript code is related to that statement | One differential bit-proof vector, not a refinement proof |
| Computational security | A reduction in a stated model | Not claimed |
| Protocol security | A symbolic or computational proof of the voting protocol | Not run |

Vacuous proofs, unapproved axioms, and admitted holes are rejected. There are none to accept, because no proof assistant ran.
