# Directive, part 3 — research lab

The voting platform stays standalone. No Studio process, proprietary GPU, hosted model, or external model is required to create, cast, tally, or verify votes.

## Mathematics atlas

Zeta function, critical strip and computed zeros, primes and arithmetic bounds, RH and Dirichlet GRH catalog, dependency visualization, source provenance, assumptions, formal status and checker results. Every visualization uses computed or cited data. Do not invent a mathematical relationship to voting. Do not claim RH or GRH is proved.

## Formal workbench

Use the donor's governed Lean architecture as a foundation for issue #71. Judge Lean, Coq, hax/F*, Cryptol/SAW, Tamarin, and ProVerif by actual suitability. Start with narrow properties: transcript encoding and domain separation, lifecycle invariants, Merkle inclusion and append-only consistency, threshold reconstruction, ballot-proof algebra, homomorphic tally, shuffle obligations, nullifier uniqueness, agreement of independent verifiers.

Separate algebraic correctness, implementation refinement, computational security, and protocol security. Reject vacuous proofs, unapproved axioms, and admitted holes. Say what was checked and what is assumed.

## Experiments

Frozen specs, synthetic and public data, seeds only for fixtures, explicit hypotheses, independent oracles, baseline versus candidate, held-out sets, resource limits, immutable records, negative results, exportable evidence.

Never use a research RNG for real secrets. Experiments must not read live ballots, voter identities, production trustee secrets, or election mutation interfaces.

## Riemann-derived cryptography

Map a theorem to an algorithm before proposing a change: certified primality, deterministic search bounds, finite-field parameters, quadratic non-residues, explicit GRH-derived guarantees, verification-cost improvements. Compare with established tests. Public prime tables and zeta zeros are not entropy.

The donor finding stands: no novel cipher has been justified.

## Post-quantum

Extend #70. Checkpoint signatures, long-lived transcript authenticity, hybrid signatures, quantum-resistant commitments and proofs, hash-based and lattice alternatives, everlasting privacy and ciphertext retention, overhead, migration and downgrade resistance.

A post-quantum checkpoint does not make ballot encryption quantum-resistant.

## Ledger

Extend signed Merkle-root anchors: append-only consistency, witnessed checkpoints, conflicting history, truncation, quorum policy, trusted time, offline verification, optional permissioned adapters.

No ballot, identity, or secret on a chain. The chain is optional and non-load-bearing.

## Evidence packaging

Benchmark ordinary compression before specialized codecs. Do not apply the PCM adaptive codec to election records. Preserve canonical transcript bytes. Do not compress attacker-controlled data together with secrets in an interactive setting.
