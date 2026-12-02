# Directive, part 2 — milestones M0–M7

Execute existing issues in dependency order. Do not invent a competing roadmap.

## M0

Lock architecture and the cryptographic contract. Investigate ristretto255 versus ElectionGuard's finite-field specification. Do not claim ElectionGuard compatibility from similar algorithms. A separate profile must be qualified separately, or the blocker must be documented.

## M1

Production-track Rust and WASM: canonical versioned transcripts, exponential ElGamal, ballot-validity and decryption proofs, threshold key generation and tallying, credential and nullifier checks, cast-or-challenge, strict group validation, domain separation, property tests and fuzzing, differential checks across Rust, TypeScript, and Python.

Preserve reference transcripts. Protocol changes need a version and a spec update. Use maintained libraries. Do not invent primitives.

## M2

Typed ports, ElectionManifest, lifecycle state machine, durable boards, PostgreSQL adapter, conformance harness. Deterministic under fixtures, concurrency, crashes, recovery, duplicates, transaction failures, and malformed input. No phase bypass by direct API.

## M3

A functioning app: election setup, separated credential issuance, voter UI, hierarchical and multi-contest ballots, supported ranked-choice, cast-or-challenge, trustees and threshold ceremonies, open and close, tally and verify, transcript explorer, independent verification, operator dashboard, durable recovery, role isolation.

No production service may learn something that breaks the declared privacy guarantee. A secret-ballot cast does not send the plaintext choice.

## M4

Paper integration, digital-to-paper anchor, manifest checks, chain of custody, audit exports, supported risk-limiting audits. Use established external tools where appropriate. Digital-only is not software independence.

## M5

Governance adapters, voting-power strategies, snapshot binding, gasless transport, settlement. Keep governance identity and weighting separate from secret ballots. External settlement uses local or disposable environments and no real funds.

## M6

Ranked-choice mixnets, optional privacy profiles, distributed tracker assignment, ledger anchors, adversarial tools, where they can be qualified. Coercion mitigation is not coercion resistance. Experiments do not become the default.

## M7

Reproducible builds, lockfiles, SBOM, self-host config, Compose, migrations and recovery, API docs, operator guide, versioning and changelog, qualification suite, external-review package, synthetic pilot rehearsal.

Do not mark external audits, real pilots, published releases, or production signing as done.
