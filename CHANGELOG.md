# Changelog

## Unreleased — research-preview candidate

No tag and no publication. Apache-2.0 is prepared in `release/pending-apache-2.0/` and is not applied. The copyright line is not confirmed. Compose passwords come from the environment. `scripts/public-demo.sh` starts a fresh loopback demonstration and refuses a public, registrar, casting, or coordinator port that is already in use.

`zod` is 4.6.7, which is the patched release for the oversized-collection memory advisory. Vitest is 4.1.12, which removes the unmaintained 3.x line and its Tinypool dependency. The dev server still binds to loopback.

## Unreleased — public presentation

No tag and no publication. Product implementation `43e04120f946714a1e5eda0d5d9710163ab13a19` remains the voting behavior. This entry changes the public presentation and the public documents.

### Added

- A public shell under ZeroBandwidth Verifiable Governance, with a guided synthetic election and the existing workspaces kept available.
- Research, paper, adversary, and system labeled as advanced.
- Getting-started, user, and demonstration guides. The historical scoreboard in `docs/STATUS.md` was not rewritten.

### Unchanged

- Browser encryption for society, hierarchical, Borda, and polling-place ballots.
- Governance ballots remain public and TypeScript-signed.
- Instant-runoff remains out of the host.
- `softwareIndependent` false. Government elections not supported. Shared-host trust boundary.

## 0.1.0 — 2026-12-01

Untagged local engineering baseline. No git tag and no published release. Not an external audit and not for consequential elections.

### Added

- `crates/vvp-crypto`: ristretto255 exponential ElGamal, disjunctive bit proofs, decryption proofs, and in-process Feldman VSS on curve25519-dalek. Profile id `vvp-ristretto-1`. Builds for `wasm32-unknown-unknown`. Caller-supplied randomness only.
- `packages/host`: phase kernel, separate registrar and trustee stores, durable RFC 6962 board with inclusion proofs, voter-contributed credentials, cast-or-challenge spoil list, threshold tally, governance public ballots, illustrative paper comparison.
- `apps/platform`: browser workspaces that encrypt and sign in the page. The host does not receive a secret-ballot choice.
- `packages/research`: primality checks, zeta magnitudes on cited zeros, experiment harness, and a donor capability matrix. No cipher.
- ADR-0013: ristretto255 is not ElectionGuard interoperability.
- Python verifier virtualenv instructions and a negative fixture in the host qualification.
- TypeScript-to-Rust Fiat–Shamir vectors and one Rust bit proof that the TypeScript verifier accepts (`crates/vvp-crypto/tests/fixtures/`).
- HTTP rehearsal of a secret-ballot election and a public governance vote (`packages/host/src/http-qualify.ts`).
- Browser walkthrough of create, claim, cast, tally, verify, paper mismatch, adversary checks, and zeta magnitudes.

### Unchanged

- The TypeScript reference transcripts and the seven-kind Python verifier. Baseline self-test: 4,972 passed.

### Not done

- ElectionGuard finite-field profile.
- Networked distributed key generation.
- PostgreSQL as the qualified board (SQLite is what the qualification ran).
- Docker execution (the CLI was absent).
- External cryptographic review, signed publication, and a real pilot.
