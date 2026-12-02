# ADR-0013: ristretto255 is its own profile and is not ElectionGuard interoperability

**Status:** Accepted

## Context

ADR-0007 says the stack follows "ElectionGuard 2.x semantics" and that conformance is shown by shared test vectors and by transcripts verifying under the ElectionGuard verifier. The implementation that exists, in `reference/` and in `crates/vvp-crypto`, is exponential ElGamal over the ristretto255 prime-order group (RFC 9496), with SHA-512 Fiat–Shamir framed as `vvp-fs-v1` and the transcript rules in `docs/CRYPTO_SPEC.md` (`vvp-cryptospec-1`).

ElectionGuard's published specification uses exponential ElGamal in a Schnorr group modulo a large prime, with that specification's parameter sets, encodings, and hash transcripts. A ristretto point is not an integer mod p. A proof that verifies in `vvp-ristretto-1` does not verify in an ElectionGuard finite-field verifier, and the converse is also false. Sharing the names "exponential ElGamal" and "Chaum–Pedersen" is not a wire-compatible profile.

No ElectionGuard test vector is ingested anywhere in this repository. Claiming compatibility from the resemblance would be false.

## Decision

1. The implemented cryptographic profile is **`vvp-ristretto-1`**. Its normative contract is `docs/CRYPTO_SPEC.md`. Independent checks are the TypeScript reference, the Python/libsodium verifier, and the Rust `vvp-crypto` crate (group, ElGamal, bit proof, decryption proof, Feldman VSS). Those three agree on the pinned generator and the pinned Pedersen `H`.
2. An ElectionGuard finite-field profile is a **different profile**. It is not implemented. It stays unimplemented until a specific ElectionGuard parameter set, encoding, and transcript are pinned and a vector from that project verifies here and a transcript from here verifies in that project's verifier.
3. Wording in ADR-0007 that asserts present-tense ElectionGuard conformance is superseded by this ADR. The construction family (exponential ElGamal, disjunctive Chaum–Pedersen, threshold decryption, no hand-rolled curve) still stands. The interoperability claim does not.
4. Nothing in the Mathematics & Cryptography Research Lab, including primality checks or zeta computations, changes `vvp-ristretto-1`.

## Consequences

Releases, the host, and the UI must say `vvp-ristretto-1` and must not display an ElectionGuard compatibility badge. Issue #24 remains partial (TypeScript ↔ Python only). Issue #25 remains not started. A future finite-field profile needs its own spec version and its own negative tests.
