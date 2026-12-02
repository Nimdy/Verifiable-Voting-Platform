# Randomness path

Operational ballot secrets come from the platform CSPRNG. A research seed is a fixture label. It is not an input to encryption, a credential, a proof, or a signing key.

## Browser and operating system

`apps/platform/src/wasm-crypto.ts` `requireRandomBytes` calls `crypto.getRandomValues` and throws if that function is missing. It does not substitute `Math.random` or a TypeScript prover. Chromium's `crypto.getRandomValues` is the browser CSPRNG, which reads the operating system generator.

Each selected or unselected bit draws one 64-byte block for encryption and three more for the disjunctive proof. The exactly-one sum proof draws one more 64-byte block. `encrypt_hex`, `prove_bit_hex`, and `prove_sum_equal_hex` receive those blocks as hex. The Rust function `scalar_from_be_wide` reduces each block modulo the group order.

The voter credential is `issueCredential` in `reference/src/credentials.ts`. It calls `randScalar` in `reference/src/group.ts`, which draws 64 bytes from `@noble/hashes` `randomBytes`. That helper calls `crypto.getRandomValues`, or Node's `crypto.randomBytes` when the Web Crypto function is absent. The secret stays in `sessionStorage`. The host receives the public point.

## Rust

`crates/vvp-crypto/src/lib.rs` and `crates/vvp-crypto-wasm/src/lib.rs` do not name `OsRng`, `thread_rng`, `SeedableRng`, or `from_seed`. The wasm crate comment states that it does not read the operating-system generator. Callers pass the 64-byte blocks. A short or non-canonical encoding returns an error. There is no default ciphertext.

`crates/vvp-crypto/src/properties.rs` uses a fixed-seed xorshift for tests. That file is not linked into the wasm exports. `qualify.ts` rejects those RNG names in the two operational Rust files.

## Research seeds

`packages/research/src/experiments.mjs` refuses `usesSeedForSecrets: true` before `execute` runs, clears the seed on that refusal, and records the negative result. A seed that is only a fixture label is stored on the experiment record. The handler also refuses `accessesLiveElection`. The research process is not given a board token, a database URL, or a signing key in `docker-compose.research.yml`. Deterministic Miller–Rabin samples and the fixed property-test loop are not ballot randomness.

## What this does not claim

This is not a proof that the operating system generator is sound. It is not a proof that the browser, the host, or a shared-kernel administrator cannot observe the draw. `refinesImplementation` stays false. The voting scalar field is the ristretto order, not the Curve25519 field prime.
