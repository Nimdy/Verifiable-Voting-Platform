# Foundational proofs

Command, from this directory:

```sh
export PATH="$HOME/.elan/bin:$PATH"
lake build
```

The toolchain file pins `leanprover/lean4:v4.16.0`. `lake build` checks every theorem. There is no `sorry` and no theorem of the form `True`.

## What is proved

The modules are an abstract model of six properties in the voting code:

| Module | Model property | Code it is about |
| --- | --- | --- |
| `Phase.lean` | Only the successor in the phase table is legal. Draft cannot jump to casting. Published has no successor. | `packages/host/src/lifecycle.ts` |
| `Encoding.lean` | A natural-number length prefix is injective. | The 4-byte frame in `reference/src/group.ts` and `crates/vvp-crypto` |
| `Merkle.lean` | RFC 6962 proof shape for 7 leaves, and the RFC 9162 checker on a collision-free tree constructor. Equal sizes need equal roots. A smaller new size is rejected. | `consistencyProof` and `verifyConsistency` in `packages/host/src/board.ts` |
| `Nullifier.lean` | A duplicate insert is `none`. A fresh insert keeps the old members and stays duplicate-free. | Nullifier primary keys in the SQLite and PostgreSQL boards |
| `Threshold.lean` | For polynomial `a + b·x`, the Lagrange coefficients at points 1 and 2 recover `a`. One share is not the secret when `b ≠ 0`. | `lagrange0` in `reference/src/threshold.ts` for the set `{1, 2}` |
| `Homomorphic.lean` | Adding the exponent pairs adds the messages and the randomness. | Exponential ElGamal addition in `reference/src/elgamal.ts` |

## What is not proved

These theorems do not prove that the TypeScript, Rust, or PostgreSQL code refines the model. No refinement relation is stated or checked. SHA-256 is not proved collision resistant: the Merkle model uses an inductive constructor that cannot alias two different pairs. The length-prefix theorem does not wrap at 2^32; the implementation's 4-byte prefix does. The Lagrange identity is the integer formula for one subset, not every subset and not arithmetic modulo the ristretto order. The homomorphic theorem is exponent arithmetic, not a proof about ristretto point multiplication. Cryptographic proof soundness under a computational assumption is not in this milestone.
