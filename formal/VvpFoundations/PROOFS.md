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

## What the host checks

`GET /api/research/formal` reads the theorem statements. It labels each row `abstract-model`, records the assumptions reviewed for that statement, and sets `conformance` to `not-checked`. `refinesImplementation` stays false. A row is `vacuous` only when its conclusion is `True`. None of the 26 statements is of that form. `sourceProofMentions` lists other theorem names that appear in the proof text. That list is not the kernel axiom closure.

`POST /api/research/experiments` with `lean-foundations` runs `lake build` on this package. The same route with `lean-invalid` runs three fixed files under `fixtures/invalid/`. Those files are not imported by `VvpFoundations.lean`. `OneEqTwo.lean` is false. `SorryHole.lean` uses `sorry`. `TrueHole.lean` proves `True`. The checker rejects a `sorry` and a theorem of `True` even when Lean exits 0. The request body cannot choose a filename or a command. Each Lean process has a timeout and a fixed argument list.

`npm run test:formal` in `packages/host` is the clean check: `lake clean`, then `lake build`, then `lake env lean audit/PrintAxioms.lean`. `audit/PrintAxioms.lean` is not a library module. The run on 2026-12-02 exited 0. `lake clean` followed by `lake build` finished in 1603 ms and printed `Build completed successfully`. The build jobs were the six modules plus the library root. The invalid fixtures were not part of that build. `sorryAx` did not appear.

`#print axioms` printed these lines:

```
'VvpFoundations.Phase.legal_iff' depends on axioms: [propext]
'VvpFoundations.Phase.draft_only_registration' depends on axioms: [propext]
'VvpFoundations.Phase.published_has_no_successor' depends on axioms: [propext]
'VvpFoundations.Phase.no_direct_draft_to_casting' depends on axioms: [propext]
'VvpFoundations.Phase.registration_follows_draft' depends on axioms: [propext]
'VvpFoundations.Phase.successor_is_unique' depends on axioms: [propext]
'VvpFoundations.Encoding.length_prefix_injective' depends on axioms: [propext]
'VvpFoundations.Encoding.different_lists_differ' depends on axioms: [propext]
'VvpFoundations.Encoding.prefix_bound_is_two_to_32' does not depend on any axioms
'VvpFoundations.Merkle.g_is_left_pair' depends on axioms: [Lean.ofReduceBool]
'VvpFoundations.Merkle.proof_3' depends on axioms: [Lean.ofReduceBool]
'VvpFoundations.Merkle.proof_4' depends on axioms: [Lean.ofReduceBool]
'VvpFoundations.Merkle.proof_6' depends on axioms: [Lean.ofReduceBool]
'VvpFoundations.Merkle.same_size_accepts' depends on axioms: [propext, Quot.sound]
'VvpFoundations.Merkle.same_size_rejects_a_different_root' depends on axioms: [propext, Quot.sound]
'VvpFoundations.Merkle.smaller_new_size_is_rejected' depends on axioms: [propext]
'VvpFoundations.Merkle.rfc_example_verifies' depends on axioms: [propext, Lean.ofReduceBool]
'VvpFoundations.Merkle.mutated_proof_fails' depends on axioms: [propext, Lean.ofReduceBool]
'VvpFoundations.Nullifier.duplicate_rejected' depends on axioms: [propext, Quot.sound]
'VvpFoundations.Nullifier.fresh_inserted' depends on axioms: [propext, Quot.sound]
'VvpFoundations.Nullifier.inserted_contains' depends on axioms: [propext, Quot.sound]
'VvpFoundations.Nullifier.insert_preserves_uniqueness' depends on axioms: [propext, Quot.sound]
'VvpFoundations.Threshold.lambda_values' does not depend on any axioms
'VvpFoundations.Threshold.reconstruct_points_1_and_2' depends on axioms: [propext, Quot.sound]
'VvpFoundations.Threshold.one_share_is_not_the_secret' depends on axioms: [propext, Quot.sound]
'VvpFoundations.Homomorphic.homomorphic' depends on axioms: [propext, Quot.sound]
```

`propext` and `Quot.sound` are kernel axioms. `Lean.ofReduceBool` is the axiom `native_decide` uses for the closed Merkle examples. It is trust in the compiler's reduction of those terms. It is not a proof that SHA-256 is collision resistant. Twelve of the twenty-six statements are narrow: two single phase pairs, the 2^32 constant, four closed Merkle nodes, the one 7-leaf tree and its mutated proof, and the three threshold statements about the fixed points 1 and 2. The catalog counted those twelve. None of the twenty-six conclusions is `True`.

The invalid-fixture run on the same day: `OneEqTwo.lean` exited 1 and was rejected as `lean-error`. `SorryHole.lean` exited 0, so Lean accepted the file, and the checker rejected it as `sorry-in-source`. `TrueHole.lean` exited 0, so Lean accepted the file, and the checker rejected it as `theorem-of-true`.

An abstract-model proof, an implementation proof, an empirical test, and a computational assumption are different claims. This directory contains only the first.
