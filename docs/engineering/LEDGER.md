# Execution ledger

Date: 2026-12-01. Repository: local clone of Nimdy/Verifiable-Voting-Platform at `783bf078`. No push, no tag, no release, no remote issue was closed.

The baseline matrix in `completion-matrix.json` is frozen at that commit. Current dispositions are in `working-tree-disposition.json`. `docs/OPERATOR.md` is the install path.

## Completed and executed

- Reference profile remains `vvp-ristretto-1`. ADR-0013 records that this is not an ElectionGuard finite-field profile. Issues #24 and #25 are not done.
- `crates/vvp-crypto`: `cargo test` 7 passed. `wasm32-unknown-unknown` release rlib rebuilt. No wasm-bindgen JavaScript binding.
- Differential: TypeScript `hashToScalar` vectors match Rust. One Rust bit proof is accepted by TypeScript `verifyBit` (`reference/scripts/check-rust-bit.mts`).
- `packages/host`: `qualify.ts` and `http-qualify.ts` passed. HTTP path: draft cast refused, three claims returned no secret, three casts carried no `choice` field, tally `[2, 1]`, host verify passed, Python verifier accepted the transcript and rejected a total rewritten to `[0, 3]`, flipped paper sample was not confirmed, governance second vote refused.
- `packages/research`: 9 passed.
- `apps/platform`: `tsc --noEmit` passed, vitest 4 passed, production build had previously succeeded, and a Chromium walkthrough passed (`/tmp/vvp-browser-report.json`).
- Browser evidence: society election "Browser chair", two local credentials, unclaimed vote refused, honest challenge true and lied challenge false, two cast bodies without `choice`, board size 2, tally `1, 1`, every listed transcript check passed, paper counts `0, 2` were not confirmed, five cited zeta magnitudes were computed, system status says `softwareIndependent: false` and ElectionGuard is `not-implemented`. Mobile width 390 showed the Elections form.
- Adversary lab, rechecked after the extra cases: honest transcript verified, inflated total detected, duplicated ballot detected, a bit-proof response replaced with 1 detected, one trustee alone returned no plaintext. No page errors.

## Reused from the donor, without copying Studio source

`docs/engineering/DONOR_MATRIX.md` is the capability matrix. Public mathematics only: primality bounds, cited zero heights, experiment-record rules, and the 2026-12-01 conclusion that no novel cipher is justified. adaptive-pcm was not applied to transcripts. No Studio process, GPU, or hosted model is required to vote.

## Failed or rejected hypotheses

- ElectionGuard interoperability of the ristretto profile. Rejected. A finite-field profile would be a separate pinned parameter set.
- A new cipher from zeta zeros or prime tables. Rejected. Those values are public and are not entropy.
- Treating the platform as quantum-resistant because a checkpoint could later use a post-quantum signature. Rejected. See `PQ_AND_FORMAL.md`.
- Treating property checks as formal proofs. Rejected. Lean was not installed and was not run.
- Confirming a digital tally with a contradictory paper sample. The illustrative BRAVO check did not confirm. That is the result, not a failure of the test.

## Not done

- pnpm/Turborepo monorepo (#12).
- Networked DKG, PostgreSQL board, ElectionGuard vectors, fuzzing, EIP-712, chain anchors, Arlo execution.
- Docker. `Dockerfile` and `docker-compose.yml` exist and were not run.
- External review (#54), signed release (#55), real pilot (#56).
- wasm-bindgen bindings (#22).
- Distributed Selene (#72).
- Hierarchical ballots are still the reference module only (#59).

## Servers left running

- Host: `http://127.0.0.1:8787` with `VVP_DATA=/tmp/vvp-demo`.
- Platform: `http://127.0.0.1:5174`.

The demo data directory is outside the repo. Do not publish `board.sqlite`.
