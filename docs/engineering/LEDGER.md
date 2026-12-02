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
- PostgreSQL board, ElectionGuard vectors, fuzzing, EIP-712, chain anchors, Arlo execution.
- Docker. `Dockerfile` and `docker-compose.yml` exist and were not run. Docker Desktop's engine was reachable on 2026-12-02; the repo image was not built.
- External review (#54), signed release (#55), real pilot (#56).
- wasm-bindgen bindings (#22).
- Distributed Selene (#72).
- Hierarchical ballots are still the reference module only (#59).
- Rust Pedersen DKG. The process split below is TypeScript.
- Registrar, casting, bulletin board, and verifier are not yet separate processes. The single-process host remains the election path.

## 2026-12-02 — process-separated Pedersen DKG

`packages/roles` runs Pedersen 1991 DKG with Feldman VSS and the GJKR commit-then-reveal round. Each dealer samples its own polynomial. The joint scalar is not assembled. A complaint opens the disputed evaluation: a matching opening that equals the received share removes the complainant; a matching opening that differs is adopted; a mismatch removes the dealer. `npm test` in `packages/roles` passed, including a 2-of-3 decryption by trustees 2 and 3, a one-trustee failure, repair, disqualification, and a false complaint.

Three OS processes on this kernel performed the same ceremony over HTTP. `POST /share` returned 403. An unauthenticated decrypt returned 401. Decryption responses and the coordinator transcript did not contain the scalar shares or the reconstructed joint scalar. A restarted process decrypted again from its own `share.json`. A dealer that defended a bad share was excluded and wrote no share file. The health report says separate directories on one kernel are a shared host trust boundary. `deploy.separate-hosts.example.json` parses; a loopback deployment labeled `separate-machine` is refused. This was not run on separate machines.

`packages/host` still holds every share in one process. `GET /api/status` now says so. Host `npm test` passed after that disclosure.

RFC 6962 consistency proofs for the 7-leaf example (`PROOF(3)=[c,d,g,l]`, `PROOF(4)=[l]`, `PROOF(6)=[i,j,k]`) verified with the RFC 9162 checker. A mutated proof failed. A signed acceptance whose hash is absent from the published leaves is detected. A second witness key signed a checkpoint and a reused board key was refused. SHA-256 collision resistance is an assumption, not a proof.

Lean 4.16.0 is installed through elan. No proof has been checked yet.

## Servers left running

- Host: `http://127.0.0.1:8787` with `VVP_DATA=/tmp/vvp-demo`.
- Platform: `http://127.0.0.1:5174`.

The demo data directory is outside the repo. Do not publish `board.sqlite`.
