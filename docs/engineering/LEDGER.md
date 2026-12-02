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
- Treating the platform as quantum-resistant because a checkpoint could later use a post-quantum signature. Rejected. The measured hybrid adapter stays outside the voting path. See `PQ_AND_FORMAL.md`.
- Treating gzip or brotli of one synthetic transcript as an assurance improvement or as a general election codec. Rejected. Exact restoration was checked. adaptive-pcm was not used.
- Treating property checks as formal proofs. Rejected. The Lean modules are an abstract model. They do not prove that the TypeScript, Rust, or PostgreSQL code refines that model.
- Confirming a digital tally with a contradictory paper sample. The illustrative BRAVO check did not confirm. That is the result, not a failure of the test.

## Not done

- pnpm/Turborepo monorepo (#12).
- PostgreSQL is qualified only as a disposable `postgres:16` adapter (`npm run test:pg`). The host election path still uses SQLite. `Dockerfile` and `docker-compose.yml` were not run.
- ElectionGuard vectors, libFuzzer, EIP-712, chain anchors, Arlo execution.
- External review (#54), signed release (#55), real pilot (#56).
- Distributed Selene (#72).
- Hierarchical ballots are still the reference module only (#59).
- Rust Pedersen DKG. The process split below is TypeScript.
- Registrar, casting, bulletin board, and verifier are not yet separate processes. The host tally asks trustee processes and does not hold their shares. It still holds the board signing key and the coordinator key. Those processes share this kernel.

## 2026-12-02 — process-separated Pedersen DKG

`packages/roles` runs Pedersen 1991 DKG with Feldman VSS and the GJKR commit-then-reveal round. Each dealer samples its own polynomial. The joint scalar is not assembled. A complaint opens the disputed evaluation: a matching opening that equals the received share removes the complainant; a matching opening that differs is adopted; a mismatch removes the dealer. `npm test` in `packages/roles` passed, including a 2-of-3 decryption by trustees 2 and 3, a one-trustee failure, repair, disqualification, and a false complaint.

Three OS processes on this kernel performed the same ceremony over HTTP. `POST /share` returned 403. An unauthenticated decrypt returned 401. Decryption responses and the coordinator transcript did not contain the scalar shares or the reconstructed joint scalar. A restarted process decrypted again from its own `share.json`. A dealer that defended a bad share was excluded and wrote no share file. The health report says separate directories on one kernel are a shared host trust boundary. `deploy.separate-hosts.example.json` parses; a loopback deployment labeled `separate-machine` is refused. This was not run on separate machines.

`packages/host` still holds every share in one process. `GET /api/status` now says so. Host `npm test` passed after that disclosure.

RFC 6962 consistency proofs for the 7-leaf example (`PROOF(3)=[c,d,g,l]`, `PROOF(4)=[l]`, `PROOF(6)=[i,j,k]`) verified with the RFC 9162 checker. A mutated proof failed. A signed acceptance whose hash is absent from the published leaves is detected. A second witness key signed a checkpoint and a reused board key was refused. SHA-256 collision resistance is an assumption, not a proof.

## 2026-12-02 — PostgreSQL adapter, Lean model, Rust/WASM execution

`packages/host` `npm run test:pg` printed `postgres board qualification passed` against a disposable `postgres:16` container on `127.0.0.1:5433` with trust authentication and no password. The run covered duplicate rollback, one winner of two concurrent accepts, an aborted insert staying invisible, sort-key publication and omission, offline verification, conflicting histories of equal length, and survival of a Docker restart. The signer secret is not written to the database. This is not the repo compose file, not a production deployment, and not the host cast path. A crash between commit and the acceptance signature can leave an unsigned staged row.

`formal/VvpFoundations` `lake build` printed `Build completed successfully` with Lean 4.16.0. The command is `export PATH="$HOME/.elan/bin:$PATH"; cd formal/VvpFoundations && lake build`. Grep of the Lean sources found no `sorry`. The theorems cover a phase successor, a natural-number length prefix (not the 4-byte encoder), nullifier insertion, a k=2 interpolation identity, an additive ciphertext toy, and the RFC 6962 consistency walk on an inductive collision-free hash. None of these is a proof that the deployed code implements the model. SHA-256 collision resistance is not proved.

`crates/vvp-crypto` `cargo test` passed 13 tests. Six of those are fixed-seed property checks (malformed inputs, bit-proof tampering, hash separation, point-share combination, a wrong decryption share, small discrete logs). That harness is not libFuzzer and not a soundness proof.

`crates/vvp-crypto-wasm` release-builds for `wasm32-unknown-unknown`. `wasm-bindgen` 0.2.100 wrote Node and web packages under `pkg/`, which is gitignored. `node-qualify.mts` passed: the ballot-bit fixture hash matched, a 31-byte buffer threw, encryption matched the TypeScript reference, and TypeScript `verifyBit` accepted the WASM proof. `browser-qualify.mjs` passed on Chromium at 1280×800 and 390×844: the fetched module began with `0061736d`, `profile` and `hash_to_scalar_hex` were exports, and a missing module stayed a failure without publishing the fixture. The platform voting workspace loaded the same module. A Chromium cast of "Vote Ada" was accepted by the host. Bit ciphertexts and bit proofs in that cast came from Rust/WASM using `crypto.getRandomValues`. The exactly-one sum proof is still the TypeScript reference, because the Rust crate does not implement it. Randomness is not drawn inside the Rust crate.

## 2026-12-02 — signed acceptance, published at close

`packages/host` `npm test` and `npm run test:pg` passed after the cast path changed. A secret-ballot cast now writes the nullifier, the canonical ballot bytes, and the `vvp-accept-v1` signature in one transaction. The signature does not contain the choice. The public Merkle log stays empty during casting. Close publishes the staged ballots ordered by credential public key, which is already inside the ballot, so the order does not add an identifier. No cast timestamp is written to the public log. `qualify.ts` checked that all three acceptances are included and that dropping one published leaf is detected.

Chromium, against the restarted host on port 8787, cast one WASM ballot. During casting the election reported `numBallots: 1` and `boardRoot: null`. After close the board size was 1 and the root was 64 hex characters. The on-screen acceptance hash did not include the choice.

The PostgreSQL adapter stores its signature in the same transaction as well. The host election path still uses SQLite. `GET /api/elections/:id/acceptance/:hash` returns only the signature for a hash the caller already has.

## 2026-12-02 — Miller–Bach sample

`packages/research` `npm test` passed, including `runMillerBachExperiment`. The frozen spec hashes before execution. The sample is the 200 odd integers from 900001 through 900399. Prime-base Miller–Rabin through `floor(2 (ln n)^2)` agreed with trial division on every value (`disagreements: 0`). The first run took about 2.35 ms against a 0.14 ms baseline. The full-suite run took about 3.35 ms against a 0.45 ms baseline. Both reported `candidate-worse`. Bach's 1990 paper was not re-read. The result does not prove the extended Riemann hypothesis, does not strengthen the ristretto profile, and does not change the Curve25519 prime or the group order.

## 2026-12-02 — hybrid checkpoint and one synthetic transcript

`packages/research` `npm test` passed (13 tests) after the ML-DSA adapter and the compression measurement. `measureCheckpoint` accepted a hybrid ed25519 + ML-DSA-65 bundle and rejected an ed25519-only bundle, a missing ML-DSA half, and a flipped last nibble of either signature. Sizes were 1952, 3309, and 64 bytes. One Node run signed in about 49.1 ms and verified in about 3.4 ms. `activatedInVoting` and `quantumResistantBallots` stayed false. The election host does not import the module.

`measureCompression(32)` restored a canonical synthetic transcript: 5987 raw bytes, 366 gzip bytes, 272 brotli bytes. Assurance is unchanged. This is not adaptive-pcm.

Chromium at 1280×900 opened Research, recomputed the five zeta magnitudes, and ran the sample. The page showed disagreements 0 of 200, conditional 4.60 ms against a seven-base 1.90 ms (`candidate-worse`), proves GRH false, downgrade rejected, quantum-resistant ballots false, and gzip exact restoration of 5987 bytes to 366. The same button was visible at 390×844. The page reported no console errors. A second run after the Vite restart also passed, with the sample at 4.30 ms against 0.50 ms and the checkpoint at 37.00 ms sign and 3.40 ms verify. The sizes and the exact restoration did not change. The first attempt had failed closed because the lab imported `node:crypto`; the harness now uses `@noble/hashes`. A cold Vite server also reloaded the page when it first optimized `@noble/post-quantum`, which reset the tab to Elections. The dev server now crawls those research modules at startup.

## 2026-12-02 — host tally through trustee processes

`packages/host` `npm test` passed. Creating an election now runs the existing Pedersen ceremony in separate trustee processes. The host stores the joint commitments, the verification keys, and a coordinator key. It does not write `trustee.sqlite` and it does not read the trustee share files. The qualification stopped those processes, started them again from their directories, retired trustee 1, and tallied with trustees 2 and 3. The result was `[2, 1]`. The published transcript, the board file, the public ceremony, the DKG transcript, and the coordinator key did not contain the share decimals. The Python verifier accepted that transcript. `GET /api/status` says this process does not hold trustee shares and that a shared kernel is not an independent trust boundary. This was not run on separate machines. The joint scalar was not assembled. Registrar, casting, the bulletin board, and verification still run inside the host.

The same qualification also started three trustees outside the host, passed only their URLs and the coordinator secret into `create`, and tallied one ballot as `[1, 0]`. The election directory contained no trustee directory. The URLs were loopback, so the record stayed `shared-host`. A non-loopback deployment was not run.

## 2026-12-02 — hierarchical ballots on the host

`packages/host` `npm test` passed. A manifest may carry the existing reference `ElectionSpec`. When it does, each leaf contest gets its own SQLite board under `leaves/<id>.sqlite`, opened with the parent board's signing key. The signature context is the leaf id, so a ballot accepted for one contest is rejected in another. The same credential can vote once in each leaf. Close publishes every leaf, including a leaf with no ballots, and the election root is a SHA-256 commitment to those leaf roots in leaf order. The qualification used one voter, chair index 0, budget index 1, and an empty minutes contest. The tally was `[1, 0]`, `[0, 1]`, and `[0, 0]`. `verifyStructured` passed. A single-contest election still rejects a `contestId`. Trustee shares stayed out of the leaf files. The joint scalar was not assembled.

Chromium at 1280×900 created a two-contest club ballot through the page, claimed one credential, cast Chair for Ada and Budget for Spend, and was refused on a second Chair ballot (`credential already voted`, HTTP 400). After close, the Chair board showed one entry. The tally line was `Chair 1, 0 · Budget 1, 0`. Verification reported no failed checks. At 390×844 the Chair heading and the Vote Save button were visible. The only console message was that expected 400.

`npm run test:pg` was run again against disposable `postgres:16` on `127.0.0.1:5433` and printed `postgres board qualification passed`. The host election path still uses SQLite.

`docker compose -p vvp-lab build` produced the host image. The first build failed because the browser bundle imports the generated wasm package, which is not source, so that bundle is not in the image. The image binds `0.0.0.0` via `VVP_BIND`. A workstation process without that variable stays on loopback. The lab project published `127.0.0.1:8790` and left the dev host on 8787 running. Health returned ok. Creating a synthetic 1-of-1 society election returned a draft id and a public key. The Postgres service started and was not used by the host. `compose down -v` removed the project and the data volume. This is not a pilot.

## 2026-12-02 — Borda rankings on the host

`packages/host` `npm test` passed. A society election with `method: "borda"` accepts a strict ranking as a permutation matrix. Governance and a hierarchical spec are rejected for that method. A challenged matrix cannot be cast, a plurality selection is rejected, and a broken row-sum proof is rejected. Two rankings, `[0, 1, 2]` and `[2, 0, 1]` over Ada, Grace, and Lin, tallied to `[2, 3, 1]` through the trustee processes. The joint scalar was not assembled. The Python verifier accepted that transcript and rejected a flipped total. The board file did not contain the plaintext order or a credential secret. Paper comparison throws because a Borda score is not a ballot count. Instant-runoff was not added to the host.

Chromium at 1280×900 created that method from the page, claimed two credentials, challenged the displayed order, cast it, and was refused on a second cast from the same credential. A second credential cast the same order. The three cast posts carried `method: "borda"`, a 3×3 matrix, and no ranking field. The public log stayed empty until close, then showed two entries. The tally line was `4, 2, 0`. Verification reported no failed checks. The paper button was disabled. At 390×844 the ranking heading, a move button, and Submit ranking were visible after scroll. The only console message was the expected HTTP 400. Each matrix bit was encrypted by the Rust/WASM path. The row and column sum proofs are still the TypeScript reference. This is not a pilot.

## 2026-12-02 — election directory copy

`packages/host` `npm test` passed. `trustees-public.json` now stores a trustee directory relative to the election directory. An older absolute path still resolves. The qualification copied one 1-of-1 election after close, deleted the original, and tallied `[1, 0]` from the copy. The transcript did not contain the trustee share or the credential secret. The copy includes `board.sqlite`, `coordinator.key`, and `share.json`. This is a file copy of the current files, not a schema migration.

## 2026-12-02 — board signer process

`packages/host` `npm test` passed, and `packages/roles` `npm test` passed. A new election starts `signer-main.ts` with its working directory set to `signer/`. That process creates `signer.key` and signs only `vvp-accept-v1|` and `vvp-board-root-v1|` messages. The host does not read the key file. `board.sqlite` and each leaf board store `signer_pub` and do not store `signer_secret`. The qualification derived the acceptance public key from `signer.key`, found that secret absent from the board, the registrar, the coordinator key, the public ceremony, the DKG transcript, and the bearer files, and saw an unrelated message refused with 403 and a wrong bearer refused with 401. Stopping the signer and casting a duplicate credential started a new process id and still failed with `already voted`, so the signature step ran again before the nullifier rejection. The copied-directory tally stopped the signer before removing the original and then tallied `[1, 0]` from the copy. The copy includes the signing secret and the bearer token. This is not a schema migration. An older board that has `signer_secret` and no `signer/signer.key` still opens in-process.

The host still holds `coordinator.key` and the bearer token, so it can request decryption and it can request those two signatures. Registrar and casting still run in the host process. The signer, the trustees, and the host share this kernel. `GET /api/status` still reports `trustBoundary: shared-host`. Separate files on one machine are not independent trust boundaries. This was not run on separate machines.

## 2026-12-02 — registrar process

`packages/host` `npm test` passed. A new election starts `registrar-main.ts` with its working directory set to `registrar/`. That process creates `registrar.key` and `registrar.sqlite`. The host does not read the key and does not create `registrar.sqlite` in the election directory. Enrollment and claim go to the process. Opening asks it to sign `vvp-roll-v1` over the claimed credential public keys. Casting and the governance path reject a roll whose signature does not verify. The qualification rewrote the stored roll and the cast failed closed, then restored it. Stopping the registrar and claiming again started a new process id and returned `credential already claimed`. The registrar key was absent from the board file, the coordinator key, the signer key, and the roster database. Health reported that the process does not hold the coordinator key, a trustee share, or the board signer.

The host still holds the registrar bearer and still accepts ballots. A host operator can request a new enrollment and then record a ballot. Registrar and casting are not independently honest parties in this deployment. The processes share this kernel. An older election that has `registrar.sqlite` in the election directory and no `registrar/registrar.key` still uses that file directly. This was not run on separate machines.

## 2026-12-02 — casting process

`packages/host` `npm test` passed, and `packages/roles` `npm test` passed. A new election starts `casting-main.ts` with its working directory set to `casting/`. That process starts the board signer and is the only process that asks it to sign an acceptance or a checkpoint. The host opens a new board with `signer_pub` and no `signer_secret`. A signature attempt on that board from the host throws `this process cannot sign`. An older board that still contains `signer_secret`, and that has no `casting/auth.token`, still signs in-process. Roles qualification uses that fresh in-process board and passed.

The qualification read the casting health report: role `casting`, no coordinator key, no registrar key, no board signing secret, and the signer bearer present. The reported signer public key matched the acceptance. Stopping the casting process left the signer process id unchanged. The next duplicate cast started a new casting process id and failed with `already voted`. Stopping the signer and casting a duplicate still started a new signer process id before the same rejection. The copied-directory tally stopped the casting process, the signer, and the registrar before removing the original, then tallied `[1, 0]` from the copy. The copy includes `casting/auth.token`, `signer.key`, `registrar.key`, `coordinator.key`, and the trustee shares. This is a file copy, not a schema migration.

The host still holds the registrar bearer and the casting bearer. A host operator can request enrollment and submit a ballot. That is not Belenios separation. The processes share this kernel. `GET /api/status` still reports `trustBoundary: shared-host`. Separate files on one machine are not independent trust boundaries. This was not run on separate machines. Postgres is still not the host board.

## 2026-12-02 — Postgres adapter re-run

`packages/host` `npm run test:pg` printed `postgres board qualification passed`. The disposable container `vvp-pg-test` was already running `postgres:16` on `127.0.0.1:5433` with trust authentication and no password. The script restarted that container and the committed marker and the four published leaves were still there. The run again covered duplicate rollback, one winner of two concurrent accepts, an aborted insert staying invisible, sort-key publication and omission, offline verification, conflicting histories of equal length, and survival of the restart. The signer secret is not written to the database. This is not the repo compose file, not the host cast path, and not a production deployment. The host election board is still the SQLite file.

## 2026-12-02 — local root anchor

`packages/host` `npm test` passed. Closing an election with a public root now appends one entry to `anchor/log.json` through the existing reference `AnchorLog`. The entry is the contest name, the 64-hex board root, a signer-asserted time, and a Schnorr signature from `anchor/validator.key`. A hierarchical close anchors the bundle root. The qualification checked that the log verifies with the validator on the allowlist, that a pinned length of 2 fails on the one-entry log, and that a mutated root fails. The log file did not contain the validator secret, the board signing secret, a credential secret, or the first 80 hex characters of a ballot payload. The host writes and holds the validator key. This witness is not an independent party. The length check used a pin the test itself supplied. One local file still does not reveal a second history that was never shown to it. No EVM, Cosmos, or Bitcoin adapter was added. The anchor is not load-bearing.

## 2026-12-02 — research routes

`packages/host` `npm test` passed (`qualify.ts`, then `http-qualify.ts` after a name clash fix). `apps/platform` `npm run typecheck` and `npm test` passed. The host now serves `GET /api/research/atlas`, `GET /api/research/zeros`, and `POST /api/research/experiments`. Those handlers do not take an election id and the rehearsal saw the election list unchanged. The atlas reports `formallyVerified: false`. The no-novel-cipher row is `rejected`. A zeros request without `recompute=1` returns the cited ordinates and `computed: false`. `recompute=1&terms=40` returned ten finite magnitudes and `provesRh: false`. The Miller–Bach experiment passed with zero disagreements, `provesGrh: false`, and `votingProfileUnchanged: true`. A body with `accessesLiveElection: true` was refused. The compression sample restored one synthetic transcript and reported `assuranceUnchanged` and `notAdaptivePcm`. The hybrid checkpoint sample passed with `quantumResistantBallots: false` and `activatedInVoting: false`.

Chromium at 1280×900 opened the Research workspace through the dev server on port 5174. The atlas showed the rejected row. Recompute displayed `t=14.134725 |zeta|=2.357e-2 · computed by the host, 80 terms`. The Miller–Bach button displayed `miller-bach: pass` and `Formally verified: false`. At 390×844 the compression button was visible. The page reported no console errors.

## 2026-12-02 — adversary suite on the host

`packages/host` `npx tsx src/http-qualify.ts` passed. `apps/platform` `npm run typecheck` and `npm test` passed. `GET /api/adversary/scenarios` and `POST /api/adversary/run` build one synthetic transcript in memory. They do not open an election directory. The rehearsal saw the election list unchanged. A body with `accessesLiveElection: true` was refused. The suite returned tally `[2, 1]` and `passed: true` for the honest transcript, an inflated total, a duplicated ballot, a bit-proof response replaced with 1, and a lone trustee. The response said `formallyVerified: false` and `coercionResistant: false`. The JSON did not contain the word share.

Chromium at 1280×900 opened Adversary and displayed `Passed: true`, `Formally verified: false`, `Coercion resistant: false`, and the five ok lines. At 390×844 the button was visible. The page reported no console errors.

## 2026-12-02 — Lean catalog on the research host

`packages/host` `npx tsx src/http-qualify.ts` passed. `apps/platform` `npm run typecheck` and `npm test` passed. `GET /api/research/formal` read 26 theorem names from `formal/VvpFoundations` and reported `checked: false`, `lakeRan: false`, `sorryCount: 0`, and `refinesImplementation: false`. `POST /api/research/experiments` with `lean-foundations` ran `~/.elan/bin/lake build` in that directory. The build exited 0 and printed `Build completed successfully`. The response kept `formallyVerified: false`, `refinesImplementation: false`, `sorryCount: 0`, and `theoremCount: 26`. A source read is not a proof check. The build checks the abstract model. It does not show that the TypeScript, Rust, or PostgreSQL code refines that model.

Chromium at 1280×900 opened Research. The catalog banner said `Checked by lake: false` and `Refines the voting code: false`, and listed `Phase.lean · legal_iff`. Check Lean foundations displayed `lean-foundations: pass`, `Formally verified: false`, and `Refines the voting code: false`. At 390×844 the button was visible. The page reported no console errors.

## 2026-12-02 — profile parameter inspector

`packages/host` `npx tsx src/http-qualify.ts` passed. `apps/platform` `npm run typecheck` and `npm test` passed. `GET /api/research/parameters` read the reference group module in the host process. The response profile was `vvp-ristretto-1`, the Pedersen H label was `vvp-everlasting-pedersen-H-v1`, and the H hex was the point that module returns after its import-time pin check. `electionGuardCompatible`, `novelCipher`, and `quantumResistantBallots` were false. The Merkle leaf and node prefixes were the constants used by `merkleHash`. The response did not call the Python verifier or the browser WASM package.

Chromium at 1280×900 opened Research and displayed `vvp-ristretto-1 · ristretto255 · exponential ElGamal`, `ElectionGuard compatible: false`, and the Pedersen H hex from that response. At 390×844 the inspector section was visible. The page reported no console errors.

## 2026-12-02 — acceptance inclusion

`packages/host` `npx tsx src/http-qualify.ts` passed. `apps/platform` `npm run typecheck` and `npm test` passed. Before close, the accepted hash returned `accepted: true`, `published: false`, `included: false`, and no payload. An unknown 32-byte hash returned 404. After close, the same hash returned `published: true` and `included: true`. `verifyInclusion` accepted the returned proof, and the payload's SHA-256 was the acceptance hash. The response did not contain the voter secret.

Chromium at 1280×900 selected the synthetic election, rejected an unknown hash, and after close displayed `Accepted: true. Published: true. Included: true.` The page hashed the returned payload and reported that it matched. The earlier pass on the same election, before the close request, displayed `Published: false`. At 390×844 the Check inclusion button was visible. The only console error was the intentional 404 for the unknown hash.

## 2026-12-02 — process split for registrar, cast, and coordinator

`packages/host` `npm test` passed, and `npm run test:split` passed. The default `src/main.ts` starts four processes on one kernel: public reads, a registrar gateway, a cast gateway, and a coordinator. Create launches the per-election casting and registrar processes without reading their bearer files. After create, enroll, cast, close, a public board read, and a checkpoint, the public process and the coordinator still had `registrarTokenReads` 0 and `castingTokenReads` 0. The registrar process had read its own bearer. The cast process had read its own bearer. `coordinatorKeyReads` stayed 0 until the tally, which returned `[1, 0]`. A public POST to cast returned 403. A coordinator POST to the roster returned 403. Close left the public board signature null until the cast process wrote `checkpoint.json`. That signature verified. A forged root at the same size was `conflictingHistory` and failed `verifySignedRoot`. Dropping the published payload made `acceptedButOmitted` true. The same acceptance hash was 404 on a second election. A new public process, started later on the same data directory, still found the acceptance. The inclusion response contained the ciphertext and not the voter secret. It does not show that the whole record is complete. The processes share this user account. An administrator can still read the files. `trustBoundary` stayed `shared-host`. This is not Belenios separation and not a separate machine. `npm test` still runs one orchestrator, and that process still holds both bearers.

Chromium at 1280×900 created a one-trustee society election, issued one pickup token, claimed a credential, and cast through the authority proxies. The create, transition, and checkpoint requests went to the coordinator or the cast process. The roster, claim, and freeze requests went to the registrar. The public origin did not receive those POSTs. Before close the bulletin showed `Published: false`. After close it showed `Published: true`, `Included: true`, and that the browser hash matched the payload. At 390×844 the Administration sentence about the shared kernel was visible, and so was the advance button. The page reported no console errors.

## 2026-12-02 — Lean inventory, Rust sum proof, primality sample

`packages/host` `npm run test:formal` passed. The catalog has 26 theorems, 12 of them narrow, and `vacuousCount` 0. Every row is `abstract-model` with `conformance` `not-checked`. `refinesImplementation` stayed false. `lake clean` then `lake build` exited 0 in 1603 ms and printed `Build completed successfully`. The invalid fixtures were not library modules. `OneEqTwo.lean` exited 1 (`lean-error`). `SorryHole.lean` exited 0 and the checker rejected it as `sorry-in-source`. `TrueHole.lean` exited 0 and the checker rejected it as `theorem-of-true`. A research body that also sent a filename and a shell command still ran only those three files. `#print axioms` printed `propext`, `Quot.sound`, and `Lean.ofReduceBool`. `sorryAx` was absent. `Lean.ofReduceBool` is the `native_decide` reduction axiom. It is not a SHA-256 proof. `packages/host` `npm test` passed, including that fixture check.

`cargo test` in `crates/vvp-crypto` passed 15 tests. `prove_sum_equal` accepts a ciphertext sum of one selected bit and rejects the same proof at limit 2, a damaged response, and two selected bits. `node-qualify.mts` passed: TypeScript `verifySumEqual` accepted the WASM proof, and two selected bits did not verify as one. `browser-qualify.mjs` passed at 1280×800 and 390×844. The fetched module began with `0061736d` and exported `prove_sum_equal_hex`. `pkg/` is generated and not committed. The crate still does not read the operating-system random-number generator.

Chromium at 1280×900 opened Research, saw `Vacuous count: 0` and `Proof class: abstract-model`, and ran `lean-invalid`. The lab text contained `sorry-in-source`, `theorem-of-true`, `lean-error`, and `refinesImplementation: false`. The same session created election `8352b71b437e5321`, claimed one credential, and cast through the cast process. The voting page said the exactly-one sum proof runs in the Rust/WASM module. The host accepted the ballot. At 390×844 the invalid-fixture button was inside the viewport at y 403. The page reported no console errors.

`runPrimalitySample` compared 9999 odd integers from 3 through 19999. Trial division and deterministic Miller–Rabin agreed, `disagreed` was 0, and `isPrime(2^64)` threw `RangeError`. Twelve fixed bases returned `fieldPrimeProbable: true` for `2^255-19` with `fieldPrimeDeterministic: false`. The run took 11 ms. That is not a primality certificate and it does not change the voting scalar field. `npx tsx src/http-qualify.ts` passed after the sample was added to the research handler.

PostgreSQL was not yet the host board when that paragraph was written. The next section records the opt-in board service. The Docker image was not rebuilt. A one-ballot consistency check is still a same-size check. Governance settlement and an Arlo paper audit were not started.

## 2026-12-02 — Postgres board service for a host election

`packages/host` `npx tsx src/pg-election-qualify.ts` printed `postgres election qualification passed` against disposable `postgres:16` in container `vvp-pg-test` on `127.0.0.1:5433`. Trust authentication does not check the password. The script created database `vvp_ops` for role `vvp_writer` and dropped `vvp_restore` at the end. After the success line the process stayed alive because the board fetch worker held the event loop. `fetchWorker.unref()` was added, and the script now calls `process.exit(0)`. A later smoke opened schema `board_exit_smoke`, read a staged count of 0, stopped the board, dropped the schema, printed `board-exit-smoke-ok`, and exited 0. The full election script was not repeated after that exit fix. `npm test` had already passed on the SQLite path after the board wiring and before the `holdsDatabaseUrl` field.

The board service is the process given `VVP_DATABASE_URL`. Registrar, casting, coordinator, signer, trustee, and witness children do not receive it. The qualification saw the URL in a `board-main.ts` process and not in the casting, signer, or witness processes. Those open files did not include `signer.key`, `witness.key`, or `share.json`. The test process, as the same user, could read `signer.key` mode 0600. That is residual shared-host trust.

The casting process produces `vvp-accept-v1` and `vvp-board-root-v1` signatures. The board verifies them against `signer_pub`. The database dump did not contain the signer secret. A foreign signer was rejected. Role `vvp_reader` could select the seven election rows and could not insert. Database access does not confer signing authority.

Plurality contest "Postgres chair", candidates Ada and Grace, three trustees at threshold two, seven voters, tally `[4, 3]`. A spoiled different encryption was refused. An identical `CastBody` retried as the same acceptance. A new encryption for that credential was `already voted`. During casting, inclusion was accepted and not published. There was no `board.sqlite` and no column whose name contained `secret`. After close, the witness signed the checkpoint at the board's `anchoredAt`. Every published inclusion verified. A four-leaf shortened copy failed against that witness. `verifier/.venv` accepted the transcript. Checkpoint sequence was 7. The joint scalar was not assembled.

A hierarchical club tally was `[[1, 0], [0, 1], [0, 0]]`. A ranked Borda tally was `[2, 3, 1]`, and the Python verifier accepted that transcript. Neither election's witness verified the other's payloads.

Schema `ledger_sweep` appended seven opaque payloads, not ballots. Witnesses at sizes 1, 3, 4, and 7, with consistency pairs including 1 to 7, 3 to 7, and 4 to 7, were checked. The equal-size proof at 7 is empty and is not that demonstration. Truncation, a mutated prefix, an equal-length conflicting schema, an identical accept stored once, a different payload on the same nullifier, an accepted-but-omitted empty list, and `verifyOffline` were checked. An inclusion proof is membership, not completeness. Ballots were not published one by one during casting.

`VVP_BOARD_FAULT=1` paused before commit. Killing the board process group left the nullifier absent. An earlier kill of only the `tsx` pid left the Node child able to commit, so the board is detached and `stopBoard` signals the process group. A restarted board still had staged count 0 and the signer public key. `pg_dump` of the election schema restored into `vvp_restore` with the same checkpoint. `docker restart vvp-pg-test` then a new board process still returned phase tallying and 7 ballots. The witness log still verified. An older three-table schema gained a nullifier column and kept its row. A fresh database had no application schema.

A separate smoke started the supervisor on `127.0.0.1:8877` through `8880` with the database URL set. `GET /api/health` on the public, registrar, cast, and coordinator processes reported `holdsDatabaseUrl: false`. The registrar, cast, and coordinator startup environments did not contain the URL. The board process did. Linux `/proc/<pid>/environ` on the supervisor still showed the startup URL after Node removed it from `process.env`. The smoke printed `supervisor-env-ok` and `startup-environ-still-visible`. The listeners were then stopped. `trustBoundary` remains `shared-host`.

SQLite `DurableBoard` remains non-idempotent. `GET /api/status` on the default SQLite supervisor still reports `docker: sqlite-board`. `packages/host` `npm test` was run again after `holdsDatabaseUrl` was added and printed `host qualification passed` and `http rehearsal passed`. This Postgres run was not the repo compose file. The compose run is the next section. `refinesImplementation` stays false.

## 2026-12-02 — compose fresh install on Postgres

`packages/host` `npx tsx src/docker-qualify.ts` printed `docker qualification passed`. The project name was `vvp-opsqual`. `docker compose build` produced the host image, including `packages/research`, which the supervisor imports at startup. The first image exited because that package was missing. A later run found a registrar SQLite file and the check was narrowed so a roster file is expected and `board.sqlite` is not. A Postgres restart then killed the board: an idle `pg` client error exits the process unless it is handled, and the supervisor cannot start a replacement because it does not keep the database URL. `pool.on('error')` keeps the board alive. The passing run used that fix.

The run deleted the project volumes, built, and started Postgres and the host. Postgres had no `b%` schema. A public cast returned 403. The coordinator created a 1-of-1 society election named Compose chair. One voter cast choice 0. The tally was `[1, 0]`. The cast process signed a checkpoint with sequence 1. `verifier/.venv` accepted the transcript. A `pg_dump` contained the checkpoint root and did not contain `signer.key`. The container user could read that key. Restarting the host container left the phase at tallying, one ballot, and the same transcript. Restarting Postgres left the same election readable. PID 1's startup environment had `VVP_BOARD=postgres` and did not have `VVP_DATABASE_URL`. A `board-main` process did. Health on all four roles reported `holdsDatabaseUrl: false`. Status reported `docker: postgres-board`, `trustBoundary: shared-host`, and `softwareIndependent: false`.

The image listens on `0.0.0.0` inside the container. Compose publishes `127.0.0.1:8791` through `8794`, leaving the dev host on 8787-8790 alone. Postgres is not published on the workstation. Its local socket is trust authentication. The host container uses TCP and the lab password in the compose file. The containers share the Docker kernel. They are not separate machines. The script finished with `compose down -v`. This is not a pilot and not a certification. The dev supervisor on 8787 and the platform on 5174 were left running. `npm run test:split` printed `split rehearsal passed`. That SQLite supervisor still reports `docker: sqlite-board` and `holdsDatabaseUrl: false`.

## Servers left running

- Public: `http://127.0.0.1:8787`. Registrar: `8788`. Cast: `8789`. Coordinator: `8790`. Data directory `/tmp/vvp-demo`. The public process was restarted onto this slice, so it serves the theorem catalog, the invalid-fixture experiment, and the primality sample.
- Platform: `http://127.0.0.1:5174`, proxying those four ports.

The demo data directory is outside the repo. Do not publish `board.sqlite`.
