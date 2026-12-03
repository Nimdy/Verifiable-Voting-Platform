# Engineering closure

This note closes the local engineering campaign on 2026-12-02. It is not an external certification, not a pilot, and not a public release. `refinesImplementation` stays false. Digital-only ballots are not software-independent and are not for binding government elections. `trustBoundary` stays `shared-host`.

The parent of this note is `8a814ff`. No remote was updated.

## 1. Capability inventory

The browser workspaces are Elections, Administration, Trustees, Voting, Verification, Bulletin, Adversary Lab, Research Lab, and System. Voting can cast a plurality selection, a hierarchical multi-contest ballot, and a supported Borda ranking. Cast-or-challenge spoils a ballot before it is submitted. Verification shows inclusion of an acceptance the voter holds. The bulletin shows the public log after close. Governance elections show the choice. They are not secret ballots.

Public HTTP, all under the host:

- `GET /api/health`, `GET /api/status`
- `POST /api/internal/prepare`
- `GET /api/elections`, `POST /api/elections`
- `GET /api/elections/:id`
- `POST /api/elections/:id/transition`, `/roster`, `/claim`, `/freeze`, `/cast`, `/governance-cast`, `/governance-tally`, `/spoil`, `/checkpoint`, `/tally`, `/paper`
- `GET /api/elections/:id/trustees`, `/board`, `/inclusion/:hash`, `/acceptance/:hash`, `/roll`, `/verify`, `/transcript`
- `GET /api/research/atlas`, `/formal`, `/parameters`, `/zeros`
- `POST /api/research/experiments`
- `GET /api/adversary/scenarios`, `POST /api/adversary/run`

Role processes: registrar `/health`, `/enroll`, `/claim`, `/freeze`; cast `/health`, `/signer-pub`, `/cast`, `/sign-root`; signer `/health`, `/sign`; board signer service `/health`, `/open`, `/sign`; witness `/health`, `/log`, `/witness`; edge `/edge-health` plus static files and proxies. The public process does not receive the casting bearer.

Profiles that ran: `vvp-ristretto-1` plurality, per-leaf hierarchical contests, homomorphic Borda, and public governance over `vvp-gov-v1`. The EIP-712 lab is a separate module. It is not the election transport.

Stores: SQLite `DurableBoard` on the default path, and PostgreSQL when `VVP_BOARD=postgres` or `VVP_DATABASE_URL` is set. The signer secret is not in the database. Identical Postgres retries of the same payload return the original acceptance. A different payload with the same nullifier is rejected. SQLite still rejects an identical second cast as already voted.

## 2. Executed acceptance evidence

| Command | Result |
| --- | --- |
| `packages/host` `npm test` | `host qualification passed`, `http rehearsal passed`, `EXIT:0` |
| `packages/research` `npm test` | `EXIT:0` after the checkpoint scan was limited to the research handler |
| `apps/platform` `npm test` | 4 passed |
| `apps/platform` `npm run typecheck` | `TYPE_EXIT:0` |
| `packages/host` `npm run test:formal` | `formal qualification passed`, `refinesImplementation` false, `sorryAx` false |
| Chromium `qualify/browser-election.mjs` on `127.0.0.1:5174` | `browser journey passed`. Plurality `da1d432083b2ba37`, hierarchical `7b92edb5c58987fb`, Borda `b15e2a15b3d7aaed`, mobile `e701ce87a7859a68` |
| Earlier container journey on `127.0.0.1:8820` | `browser journey passed` for `2dd6548c14181f4d`, `5e4d471316a3d730`, `d220af574b4bc243`, `02b9d1f705f707a0` |
| `npm run test:hardened` | `hardened qualification passed` at commit `7b5f2c7`. The project was removed |
| `npm run test:docker` | `docker qualification passed` for project `vvp-opsqual`. The project was removed |
| `packages/host` `npm run test:split` | `split rehearsal passed` on ports `18787`–`18790`, `EXIT:0` |
| `cargo test --manifest-path crates/vvp-crypto/Cargo.toml` | `15 passed`, `EXIT:0` |

The host qualification in this slice also checked larger irregular ledger histories, concurrent nullifier conflicts, identical-payload behavior on the SQLite path, witnessed checkpoints, conflicting histories, truncation against a retained witness, accepted-but-omitted detection, and cross-election substitution when the verifier holds the signer key and the payload bytes. An inclusion proof is one leaf of one root. It is not a completeness proof.

Invalid inputs covered by the same gate include an illegal phase skip, a malformed proof, a contest id on a single contest, an outsider credential, a second vote, a challenged ballot, a challenged ranking, a selection submitted as a ranking, a rigged transcript, and a Borda paper audit. Authentication failures in the hardened profile were a missing database password, a wrong password, a reader `CREATE SCHEMA`, a bad witness decrypt, and `POST /share` without authority. Those containers are not running now.

`test:pg` was not aimed at `127.0.0.1:5433` in this slice. That server is an existing lab database and was left alone. The earlier Postgres election evidence is in `LEDGER.md`.

## 3. Remaining defects and genuine blockers

- oSnap and Safe are not installed. Issues 47 and 48 stay `not-started`. A local logical-time adapter is not trustless settlement.
- Arlo was not run. The SHANGRLA driver sets `comparisonAudit` false. A fixed numpy seed is not a public random sample.
- The hardened image does not contain the browser or WASM bundle. Docker Desktop refused the edge container's WSL bind mounts. The demonstrated edge was a host process.
- `deploy.separate-hosts.example.json` was not executed. Loopback and one kernel are not separate machines.
- External cryptographic review, signed release builds, and a low-stakes pilot were not performed. Issues 54, 55, and 56 stay `externally-blocked`.
- No EVM, Cosmos, or Bitcoin anchor was run. Issue 52 stays `not-started`. The local anchor is written by a process on this host.
- ElectionGuard is not implemented. Coercion resistance is false. Instant-runoff is not a host method.
- The hybrid ML-DSA checkpoint is not activated in voting and does not make ballots quantum-resistant.
- Full-system refinement is not proved. `refinesImplementation` is false.
- The default `npm test` orchestrator still holds the registrar and casting bearers.
- SQLite `DurableBoard` is not idempotent for an identical payload. Postgres is.
- The disposable Postgres on `127.0.0.1:5433` can use trust authentication for its local socket. The hardened compose profile uses SCRAM.
- Issues 60–64 do not exist. Issue 9 evidence is unchanged from the `783bf078` baseline.

## 4. Security guarantees and assumptions

What the local runs support:

- Distinct hardened processes have distinct user ids, bearers, and mounts. The board process is the one with the database URL. The signer key and the trustee share are on their own volumes. Ordinary board, registrar, cast, and coordinator processes were not given each other's secrets in that profile.
- SCRAM rejects a missing password and a wrong password. The reader role cannot create a schema.
- Stopping one of the board or witness containers left the other role containers up.
- The edge process used for the container journey had no database URL and no board token.
- Operational ballot randomness is caller-supplied. The Rust and WASM crates do not name `OsRng`, `thread_rng`, `SeedableRng`, or `from_seed`. A research seed marked as secret material is refused.
- A signed EIP-712 vote does not authorize settlement. Domain, snapshot, power, and nonce are checked in the lab module.

What they do not support:

- The shared physical host and its administrator are trusted. A container uid does not survive a hostile kernel. `sameUserCanReadFiles` remains true for the shared-host label. Mode 0600 is not a second machine.
- The npm-test process is one identity with both bearers. That entry shape is not the hardened compose file.
- Ballot secrecy in the digital profile is computational under the stated ristretto assumptions, and the host can still see metadata. Receipt-freeness is not claimed. Paper is the software-independence anchor, and this deployment does not have a public paper ceremony.
- Witnessed truncation detection requires a witness and an earlier root that the verifier already holds. A signer who will sign a shortened log is not that witness.
- `verifySignedRoot` checks signature math, not which election owns the key, unless the verifier also checks `signer_pub` and the payload bytes.

## 5. Mathematical research results

`formal/VvpFoundations` has 26 theorems, 12 of them narrow, and `vacuousCount` 0. Every row is `abstract-model` with `conformance` `not-checked`. `npm run test:formal` ran `lake clean`, `lake build`, and `#print axioms`. The printed axioms include `propext`, `Quot.sound`, and `Lean.ofReduceBool`. `sorryAx` was absent. `OneEqTwo.lean` is a Lean error. `SorryHole.lean` and `TrueHole.lean` are rejected by the checker. The HTTP body cannot choose the file or the command. This is not a proof that the TypeScript, Rust, or PostgreSQL code refines the model.

The research package tests passed. Deterministic Miller–Rabin agreed with trial division below one million. That agreement is not a proof of the extended Riemann hypothesis and not a certificate of the ristretto field prime. The voting scalar field is the ristretto order `2^252 + 27742317777372353535851937790883648493`, not the Curve25519 field prime. Cited zeta ordinates on the critical line are small, and `t = 10` is not a zero. A small ordinate is not a proof of the Riemann hypothesis. The hybrid checkpoint rejects a stripped signature, reports `activatedInVoting: false`, and is not imported by `service.ts`. Gzip and brotli restored a synthetic transcript. That measurement is not an assurance result.

No new Riemann claim was added in this slice. Existing negative results stay negative. `cargo test` for `crates/vvp-crypto` passed 15 tests, including property checks for bit proofs, the exactly-one sum, threshold combination without the scalar secret, and rejection of a wrong decryption share. Those tests are not a refinement proof.

## 6. Reusable trust foundation

`docs/engineering/REUSABLE_TRUST_FOUNDATION.md` lists the contracts this repository has demonstrated: canonical encoding, ristretto verification, separate signatures, Merkle inclusion and consistency, witnessed checkpoints, independent verification, formal invariants with the limits above, governed experiments, evidence lineage, adversarial scenarios, cryptographic agility, the PostgreSQL board, compose, hardened roles, the browser edge, the EIP-712 lab, and the SHANGRLA sample.

A later Verifiable Fiscal Ledger could reuse those contracts. This repository does not start that ledger and does not extract a new library for it. A signature is not settlement authorization. An inclusion proof is not completeness.

## 7. Installation and recovery

`docs/OPERATOR.md` is the operator note. The 2026-12-01 section is that day's record. The 2026-12-02 section is the compose, SHANGRLA, and recovery record.

Short form:

- Default host: `VVP_DATA=/tmp/vvp-demo VVP_PORT=8787 npx tsx src/main.ts` from `packages/host`, and `npm run dev` in `apps/platform`.
- Ordinary voting does not start the research profile and does not need Lean or a GPU.
- Hardened deployment: `docker compose -f docker-compose.hardened.yml`. Recover one role by restarting that container.
- Optional research profile: `docker compose -f docker-compose.research.yml --profile research`.
- Optional paper sample: `verifier/.venv/bin/pip install -r verifier/rla/requirements.txt`.
- SQLite recovery is the same data directory. Stop signer, registrar, and cast before copying an election directory.
- Postgres recovery is a schema dump and restore. Do not publish dumps or key files.

The demo listeners left running are public `127.0.0.1:8787`, registrar `8788`, cast `8789`, coordinator `8790`, and the platform on `5174`. Their data is `/tmp/vvp-demo`, outside the repo.

## 8. Local commit history

These commits were already on local `main` before this closure note. `origin/main` was not moved.

```
8a814ff host: drive the browser against hardened roles
7b5f2c7 host: separate role credentials and qualify the hardened stack
cf56706 host: run elections on a Postgres board and qualify compose
17e19a7 host: inventory the Lean model and prove sums in Rust
1d8a7dc host: run registrar, cast, and coordinator as separate processes
25482c3 host: let a voter check whether an accepted ballot was published
d251934 host: show the live ristretto profile parameters
240e4f5 host: check the Lean model without calling it a refinement
d2e1a71 host: run synthetic attacks outside the election store
225fa77 host: serve isolated research samples
2059afb host: anchor the closed board root in a local log
8216a26 docs: record the Postgres adapter re-run
a38ec78 host: accept ballots in a casting process
f681f94 host: sign the frozen roll from a registrar process
5ffd5e2 host: keep the board signing secret in its own process
5b0c471 docs: record the copied election directory tally
f3116db host: tally a copied election directory
01728e2 host: count a secret ranking with homomorphic Borda
c6556d6 host: run the election image with a SQLite board
2f9fdee host: tally each contest on its own board
d6870bb host: accept trustees the process did not start
f08b03a host: tally through trustee processes
ac8c8da research: measure a hybrid checkpoint outside the voting path
7f7346b research: measure a GRH-conditional primality sample
9618dc0 docs: record signed acceptance and publish-at-close
a13073f host: sign each acceptance before the public log
3bc141d host: qualify Postgres, check Lean, and run Rust/WASM
41202e1 roles: run Pedersen DKG in separate trustee processes
87297a2 ops: record the local baseline, operator steps, and unrun deployment files
a71a15f research: add a standalone mathematics package and the donor matrix
aa85797 platform: add browser workspaces that encrypt secret ballots locally
7a84872 host: add the local election kernel, durable board, and qualification
a7409c1 crypto: add the vvp-ristretto-1 Rust core and a TypeScript differential check
03122dd docs: record that vvp-ristretto-1 is not an ElectionGuard profile
```

`cf56706` remains the accepted operational development milestone. It is not this closure. Commits `17e19a7`, `cf56706`, `7b5f2c7`, and `8a814ff` were not amended.

## 9. Engineering and release readiness

Engineering completion, for work that can be done on this machine, is the evidence in the ledger and the dispositions in `working-tree-disposition.json`. Frozen `completion-matrix.json` was not rewritten. A capability is recorded as verified only where a command or a browser walk exercised it. Existence is not verification.

Release readiness is not claimed. There is no external audit, no signed release, no pilot, no separate-machine deployment, no software independence, and no trustless settlement. Those stay outside engineering completion. Unavailable external systems were not used as a reason to skip the local EIP-712 lab, the SHANGRLA sample, the formal gate, or the browser journey.
