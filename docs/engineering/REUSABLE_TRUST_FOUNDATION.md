# Reusable trust foundation

This note lists capabilities the voting platform has already demonstrated. A later Verifiable Fiscal Ledger could use the same contracts. This file does not start that ledger, and it does not extract a new library out of the voting code.

Each row is a contract that exists in this repository today. A possible later use is not an implementation.

## Canonical record encoding

The bulletin hashes payload bytes. Acceptance signs `vvp-accept-v1` plus the SHA-256 of those bytes. The closed root signs `vvp-board-root-v1`, the size, the root, and the anchor time. The research harness hashes a canonical JSON spec before an experiment runs.

The Lean length-prefix theorem is about lists of natural numbers. It does not wrap at 2^32, and it does not prove that the 4-byte encoder in `reference/src/group.ts` or `crates/vvp-crypto` is injective.

A later ledger can reuse a domain-separated, length-delimited byte encoding and a canonical JSON hash for evidence. It would need its own byte-level proof if it wants one. The voting encoder is not that proof.

## Cryptographic verification

Profile `vvp-ristretto-1` is ristretto255 exponential ElGamal, Chaum–Pedersen bit proofs, a Chaum–Pedersen sum proof, SHA-512 Fiat–Shamir with domain `vvp-fs-v1`, and SHA-256 RFC 6962 Merkle. The TypeScript reference, the Python verifier, and the Rust crate check these objects. The browser calls the Rust/WASM exports for bit encryption, bit proofs, and the sum proof. The TypeScript `verifySumEqual` checks the Rust sum proof and does not replace it. A missing WASM export throws.

This is not an ElectionGuard transcript. It is not a novel cipher. Ballot encryption is not quantum-resistant. The Rust crate does not read the operating-system random-number generator. There is no second voting profile behind this name.

## Signed commitments

Ed25519 signatures bind an acceptance, a board root, a frozen roll (`vvp-roll-v1`), a local anchor witness, and a ledger witness (`vvp-witness-root-v1`). The acceptance signature is produced by the casting process. The roll signature is produced by the registrar process. The coordinator signs the local anchor. `witness-main.ts` signs only `vvp-witness-root-v1` and is not given the database URL. Those are different keys.

A signature shows that the named key signed those bytes. It does not show that the signer published every ballot, or that a later fiscal record is complete.

## Merkle inclusion and consistency

`packages/host/src/board.ts` builds an RFC 6962 tree and checks an RFC 9162 consistency proof. An inclusion proof shows that one payload is a leaf of one committed root. `acceptedButOmitted` is an acceptance that verifies and is absent from a supplied leaf list. `conflictingHistory` is two signed roots with the same size and different roots.

The Lean Merkle module uses an inductive hash constructor. `native_decide` on the closed examples depends on `Lean.ofReduceBool`. That is not a proof that SHA-256 is collision resistant. A one-ballot consistency check has an empty proof because the sizes are equal. It is not a demonstration of a multi-size append.

A disposable Postgres schema appended seven opaque payloads, not election ballots. Witnesses were taken at sizes 1, 3, and 4 before the tree reached 7, and again at 7. Consistency proofs for the pairs (1, 7), (3, 7), (4, 7), (2, 6), (5, 7), and (6, 7) verified. The pair (7, 7) is empty because the sizes are equal. A shorter copy of the size-7 list failed against that witness as truncation. A mutated prefix failed. A second schema of the same length was a conflicting history and did not verify under the first witness. An inclusion proof shows that one payload is a member of one root. It does not show that the supplied list is the whole history.

## Witnessed ledger checkpoints

Close writes `anchoredAt` and a local file under `anchor/`. The cast process then writes `checkpoint.json`, signed by the board signer. A reader returns that checkpoint only when the root, size, and anchor time match and the signature verifies.

The local anchor is written by the coordinator on this host. It is not an independent witness, not a blockchain, and not truncation detection unless a reader holds the root out of band.

`witness-main.ts` keeps `witness.key` at mode 0600 and an append-only `log.json`. It does not open the database. A shorter list than a witnessed checkpoint is truncation. Replacing an earlier root is a conflicting history. The same operating-system user can still rewrite that log and can still read `signer.key`. Linux `/proc/<pid>/environ` keeps the startup environment of a process even after Node removes a variable from `process.env`. A supervisor started with `VVP_DATABASE_URL` still shows that URL there. `GET /api/health` reports `holdsDatabaseUrl: false` after the board child has started, and the registrar, cast, and coordinator children are started without the URL. The board process is the one that keeps it. `trustBoundary` remains `shared-host`. A container or a second uid on this kernel would still share the kernel.

## Independent verification interfaces

Public HTTP reads do not take the registrar bearer, the casting bearer, or the coordinator key. The Python verifier checks a published transcript without holding those keys. `verifyOffline` checks an exported PostgreSQL board without a database connection. The research and adversary handlers do not open an election directory.

The default `npm test` path is still one orchestrator process, and that process holds both service bearers. The split supervisor is a different entry shape. Neither one is Belenios separation or a separate machine.

## Formal invariant verification

`formal/VvpFoundations` has 26 theorems. The catalog labels every row `abstract-model`, with `conformance` `not-checked` and `refinesImplementation` false. Twelve statements are narrow examples or fixed constants. None concludes `True`. `npm run test:formal` runs `lake clean`, `lake build`, and `#print axioms`. The printed axioms are `propext`, `Quot.sound`, and `Lean.ofReduceBool`. `sorryAx` did not appear. Three fixed invalid files are rejected: Lean rejects `1 = 2`; Lean accepts a `sorry` and a theorem of `True`, and the checker rejects those two anyway. The HTTP body cannot choose the file or the command.

These theorems do not prove that the TypeScript, Rust, or PostgreSQL code refines the model. An abstract-model proof, an implementation proof, an empirical test, and a computational assumption are different labels. This repository has the first and the third. It does not have a refinement proof.

## Governed mathematical research

An experiment runs only after a frozen hypothesis. The handler refuses a request that touches a live election or that uses a seed as secret material. Recorded samples include a Miller–Bach comparison that is not a proof of the extended Riemann hypothesis, a hybrid checkpoint that is not activated in voting, one gzip measurement that is not an assurance result, and a primality sample. In that sample, deterministic Miller–Rabin agreed with trial division on 9999 odd integers from 3 through 19999, `isPrime(2^64)` threw, and 12 fixed bases called `2^255-19` a probable prime. That call is probabilistic. It is not a certificate, and it does not change the voting scalar field.

A small zeta magnitude is not a proof of the Riemann hypothesis. Prime counts are not secret entropy and not a cipher.

## Evidence lineage

`docs/engineering/LEDGER.md` records commands that were run and the results they printed. `working-tree-disposition.json` keeps issue evidence separate from the frozen `completion-matrix.json`. Research specs are hashed before execution. Generated WASM packages, Lean build output, and election databases are not source.

A ledger entry is evidence that a command was run on this machine. It is not an external audit.

## Reproducible adversarial qualification

`POST /api/adversary/run` builds a synthetic transcript in memory. The suite checks a known tally, a duplicated ballot, a replaced bit proof, and a single trustee share. It reports `coercionResistant: false` and `softwareIndependent: false`. It does not model every fault, and it does not model a lying voter device.

The same shape, a frozen scenario and a synthetic store, is what a later ledger would need for its own tests. The voting scenarios are not fiscal scenarios.

## Cryptographic agility

The profile name, group, hash, and Merkle prefixes are readable from `GET /api/research/parameters`. They are constants of `vvp-ristretto-1`. The code does not load a second algorithm at runtime. Replacing the group would be a new profile with its own transcripts, tests, and verifiers. This repository does not have that switch.

## PostgreSQL board service

The host can store an election in PostgreSQL when `VVP_DATABASE_URL` or `VVP_BOARD=postgres` is set. `PgBoard` does not hold a signing secret. The board service verifies signatures and is the process that receives the database URL. A reader grant could select rows and could not insert them. A dump of the election schema did not contain the signer secret. Database access does not confer signing authority. Trust authentication on the disposable `127.0.0.1:5433` server does not check the password. The default `npm test` path is still SQLite, and that SQLite board rejects an identical second payload instead of returning the original acceptance. An identical Postgres payload returns the original acceptance. A new ciphertext for the same credential is already voted.

A plurality election, a hierarchical election, and a ranked election each completed against that server. The plurality tally was `[4, 3]`. Killing the board process group during a paused commit left the nullifier absent. A schema dump restored into a second database, and the election was readable after the database process restarted. This is one kernel and one user. It is not a separate-machine deployment.

## Compose deployment

`docker compose -p vvp-opsqual` built the host image, started it with a fresh Postgres volume, and ran one synthetic 1-of-1 election. The tally was `[1, 0]`. The Python verifier accepted the transcript outside the container. Restarting the host container kept the tally. Restarting Postgres kept it as well, after the board pool was taught not to exit on an idle-client error. PID 1's startup environment did not contain the database URL. The board process did. `GET /api/status` on that run reported `docker: postgres-board` and `trustBoundary: shared-host`. The published ports were `127.0.0.1:8791` through `8794`. The image still binds `0.0.0.0` inside the container. The project and both volumes were removed afterward.

`docker-compose.yml` requires `POSTGRES_PASSWORD` from the environment. A historical revision of that file contained a short lab literal. That literal is not an operational fiscal credential. The Postgres image enables trust authentication for its local socket and checks the password for TCP. The host container connects over TCP. Every process in the host container runs as the same user, and that user can read `signer.key`. The registrar roster is still a SQLite file on the volume. There is no `board.sqlite`. The image does not contain the browser bundle or the Lean toolchain. A dead board process is started again only when the container entrypoint runs. `GET /api/status` on the default SQLite supervisor still reports `docker: sqlite-board`.

## Hardened role separation

`docker-compose.hardened.yml` gives the board, witness, registrar, cast, coordinator, signer, trustee, and public processes different user ids and different bearers. The board process is the one with the database URL. Postgres in that profile uses SCRAM. A missing password and a wrong password fail. The reader role cannot create a schema. The signer key stays on the signer volume. The trustee share stays on the trustee volume. Stopping the board container, and later the witness container, left the other role containers running. `GET /api/status` reported `docker: postgres-board`, `trustBoundary: shared-host`, and `softwareIndependent: false`.

The same kernel and the Docker administrator can still read every mount. Loopback between containers is not a separate machine. `deploy.separate-hosts.example.json` remains an example. The npm-test orchestrator still holds both bearers. That is a different entry shape from this compose file.

A Postgres election directory has no `board.sqlite`. `list()` now returns those directories when the board is remote. Before that change, `GET /api/elections` hid an election that `GET /api/elections/:id` could already read.

## Browser edge

The built platform and its WASM module were served beside the hardened containers. The edge forwards `/api` to the public role and `/authority/registrar`, `/authority/cast`, and `/authority/coordinator` to those roles. It does not hold a bearer or the database URL. Chromium completed plurality, a two-contest ballot, and Borda on desktop, and plurality at 390×844. The Python verifier accepted the plurality transcript. The image still does not contain that bundle. Docker Desktop refused the edge container's bind mounts on this workstation, so the demonstrated edge was a host process on `127.0.0.1:8820`. Ordinary voting does not start the research profile and does not need Lean or a GPU. A separate research container on `127.0.0.1:8810` had no database URL and no board token. It refused a seed used as secret material and refused to cast.

## Disposable EIP-712 authorization

`packages/host/src/governance-eip712.ts` is a local typed-data lab. The encoder reproduces the EIP-712 Ether Mail digest `be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2` and domain separator `f2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f`. A lab vote uses the domain name `VVP Governance`, version `1`, chain id 31337, and verifying contract `0x0000000000000000000000000000000000000712`. The type string is `Vote(bytes32 proposalId,uint8 choice,address voter,uint256 power,uint256 snapshot,uint256 nonce)`. The signature is secp256k1 over that digest with `prehash: false`. The address is the last 20 bytes of keccak256 of the uncompressed public key, and it must equal `vote.voter`.

Allowlist power is 1 for a listed address and 0 otherwise. Token power is the frozen balance. Quadratic power is the integer square root of that balance. The snapshot id is keccak256 of the sorted lines `address:balance`. Changing a balance changes the id. The same voter and nonce is rejected. A signature made for chain id 1 does not verify on the lab domain. A flipped signature byte does not verify. Sixteen fresh keys verified, and each mutated signature failed.

`LocalSettlement` keeps logical time in the caller. It proposes only when one choice is strictly ahead, and it stores that tally hash. A dispute requires a reason and a clock still before `windowEnd`. Execute requires the clock at or after `windowEnd`, an undisputed proposal, and the same tally hash. `settleFromSignatureOnly` throws `a signed vote is not settlement authorization`. There is no chain, no relay, no gas, and no oSnap or Safe. The election governance cast remains ed25519 over `vvp-gov-v1`. A later fiscal ledger can reuse the typed-data hash and the rule that a signature does not authorize settlement. It would need its own domain and its own adapter.

## SHANGRLA paper sample

`verifier/rla/shangrla_audit.py` sends synthetic plurality indexes to SHANGRLA `NonnegMean.alpha_mart`. A reported winner is 1, the reported loser is 0, and any other index, including an undervote, is 0.5. The library is not vendored. `verifier/rla/requirements.txt` pins commit `efd329380937f20e9c4bde8abed00abbd873007d`. The host qualification passed a 30-to-10 sample, rejected a 10-to-30 sample, rejected 40 undervotes, and refused Borda. Each response has `softwareIndependent: false` and `comparisonAudit: false`. The numpy seed `20261202` is a lab shuffle, not a public draw. Arlo was not run. The illustrative BRAVO check in the same qualification still refuses a flipped paper count. A real audit needs a public random sample and paper ballots this program does not hold.

## What this note does not authorize

oSnap, Safe, and a gasless relayer are not implemented. A signed vote is not settlement. The SHANGRLA driver is not a comparison audit and not Arlo. The illustrative BRAVO check remains, and it still refuses Borda and structured elections. Digital-only ballots are not software-independent and are not for binding government elections. This note is not a certification, not a pilot, and not a separate-machine deployment. `deploy.separate-hosts.example.json` is an example. The same unrestricted user can read mode 0600 key files. `refinesImplementation` stays false.
