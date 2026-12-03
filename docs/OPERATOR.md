# Local installation

This is the path that was actually run on this machine on 2026-12-01. It is a self-host for research and low-stakes association ballots. It is not software-independent, and it is not for binding government elections.

Digital-only verification can succeed while a paper sample disagrees. That is expected. The paper record, when you have one, is the software-independence anchor. This host's BRAVO comparison is illustrative. VotingWorks Arlo was not executed here. On 2026-12-02 the host qualification also ran a SHANGRLA ALPHA sample. That sample is not Arlo, and `softwareIndependent` stays false. The later section records the commands.

## Requirements that were present

- Node.js 22 (this machine: v22.22.2). The host uses `node:sqlite`.
- npm 10.
- Python 3.12 and `libsodium.so.23` for the independent verifier.
- Rust and the `wasm32-unknown-unknown` target, only when rebuilding `crates/vvp-crypto-wasm`. The acceptance UI does not compile Rust itself. Society, hierarchical, and Borda ballots encrypt in the browser with the built module at `crates/vvp-crypto-wasm/pkg/web/`, which is gitignored. Bit encryption, bit proofs, and the exactly-one sum proof run in that module. A missing module fails closed and does not fall back to the TypeScript prover. Governance votes are signed in TypeScript and are not encrypted. The host tally uses the TypeScript reference and the trustee processes. The Python verifier checks a downloaded transcript without opening the database.

Docker, PostgreSQL, Lean, and Arlo were not available. Do not treat the compose file as a qualified deployment.

## Install

From the repository root:

```bash
npm install --prefix reference
npm install --prefix packages/host
npm install --prefix apps/platform
npm install --prefix packages/research
python3 -m venv verifier/.venv
verifier/.venv/bin/pip install pysodium
```

## Checks

```bash
npm run selftest --prefix reference
npm test --prefix packages/host
npm test --prefix packages/research
npm test --prefix apps/platform
npm run typecheck --prefix apps/platform
source "$HOME/.cargo/env"
cargo test --manifest-path crates/vvp-crypto/Cargo.toml
cargo build --release --target wasm32-unknown-unknown --manifest-path crates/vvp-crypto-wasm/Cargo.toml
wasm-bindgen --target web --out-dir crates/vvp-crypto-wasm/pkg/web \
  crates/vvp-crypto-wasm/target/wasm32-unknown-unknown/release/vvp_crypto_wasm.wasm
npx --prefix reference tsx reference/scripts/check-rust-bit.mts
```

## Run

Use an empty data directory. A new election keeps the board signing secret in `signer/signer.key`, written by the signer process. `board.sqlite` for that election stores the public key and does not store the secret. An older board file can still contain `signer_secret`. Do not publish `board.sqlite`, `signer/signer.key`, `signer/auth.token`, or `signer-auth.token`. The host holds `coordinator.key`. It can request decryption. It does not store the signing secret for a new election, and it does not hold the signer bearer. Ballot acceptance for a new election runs in `casting-main.ts`. That process holds `casting/auth.token` and the signer bearer, and it is the process that asks the signer to sign. The cast process holds the casting bearer and submits the ballot to that process. The public process does not. The signer does not load the coordinator key or a trustee share. While that process is dead and the key file is absent, the host cannot sign. A new election keeps the roster in `registrar/registrar.sqlite` and the roll-signing key in `registrar/registrar.key`, both inside the registrar process. Opening stores the registrar's signature over the claimed credentials. Casting rejects a roll whose signature does not verify. The registrar process holds the registrar bearer. The default supervisor keeps that bearer out of the public process and out of the coordinator. `npm test` still runs one orchestrator that holds both bearers. That is not Belenios separation of registrar and casting. Do not publish `registrar/registrar.key`, `registrar-auth.token`, or `casting/auth.token`. Trustee shares live in each trustee directory, written by that process. A development host on this machine can still read those files because the processes share a kernel. That is not a separate machine and not an independent trust boundary. `create` can instead be given `trusteeUrls` and `coordinatorSecretHex` for trustees that are already running. Loopback URLs stay labeled `shared-host`. A `spec` with leaf contests stores one board per leaf under `leaves/`. The parent contest name is not the signature context; the leaf id is. A missing `spec` keeps the single board. `docker compose up` builds the host image and a Postgres service that the host does not use. The image sets `VVP_BIND=0.0.0.0`. Without that variable the process listens on loopback. The browser bundle is not in the image. A manifest `method` of `borda` is one secret strict ranking, counted by homomorphic Borda through the trustee processes. Instant-runoff is not a host method. It remains in the reference mixnet, which publishes the anonymized rankings. Close writes `anchor/log.json`. That file is the existing reference transparency log and it stores the closed board root, the contest name, a signer-asserted time, and a Schnorr signature. It does not store a ballot. The process that closes the election also writes `anchor/validator.key` and holds that witness secret, so the witness is not an independent party. One local copy does not show a second conflicting history. A dropped suffix is visible only when a later check is given a head or a length that was saved somewhere else. The time in the log is not a trusted clock. This file is not a blockchain and the election result does not depend on it. Do not publish `anchor/validator.key`. Copying an election directory copies `board.sqlite`, `coordinator.key`, `signer/signer.key`, `registrar/registrar.key`, `casting/auth.token`, `anchor/validator.key`, the other bearer tokens, and the trustee `share.json` files. Those are secrets. Stop the casting process, the signer, and the registrar before deleting the original so they do not keep a removed directory open. `trustees-public.json` records each trustee directory relative to that election directory, so a copy restarts from the copy. This is a file copy of the current files, not a schema migration.

```bash
mkdir -p /tmp/vvp-demo
cd packages/host
VVP_DATA=/tmp/vvp-demo VVP_PORT=8787 npx tsx src/main.ts
```

In another shell:

```bash
cd apps/platform
npm run dev
```

Open `http://127.0.0.1:5174/`. Reads go to `http://127.0.0.1:8787`. The same command also starts a registrar process on 8788, a cast process on 8789, and a coordinator process on 8790. The browser sends enrollment to the registrar, ballots to the cast process, and create, phase changes, and tally to the coordinator. Those are separate processes on this kernel. An administrator can still read their files. This is not a separate machine and not an independent trust boundary.

## One society election

1. Create a society election. The secret-ballot profile does not put the choice on the wire.
2. Advance to registration and issue pickup tokens. They are shown once. The registrar stores a hash.
3. On Voting, claim each voter before opening. The secret stays in this browser (`sessionStorage` for that tab). The claim body is the voter id, the pickup token, and the credential public key.
4. Advance to opening, then casting. Opening freezes the roll. A direct cast earlier is rejected.
5. Vote. Confirm the cast body has ciphertexts and proofs and no `choice` field.
6. Challenge builds a ballot, checks the honest plaintext, rejects a lie, and spoils that ballot id.
7. Close, then tally. The board sorts ballots by credential when it closes.
8. Verification runs the transcript checks. Download the transcript and pass it to `verifier/.venv/bin/python verifier/vvp-verify-py/vvp_verify.py`.
9. Paper comparison does not make the digital election software-independent.

Governance elections are a different profile. The choice is public and the voter signs `vvp-gov-v1|<election id>|<contest>|<choice>`. Do not describe that profile as a secret ballot.

## Recovery

Stop the host and start it again with the same `VVP_DATA`. The qualification reopens the SQLite board and checks that the Merkle root is unchanged. Publishing freezes the board. The only legal phase walk is draft, registration, opening, casting, closed, tallying, published.

`GET /api/adversary/scenarios` and `POST /api/adversary/run` build a synthetic transcript in memory. They do not open an election directory. The suite is not a formal proof and it does not claim coercion resistance. `GET /api/research/atlas`, `GET /api/research/zeros`, `GET /api/research/formal`, and `POST /api/research/experiments` run the research modules. They do not open an election directory. A request that sets `accessesLiveElection` is refused. The Mathematics lab page displays those responses. A zeta magnitude from that page is the handler's series evaluation. It is not a proof of the Riemann hypothesis. The Miller–Bach sample does not prove GRH. The checkpoint sample is not part of voting and does not make ballots quantum-resistant. `GET /api/elections/:id/inclusion/:hash` looks up a signed acceptance the voter already holds. Before close the hash is not in the public log. After close the response includes the ciphertext payload and an inclusion proof for the board root. The payload does not reveal the choice. `GET /api/research/parameters` reads the public ristretto255 parameters from the reference group module, including the Pedersen H point that module checks at import. It does not make those transcripts ElectionGuard-compatible. `GET /api/research/formal` reads theorem names from `formal/VvpFoundations` and does not run `lake`. `POST /api/research/experiments` with `lean-foundations` runs `~/.elan/bin/lake build` in that directory. A successful build checks the abstract model. It does not show that the TypeScript, Rust, or PostgreSQL code refines the model.

## 2026-12-02 — compose, paper sample, and recovery

Ordinary voting does not need Lean, a GPU, or the research worker.

`packages/host` `npm run test:docker` qualified `docker-compose.yml` as project `vvp-opsqual`. `npm run test:hardened` qualified `docker-compose.hardened.yml` as project `vvp-hardened` on `127.0.0.1:8801` through `8805`. Postgres in that profile uses SCRAM. A missing password and a wrong password failed. The reader role could not create a schema. Stopping the board container, and later the witness container, left the other role containers running. `trustBoundary` stayed `shared-host`. The same kernel and the Docker administrator can read every mount.

The browser bundle is produced with `npm run build --prefix apps/platform`. `packages/host/src/edge-main.ts` can serve that `dist` on loopback and proxy to the public, registrar, cast, and coordinator roles. It must not receive a bearer or a database URL. Docker Desktop on this workstation refused the edge service's bind mounts, so the demonstrated edge was a host process. The hardened image does not contain the bundle.

`docker compose -f docker-compose.research.yml --profile research` starts the optional research process. It has no database URL and it refuses a cast. Leave it stopped for an ordinary election.

The SHANGRLA sample is optional for voting and required by the current host qualification:

```bash
verifier/.venv/bin/pip install -r verifier/rla/requirements.txt
```

The pin is commit `efd329380937f20e9c4bde8abed00abbd873007d`. The library is AGPL-3.0 and is not copied into this repository. `verifier/rla/shangrla_audit.py` reads a JSON sample on stdin. A fixed numpy seed is not a public random draw.

The EIP-712 lab in `packages/host/src/governance-eip712.ts` does not replace the election's ed25519 `vvp-gov-v1` signature. It does not send a transaction.

SQLite recovery is the same `VVP_DATA` directory. Stop the signer, the registrar, and the cast process before copying or deleting an election directory. A copy tallies when `trustees-public.json` still points at `trustees/<n>` inside that copy. Postgres recovery is a schema dump and restore. The qualified dump contained the checkpoint and did not contain `signer.key`. Do not publish the dump, the data directory, or the key files. One-service recovery on the hardened profile is a restart of that container. It is not a full application restart, and it is not survival of a lost disk.

## What this document does not authorize

No ElectionGuard compatibility. No claim that the platform is quantum-resistant. No claim that a property check is a Lean proof. No real funds, no mainnet, and no production signing key.
