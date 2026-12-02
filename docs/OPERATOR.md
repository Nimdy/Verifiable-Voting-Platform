# Local installation

This is the path that was actually run on this machine on 2026-12-01. It is a self-host for research and low-stakes association ballots. It is not software-independent, and it is not for binding government elections.

Digital-only verification can succeed while a paper sample disagrees. That is expected. The paper record, when you have one, is the software-independence anchor. This host's BRAVO comparison is illustrative. VotingWorks Arlo was not executed here.

## Requirements that were present

- Node.js 22 (this machine: v22.22.2). The host uses `node:sqlite`.
- npm 10.
- Python 3.12 and `libsodium.so.23` for the independent verifier.
- Rust and the `wasm32-unknown-unknown` target, only if you want `crates/vvp-crypto`. The voting app does not need Rust to cast or tally. It uses the TypeScript reference.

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
npx --prefix reference tsx reference/scripts/check-rust-bit.mts
```

## Run

Use an empty data directory. `board.sqlite` contains the board operator's signing secret. Do not publish that file. `coordinator.key` can request decryption and is not a trustee share. Trustee shares live in each trustee directory, written by that process. A development host on this machine can still read those files because the processes share a kernel. That is not a separate machine. `create` can instead be given `trusteeUrls` and `coordinatorSecretHex` for trustees that are already running. Loopback URLs stay labeled `shared-host`. A `spec` with leaf contests stores one board per leaf under `leaves/`. The parent contest name is not the signature context; the leaf id is. A missing `spec` keeps the single board. `docker compose up` builds the host image and a Postgres service that the host does not use. The image sets `VVP_BIND=0.0.0.0`. Without that variable the process listens on loopback. The browser bundle is not in the image. A manifest `method` of `borda` is one secret strict ranking, counted by homomorphic Borda through the trustee processes. Instant-runoff is not a host method. It remains in the reference mixnet, which publishes the anonymized rankings. Copying an election directory copies `board.sqlite`, `coordinator.key`, and the trustee `share.json` files. Those are secrets. `trustees-public.json` records each trustee directory relative to that election directory, so a copy restarts from the copy. This is a file copy of the current files, not a schema migration.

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

Open `http://127.0.0.1:5174/`. The API is proxied to `http://127.0.0.1:8787`.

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

## What this document does not authorize

No ElectionGuard compatibility. No claim that the platform is quantum-resistant. No claim that a property check is a Lean proof. No real funds, no mainnet, and no production signing key.
