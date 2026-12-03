# Contributing

This repository is a public research preview under the Apache License, Version 2.0. Copyright 2026 SoloNerds LLC. The NOTICE is attribution and does not prohibit a field of use. npm packages stay private. The Rust crates are Apache-2.0 and are not published to a crate registry.

Pull requests are welcome at [Nimdy/Verifiable-Voting-Platform](https://github.com/Nimdy/Verifiable-Voting-Platform). Do not send a change that weakens a documented limit or that includes a secret.

Useful work is a precise bug report, a failing test, or a sentence on the public pages that is easier to understand without weakening a limit.

## Leave these in place

- `softwareIndependent` false for this digital demonstration.
- The prohibition on binding government elections.
- The shared-host trust boundary.
- Negative research findings.
- `docs/STATUS.md` as a historical scoreboard.
- Instant-runoff out of the host. The unused `Elections.tsx` workspace is obsolete. Do not mount it to make the navigation look complete.

## Secrets

Do not commit election data directories, trustee shares, bearer tokens, or WASM built from a private key. The browser module under `crates/vvp-crypto-wasm/pkg/` is a build product. Follow the operator guide rather than pasting keys into an issue.
