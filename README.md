# ZeroBandwidth Verifiable Governance

## Verify the vote

**Verify the vote. Follow the money. Verify the evidence.**

Verifiable Voting Platform is the election demonstration in ZeroBandwidth Verifiable Governance. You create a synthetic contest, register participants, cast a ballot in the browser, publish a tally, and check that the ballot is in the public record.

It is a reference implementation and a local demonstration. **Digital ballots are not software-independent. This system is not for binding government elections.**

The finance application is the separate repository Verifiable Fiscal Ledger. The flagship entry point is Verifiable Governance. This voting repository keeps its current name. The local candidate is ahead of the published history and has not been pushed.

![Demonstration: create a synthetic election](evidence/acceptance/screenshots/presentation-1440x900-elections.png)

## What you can try

1. Create a demonstration election.
2. Register participants and issue pickup tokens.
3. Cast a ballot, or spoil one and audit it.
4. Publish the tally.
5. Verify the tally.
6. Check inclusion of a ballot on the bulletin board.

Society, hierarchical, Borda, and polling-place ballots encrypt in the browser with the Rust module. Governance ballots are signed in TypeScript and the choice is public. The host tally is the TypeScript reference. Instant-runoff is not offered here. It remains in the reference mixnet because it publishes anonymized rankings.

## What you cannot take from a successful check

- Software independence. A compromised device can show one choice and record another. Paper plus a risk-limiting audit is the only path this project treats as software-independent, and that path is not operational here.
- A binding government election, remote or in person.
- Independent trustees. The demonstration processes share one machine and one user account. That is a shared-host trust boundary.
- An external cryptographic review. `externalReview` is not done.
- ElectionGuard compatibility. The profile is `vvp-ristretto-1`, not an ElectionGuard finite-field profile.
- A formal proof of this program. The Lean development is an abstract model. `refinesImplementation` is false.
- A Riemann result that improves the encryption. Research samples stay in the mathematics lab, including negative findings.

## Quick start

The playground runs entirely in the browser and does not use the host:

```bash
cd playground
npm install
npm run dev
```

The acceptance application is the platform plus the host. Use a new data directory. The public-demo script refuses `/tmp/vvp-demo`, refuses a port that is already in use, and binds `127.0.0.1` only. The platform dev server proxies `/api` to `127.0.0.1:8787`.

```bash
cd packages/host && npm install
cd ../../apps/platform && npm install
# terminal 1, from the repository root
./scripts/public-demo.sh
# terminal 2, from apps/platform. It proxies to 127.0.0.1:8787 and the role ports.
npm run dev
```

If those ports are already in use, choose a free set and export it for both processes: `VVP_PORT`, `VVP_REGISTRAR_PORT`, `VVP_CAST_PORT`, `VVP_COORDINATOR_PORT`, and `VVP_UI_PORT`. The script refuses an occupied port. It does not attach to an existing supervisor.

Open the Vite URL. The interface encrypts secret ballots before they leave the browser. Credentials stay in `sessionStorage`. Do not publish the directory the script created.

Build the Rust module before expecting society, hierarchical, Borda, or polling-place encryption. A missing module fails closed. See [docs/OPERATOR.md](docs/OPERATOR.md).

## Documentation

| Read this | For |
| --- | --- |
| [docs/README.md](docs/README.md) | Map of the documentation |
| [docs/public/USER_GUIDE.md](docs/public/USER_GUIDE.md) | The demonstration, step by step |
| [docs/SCOPE.md](docs/SCOPE.md) | Supported and forbidden uses |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | What the cryptography does and does not resist |
| [docs/CRYPTO_SPEC.md](docs/CRYPTO_SPEC.md) | The constructions |
| [docs/STATUS.md](docs/STATUS.md) | Historical scoreboard. It is not rewritten when the public pages change |
| [docs/LICENSING.md](docs/LICENSING.md) | Apache-2.0. Copyright 2026 SoloNerds LLC |
| [docs/THIRD_PARTY.md](docs/THIRD_PARTY.md) | Dependency attribution |
| [evidence/acceptance/QUALIFICATION.md](evidence/acceptance/QUALIFICATION.md) | What was qualified, and what was not |

`docs/engineering/` is the implementation chronology. Start with the user guide.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports follow [SECURITY.md](SECURITY.md).

## License

Apache License, Version 2.0. Copyright 2026 SoloNerds LLC. See [LICENSE](LICENSE) and [NOTICE](NOTICE). npm packages stay private. The Rust crates are Apache-2.0 and are not published to a crate registry. This is an open-source research preview for independently verifiable voting, not a certified voting system. See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
