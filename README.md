# ZeroBandwidth Verifiable Governance

## Verify the vote

**Verify the vote. Follow the money. Verify the evidence.**

Verifiable Voting Platform is the election demonstration in ZeroBandwidth Verifiable Governance. You create a synthetic contest, register participants, cast a ballot in the browser, publish a tally, and check that the ballot is in the public record.

It is a reference implementation and a local demonstration. **Digital ballots are not software-independent. This system is not for binding government elections.**

The finance application is a separate repository, Verifiable Fiscal Ledger. A proposed public entry point for both lives locally as `Verifiable-Governance` and is not published.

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

The acceptance application is the platform plus the host. Use an empty data directory for a fresh synthetic demonstration. Do not publish an existing data directory.

```bash
cd packages/host && npm install
cd ../../apps/platform && npm install
# terminal 1, from packages/host
VVP_DATA=./data/public-demo VVP_PORT=8787 npx tsx src/main.ts
# terminal 2, from apps/platform
npm run dev
```

Open the Vite URL. The interface encrypts secret ballots before they leave the browser. Credentials stay in `sessionStorage`.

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
| [docs/LICENSING.md](docs/LICENSING.md) | License recommendation. No license has been selected |
| [evidence/acceptance/QUALIFICATION.md](evidence/acceptance/QUALIFICATION.md) | What was qualified, and what was not |

`docs/engineering/` is the implementation chronology. Start with the user guide.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports follow [SECURITY.md](SECURITY.md).

## License

There is no `LICENSE` file. Packages are private or `UNLICENSED`. Do not treat this repository as open source until the owner adds a license.
