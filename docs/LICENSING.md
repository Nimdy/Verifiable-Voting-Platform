# Licensing recommendation

No license is selected. There is no `LICENSE` file. npm packages are private. Rust crates are `UNLICENSED`.

The same recommendation as the fiscal ledger applies: **Apache-2.0** if the owner wants a patent grant and change notices, **MIT** if the owner wants the short grant. Use one license for both applications if they are presented as one ecosystem.

Add a `NOTICE` that:

- The system is not for binding government elections.
- Digital-only profiles are not software-independent.
- In-house cryptographic review is not an external audit.
- `refinesImplementation` is false.

Direct dependencies include React (MIT), Vite (MIT), `@noble/curves` and `@noble/hashes` (MIT), and TypeScript (Apache-2.0). Re-read every `node_modules` manifest and the Rust `Cargo.toml` files before publication. Do not vendor a toolchain cache.

The fiscal recommendation, including public-data limits, is `docs/LICENSING.md` in Verifiable Fiscal Ledger.
