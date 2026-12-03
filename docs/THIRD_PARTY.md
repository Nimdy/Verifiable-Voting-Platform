# Third-party attribution

Direct dependencies and the licenses declared by those projects. Transitive packages stay under their own notices when a build vendors them. `node_modules` is not committed.

| Component | License |
| --- | --- |
| `@noble/curves`, `@noble/hashes` | MIT |
| `react`, `react-dom`, Vite, Tailwind CSS, Vitest 4.1.12, `tsx`, TypeScript types | MIT |
| `typescript` | Apache-2.0 |
| `pg` | MIT |
| `zod` 4.6.7 | MIT |
| `curve25519-dalek` 4.1.3 | BSD-3-Clause |
| `sha2` 0.10, `serde`, `serde_json`, `hex` | MIT OR Apache-2.0 |

The first-party crates `vvp-crypto` and `vvp-crypto-wasm` are `UNLICENSED` until the owner applies `release/pending-apache-2.0/`.

The platform page requests Source Sans 3 and Source Serif 4 from Google Fonts at runtime. Those font files are not copied into this repository. Adobe publishes both families under the SIL Open Font License.

The Python verifier dependencies are declared in `verifier/`. They are not imported into the election profile. `pysodium` 0.7.19 is BSD and is installed into a local virtualenv. `verifier/rla/requirements.txt` names SHANGRLA, which is AGPL-3.0. That tool is not vendored and is not part of the election profile.
