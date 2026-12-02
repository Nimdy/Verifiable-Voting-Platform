# @vvp/research

Standalone mathematics and property-check lab for the Verifiable Voting Platform repo. It is not an election package, not a cipher, and not a proof assistant.

## Run the tests

From this directory, after `npm install`, with Node's built-in test runner (no network during the test run):

```bash
npm test
```

That runs `node --test test/*.test.mjs`.

## What is actually checked

- **Primality.** Unconditional deterministic Miller–Rabin for odd integers `n < 2^64`, using Jim Sinclair's seven bases (`2, 325, 9375, 28178, 450775, 9780504, 1795265022`), cited as holding for at least `2^64`. This repo cross-checks that routine against trial division only for `n < 1_000_000`. It does not re-run the Feitsma–Galway pseudoprime enumeration, so the `2^64` theorem is used, not re-proved.
- **Field prime.** `qualifyRistrettoPrime()` runs probabilistic Miller–Rabin (12 fixed bases) on the Curve25519 prime `p = 2^255-19`. That is not a deterministic proof. It does not change the voting profile. The voting group order is the ristretto255 scalar field `N = 2^252 + 27742317777372353535851937790883648493`, already fixed by the spec.
- **Zeta samples.** Dirichlet eta truncated at 800 terms, converted by `zeta = eta / (1 - 2^(1-s))`, evaluated at ten cited zero ordinates and at `t = 10`. A small magnitude is a series check, not a certificate that the ordinate is a zero.
- **Experiments.** Canonical SHA-256 of key-sorted JSON, immutable pass/fail records, and a held-out numeric comparison that requires a hypothesis string. Specs with `accessesLiveElection: true` or `usesSeedForSecrets: true` are refused. A seed is a fixture label only. This refusal is a lab control, not an election control.
- **Properties.** Executable checks of a seven-phase lifecycle, nullifier duplicate detection, and RFC 6962 Merkle inclusion (leaf `0x00`, node `0x01`, split at the largest power of two strictly less than `n`). These are tests, not proofs.

## Honest limitations

- This package has not proved the Riemann hypothesis. Donor Lean exports are not rechecked here. The separate `formal/VvpFoundations` project checks an abstract model and does not refine this package.
- The Schoenfeld bound is named and **not** re-verified to `10^9`.
- `miller-bach.mjs` runs prime bases through `floor(2 (ln n)^2)` on 200 odd integers from 900001. Both recorded runs agreed with trial division and were slower than the seven-base test. Bach 1990 was not re-read. The sample does not prove GRH and does not change the voting profile.
- There is no novel cipher. Public zeta zeros and prime distributions are not secret entropy. A future cipher would need a new hypothesis with a security definition. This package does not invent one.
- `checkpoint-pq.mjs` measures one hybrid ed25519 + ML-DSA-65 signature over a public root. It is not imported by the election host and it is not activated in voting. The measurement does not make ballot encryption quantum-resistant.
- `compression.mjs` checks gzip and brotli exact restoration of one synthetic transcript. It is not a general election codec. `adaptive-pcm` is an audio codec. It is not ported and must not be applied to election transcripts.
- No age encryption, no GPU/DGX deploy, and no hosted-AI client.

## Provenance

Reimplemented from public mathematics (Miller–Rabin witness tables, the Dirichlet eta series, RFC 6962, and the ristretto255 / Curve25519 primes fixed by the voting spec).

These donor paths were read for facts only. No file was copied from that tree, and no Studio source is redistributed:

- `zerobandwidth-studio/docs/riemann/research/P10-disposition-2026-12-01.md`
- `zerobandwidth-studio/docs/riemann/research/P00-lean-export-checks-2026-12-01.md`
- `zerobandwidth-studio/docs/riemann/research/P08-T02-bach-hypothesis-2026-12-01.md`
- `zerobandwidth-studio/docs/riemann/11-profile-adaptive-pcm-v1.md`
- `zerobandwidth-studio/docs/riemann/04-security-and-encryption.md`
- `zerobandwidth-studio/docs/riemann/13-closure-and-handoff.md`
- `zerobandwidth-studio/docs/COMPLETION_MATRIX.md` (Riemann closure notes)

The capability matrix for those donor pieces is `docs/engineering/DONOR_MATRIX.md`.
