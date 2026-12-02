// Cited facts only. Nothing here is a proof produced by this repository.

export const atlas = Object.freeze([
  Object.freeze({
    id: 'rh-statement',
    statement:
      'The Riemann hypothesis says that every non-trivial zero of the Riemann zeta function has real part 1/2. The trivial zeros are the negative even integers.',
    status: 'cited',
    limitation: 'Classical statement only. It is not a theorem of this repository.',
  }),
  Object.freeze({
    id: 'rh-not-proved-here',
    statement: 'This repository has not proved the Riemann hypothesis.',
    status: 'cited',
    limitation:
      'Donor Lean export checks ran on a private host and are not rechecked here. No proof artifact is included. A small eta-series sample is not a proof.',
  }),
  Object.freeze({
    id: 'grh-vs-unconditional-primality',
    statement:
      'A local sample of prime-base Miller–Rabin through floor(2 (ln n)^2) agreed with trial division on 200 odd integers from 900001. Two runs were slower than the seven-base test (about 2.35 ms versus 0.14 ms, then about 3.35 ms versus 0.45 ms). It is not a speedup. The bound is the commonly cited Bach 1990 statement under the extended Riemann hypothesis. Unconditional deterministic Miller–Rabin for odd n < 2^64 uses Sinclair\'s fixed bases and does not assume GRH.',
    status: 'computed-here',
    limitation:
      'Bach 1990 was not re-read. Agreement on this sample is not a proof of the bound or of GRH. The ristretto voting parameters were not changed. The 2^64 witness theorem is cited, not re-derived.',
  }),
  Object.freeze({
    id: 'schoenfeld-bound',
    statement:
      'Schoenfeld\'s explicit bound on |psi(x) - x| under the Riemann hypothesis is a named theorem. The donor reported that a Schoenfeld enclosure held on certified blocks to 10^9 and that the enclosure is not a prime count.',
    status: 'not-reverified',
    limitation: 'This package does not re-verify the Schoenfeld bound to 1e9 and does not claim the donor computation was re-run.',
  }),
  Object.freeze({
    id: 'no-novel-cipher',
    statement:
      'Donor P10 disposition dated 2026-12-01: no novel cipher. Public zeta zeros and prime distributions are not secret entropy. A future cipher needs a new hypothesis with a security definition.',
    status: 'cited',
    limitation: 'No cipher is specified or prototyped here. This finding does not change the voting profile.',
  }),
  Object.freeze({
    id: 'hybrid-mldsa-checkpoint',
    statement:
      'One experimental hybrid checkpoint over a random 32-byte root verified under the policy hybrid-ed25519-ml-dsa-65. ML-DSA-65 (FIPS 204, @noble/post-quantum 0.7.0) produced a 1952-byte public key and a 3309-byte signature. The ed25519 half was 64 bytes. An ed25519-only bundle, a missing ML-DSA half, and a flipped last nibble of either signature were rejected.',
    status: 'computed-here',
    limitation:
      'The adapter is not activated in voting. A checkpoint signature does not make exponential ElGamal or the zero-knowledge proofs quantum-resistant. One Node run signed in about 49 ms and verified in about 3.4 ms. Two Chromium runs signed in 28.70 ms and 37.00 ms and verified in 3.90 ms and 3.40 ms. Those times are single observations.',
  }),
  Object.freeze({
    id: 'synthetic-transcript-compression',
    statement:
      'gzip and brotli restored one canonical synthetic transcript of 32 records. The raw encoding was 5987 bytes, gzip was 366 bytes, and brotli was 272 bytes. The browser gzip path also restored 5987 bytes to 366 bytes.',
    status: 'computed-here',
    limitation:
      'This is one deterministic fixture, not a general election-transcript codec. Assurance is unchanged. adaptive-pcm was not used. The byte counts are from Node 22 zlib and the browser CompressionStream on this machine.',
  }),
  Object.freeze({
    id: 'critical-line-samples',
    statement:
      'checkFirstZeros evaluates |zeta(1/2+it)| at the first ten published zero heights with a truncated Dirichlet eta series. The heights are cited constants, not zeros discovered here.',
    status: 'computed-here',
    limitation: 'A small magnitude checks the truncated series. It does not prove that the ordinate is a zero and it does not prove RH.',
  }),
]);

export function atlasById(id) {
  return atlas.find((entry) => entry.id === id) ?? null;
}
