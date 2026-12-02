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
      'Miller–Bach deterministic primality is conditional on the extended Riemann hypothesis (Bach 1990: under ERH a composite m has a Miller or Solovay–Strassen witness at most 2 ln^2 m) and was measured slower than unconditional tests. It is not a speedup. Unconditional deterministic Miller–Rabin for odd n < 2^64 uses Sinclair\'s fixed bases and does not assume GRH.',
    status: 'cited',
    limitation:
      'Miller–Bach is not implemented. The donor mapping to Bach 1990 stayed provisional because the paper text was not read. The 2^64 witness theorem is cited, not re-derived.',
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
