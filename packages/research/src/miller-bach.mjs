// GRH-conditional primality check using the commonly cited Bach bound.
//
// Statement used, and not re-proved here: if the extended Riemann hypothesis
// holds, then every odd composite n has a Miller–Rabin witness at most
// 2 (ln n)^2. Eric Bach, "Explicit bounds for primality testing and related
// problems", Mathematics of Computation 55 (1990), is the usual citation.
// That paper was not re-read for this run. Agreement with trial division on
// a finite sample does not prove the theorem and does not prove GRH.
//
// The ristretto255 scalar field and the Curve25519 field prime are not
// inputs. This cannot retune the voting profile.

import { compareHeldOut, runExperiment } from './experiments.mjs';
import { isPrime, strongProbablePrime } from './primality.mjs';

const PRIMES_THROUGH_400 = sieve(400);

function sieve(limit) {
  const mark = new Uint8Array(limit + 1);
  const primes = [];
  for (let i = 2; i <= limit; i += 1) {
    if (mark[i]) continue;
    primes.push(BigInt(i));
    for (let j = i * i; j <= limit; j += i) mark[j] = 1;
  }
  return primes;
}

function trialPrime(n) {
  if (n < 2n) return false;
  if (n === 2n) return true;
  if ((n & 1n) === 0n) return false;
  for (let d = 3n; d * d <= n; d += 2n) {
    if (n % d === 0n) return false;
  }
  return true;
}

/** Prime bases from 2 through floor(2 (ln n)^2), capped by the frozen budget. */
export function millerBachPrime(n, maxBound) {
  if (n < 3n || (n & 1n) === 0n) throw new RangeError('millerBachPrime expects an odd integer >= 3');
  const ln = Math.log(Number(n));
  const bound = Math.floor(2 * ln * ln);
  if (bound > maxBound) throw new RangeError(`bound ${bound} exceeds the frozen budget ${maxBound}`);
  const bases = PRIMES_THROUGH_400.filter((prime) => prime <= BigInt(bound) && prime < n);
  if (bases.length === 0) throw new RangeError('bound produced no bases');
  return strongProbablePrime(n, bases);
}

export const MILLER_BACH_SPEC = Object.freeze({
  hypothesis: 'On the frozen odd sample, prime-base Miller–Rabin through floor(2*(ln n)^2) agrees with trial division. The check is GRH-conditional, does not prove GRH, and does not change the ristretto voting parameters.',
  baseline: 'seven-base unconditional Miller–Rabin for n < 2^64 (Sinclair witnesses, not re-proved)',
  oracle: 'trial division for odd n in the sample',
  metric: 'agreement count and total milliseconds',
  dataPolicy: 'synthetic integers only; no election data, no secrets',
  resourceBudget: { lo: 900001, hi: 900401, step: 2, maxNumbers: 200, maxBound: 400 },
  stoppingRule: 'stop at 200 numbers, or immediately if a bound exceeds 400 or a value disagrees with trial division',
  accessesLiveElection: false,
  usesSeedForSecrets: false,
  seed: 'miller-bach-sample-900001-900401',
  provenance: 'Bach 1990 was not re-read. The bound 2*(ln n)^2 is the commonly cited statement, not a transcription of the paper.',
});

function sample(spec) {
  const { lo, hi, step, maxNumbers } = spec.resourceBudget;
  const values = [];
  for (let n = lo; n < hi && values.length < maxNumbers; n += step) values.push(BigInt(n));
  return values;
}

export function runMillerBachExperiment() {
  return runExperiment(MILLER_BACH_SPEC, (spec) => {
    const values = sample(spec);
    let disagreements = 0;
    let firstDisagreement = null;
    const t0 = performance.now();
    for (const n of values) {
      const oracle = trialPrime(n);
      const candidate = millerBachPrime(n, spec.resourceBudget.maxBound);
      if (oracle !== candidate) {
        disagreements += 1;
        firstDisagreement ??= Number(n);
        break;
      }
    }
    const candidateMs = performance.now() - t0;
    const t1 = performance.now();
    for (const n of values) isPrime(n);
    const baselineMs = performance.now() - t1;
    const timing = compareHeldOut({
      hypothesis: spec.hypothesis,
      metric: 'milliseconds on the frozen sample',
      baseline: baselineMs,
      candidate: candidateMs,
      lowerIsBetter: true,
    });
    return {
      pass: disagreements === 0,
      negativeResult: disagreements === 0 ? '' : `disagreed with trial division at ${firstDisagreement}`,
      count: values.length,
      disagreements,
      firstDisagreement,
      baselineMs,
      candidateMs,
      performance: timing,
      votingProfileUnchanged: true,
      provesGrh: false,
      paperReread: false,
    };
  });
}
