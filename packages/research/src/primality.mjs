// Unconditional deterministic Miller–Rabin for odd integers n < 2^64.
//
// Witnesses: 2, 325, 9375, 28178, 450775, 9780504, 1795265022.
// Jim Sinclair, 2011-04-20, recorded as holding for at least 2^64 at
// https://miller-rabin.appspot.com/ (SPRP-base search in the
// Pomerance–Selfridge–Wagstaff / Jaeschke lineage). The 2^64 claim rests on
// the Feitsma–Galway enumeration of base-2 strong pseudoprimes; this file
// does not re-run that enumeration. Smaller explicit bounds with prime bases
// are the Pomerance–Selfridge–Wagstaff and Jaeschke results; they are not
// this witness set.
//
// Bases are reduced mod n. A base congruent to 0 is not a compositeness
// proof (Sinclair-site remark) and the other bases are still tested.
// This is not Miller–Bach. The conditional test lives in miller-bach.mjs.
// A comment in this file is not a timing result.

const TWO_64 = 1n << 64n;
const TRIAL_LIMIT = 1_000_000n;

export const DETERMINISTIC_BASES = Object.freeze([
  2n,
  325n,
  9375n,
  28178n,
  450775n,
  9780504n,
  1795265022n,
]);

export const DETERMINISTIC_BELOW = TWO_64;

// Fixed bases for the Curve25519 field prime. Twelve rounds are a
// probabilistic check only: the n < 2^64 witness theorem does not apply.
const RISTRETTO_FIELD_BASES = Object.freeze([
  2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n,
]);

function asInteger(n) {
  if (typeof n === 'bigint') return n;
  if (typeof n === 'number' && Number.isSafeInteger(n)) return BigInt(n);
  throw new TypeError('n must be a safe integer or a bigint');
}

function modPow(base, exp, mod) {
  let result = 1n;
  let b = base % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    e >>= 1n;
    if (e > 0n) b = (b * b) % mod;
  }
  return result;
}

export function strongProbablePrime(n, bases) {
  let d = n - 1n;
  let s = 0;
  while ((d & 1n) === 0n) {
    d >>= 1n;
    s += 1;
  }
  for (const base of bases) {
    const a = base % n;
    if (a === 0n) continue;
    let x = modPow(a, d, n);
    if (x === 1n || x === n - 1n) continue;
    let witnessed = false;
    for (let r = 1; r < s; r += 1) {
      x = (x * x) % n;
      if (x === n - 1n) {
        witnessed = true;
        break;
      }
    }
    if (!witnessed) return false;
  }
  return true;
}

export function isPrime(n) {
  const x = asInteger(n);
  if (x >= TWO_64) {
    throw new RangeError('deterministic Miller–Rabin in this module is only defined for n < 2^64');
  }
  if (x < 2n) return false;
  if (x === 2n) return true;
  if ((x & 1n) === 0n) return false;
  return strongProbablePrime(x, DETERMINISTIC_BASES);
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

export function compareTrial(n) {
  const x = asInteger(n);
  if (x < 0n || x >= TRIAL_LIMIT) {
    throw new RangeError('compareTrial requires 0 <= n < 1000000');
  }
  const trial = trialPrime(x);
  const millerRabin = isPrime(x);
  return {
    n: Number(x),
    trial,
    millerRabin,
    agree: trial === millerRabin,
  };
}

// p = 2^255 - 19 is the Curve25519 field prime under ristretto255.
// The voting group order is the scalar field, not this prime.
export function qualifyRistrettoPrime() {
  const p = (1n << 255n) - 19n;
  const probablePrime = strongProbablePrime(p, RISTRETTO_FIELD_BASES);
  return Object.freeze({
    p: p.toString(),
    method: 'probabilistic-miller-rabin',
    deterministic: false,
    rounds: RISTRETTO_FIELD_BASES.length,
    bases: Object.freeze(RISTRETTO_FIELD_BASES.map((a) => a.toString())),
    probablePrime,
    votingProfileUnchanged: true,
    scalarField: '2^252 + 27742317777372353535851937790883648493',
    note:
      'Probabilistic Miller–Rabin with 12 fixed bases on p = 2^255-19. Not a deterministic proof. ' +
      'This does not change the voting profile. The voting group order is the ristretto255 scalar field ' +
      'N = 2^252 + 27742317777372353535851937790883648493, already fixed by the spec (RFC 9496 / CRYPTO_SPEC §1.1), ' +
      'not this field prime.',
  });
}

/**
 * Frozen sample. Hypothesis, fixed before the run:
 * deterministic Miller–Rabin agrees with trial division on every odd integer
 * from 3 through 19999; isPrime(2^64) throws; the 12-base check of 2^255-19
 * is not a deterministic certificate and does not change the voting profile.
 */
export function runPrimalitySample() {
  const started = Date.now();
  let compared = 0;
  let disagreed = 0;
  for (let n = 3n; n <= 19999n; n += 2n) {
    const row = compareTrial(n);
    compared += 1;
    if (!row.agree) disagreed += 1;
  }
  let boundary = 'did-not-throw';
  try {
    isPrime(1n << 64n);
  } catch (err) {
    boundary = err instanceof RangeError ? 'range-error' : 'other-error';
  }
  const field = qualifyRistrettoPrime();
  const pass = disagreed === 0
    && compared === 9999
    && boundary === 'range-error'
    && field.deterministic === false
    && field.votingProfileUnchanged === true
    && field.method === 'probabilistic-miller-rabin';
  return Object.freeze({
    pass,
    compared,
    disagreed,
    boundary,
    fieldPrimeProbable: field.probablePrime,
    fieldPrimeDeterministic: field.deterministic,
    fieldPrimeMethod: field.method,
    votingProfileUnchanged: field.votingProfileUnchanged,
    elapsedMs: Date.now() - started,
    negativeResult: pass ? '' : 'the primality sample disagreed, the 2^64 boundary did not throw, or the field-prime check was labeled deterministic',
    note: 'Agreement with trial division below 20000 is not a proof of the Sinclair theorem and not a certificate for 2^255-19. The 12-base result is probabilistic. Neither result changes the ristretto voting parameters or the scalar field.',
  });
}
