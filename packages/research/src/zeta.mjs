// Truncated Dirichlet eta, then zeta(s) = eta(s) / (1 - 2^(1-s)).
// Ordinates below are cited constants (Odlyzko / standard zero tables), not roots solved here.
// A small |zeta(1/2+it)| is a series check, not a proof that t is a zero and not a proof of RH.
// N = 800 keeps each of the first ten magnitudes below 0.05 (observed max about 1.6e-2).

export const DEFAULT_TERMS = 800;

export const FIRST_ZERO_ORDINATES = Object.freeze([
  14.134725141734693,
  21.022039638771555,
  25.010857580145689,
  30.424876125859513,
  32.935061587739190,
  37.586178158825671,
  40.918719012147495,
  43.327073280914999,
  48.005150881167160,
  49.773832477672302,
]);

export const NON_ZERO_HEIGHT = 10;

function powNegS(sigma, t, n) {
  const ln = Math.log(n);
  const mag = Math.exp(-sigma * ln);
  const ang = -t * ln;
  return { re: mag * Math.cos(ang), im: mag * Math.sin(ang) };
}

export function eta(sigma, t, terms = DEFAULT_TERMS) {
  if (!Number.isInteger(terms) || terms < 1) {
    throw new RangeError('terms must be a positive integer');
  }
  let re = 0;
  let im = 0;
  for (let n = 1; n <= terms; n += 1) {
    const term = powNegS(sigma, t, n);
    const sign = (n & 1) === 1 ? 1 : -1;
    re += sign * term.re;
    im += sign * term.im;
  }
  return { re, im };
}

function twoToOneMinusS(sigma, t) {
  const mag = Math.exp((1 - sigma) * Math.LN2);
  const ang = -t * Math.LN2;
  return { re: mag * Math.cos(ang), im: mag * Math.sin(ang) };
}

export function zeta(sigma, t, terms = DEFAULT_TERMS) {
  const e = eta(sigma, t, terms);
  const pow = twoToOneMinusS(sigma, t);
  const dr = 1 - pow.re;
  const di = -pow.im;
  const den = dr * dr + di * di;
  return {
    re: (e.re * dr + e.im * di) / den,
    im: (e.im * dr - e.re * di) / den,
  };
}

export function zetaOnCriticalLine(t, terms = DEFAULT_TERMS) {
  return zeta(0.5, t, terms);
}

export function magnitude(z) {
  return Math.hypot(z.re, z.im);
}

export function checkFirstZeros(terms = DEFAULT_TERMS) {
  return FIRST_ZERO_ORDINATES.map((t) => {
    const z = zetaOnCriticalLine(t, terms);
    return { t, re: z.re, im: z.im, magnitude: magnitude(z) };
  });
}
