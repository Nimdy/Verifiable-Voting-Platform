// Dirichlet eta on the critical line. This is a numerical check of published
// zero heights. It is not a proof of the Riemann hypothesis and it is not
// entropy for any key.

export interface Complex { re: number; im: number }

function cdiv(a: Complex, b: Complex): Complex {
  const d = b.re * b.re + b.im * b.im;
  return { re: (a.re * b.re + a.im * b.im) / d, im: (a.im * b.re - a.re * b.im) / d };
}
function cmul(a: Complex, b: Complex): Complex {
  return { re: a.re * b.re - a.im * b.im, im: a.re * b.im + a.im * b.re };
}
function cabs(a: Complex): number {
  return Math.hypot(a.re, a.im);
}

/** n^{-s} for s = 1/2 + it. */
function term(n: number, t: number): Complex {
  const ln = Math.log(n);
  const mag = Math.exp(-0.5 * ln);
  const ang = -t * ln;
  return { re: mag * Math.cos(ang), im: mag * Math.sin(ang) };
}

export function zetaHalf(t: number, terms = 400): Complex {
  let eta: Complex = { re: 0, im: 0 };
  for (let n = 1; n <= terms; n++) {
    const v = term(n, t);
    const sign = n % 2 === 1 ? 1 : -1;
    eta = { re: eta.re + sign * v.re, im: eta.im + sign * v.im };
  }
  // zeta = eta / (1 - 2^{1-s}); s = 1/2+it, 1-s = 1/2-it
  const two = { re: Math.pow(2, 0.5) * Math.cos(-t * Math.LN2), im: Math.pow(2, 0.5) * Math.sin(-t * Math.LN2) };
  const denom = { re: 1 - two.re, im: -two.im };
  return cdiv(eta, denom);
}

export const CITED_ZEROS = [
  14.134725141734693, 21.022039638771555, 25.010857580145689, 30.424876125859513, 32.93506158773919,
];

export function zeroMagnitudes(terms = 400): { t: number; magnitude: number }[] {
  return CITED_ZEROS.map((t) => ({ t, magnitude: cabs(zetaHalf(t, terms)) }));
}

void cmul;
