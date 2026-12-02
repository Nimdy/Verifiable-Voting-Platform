/**
 * Verify a Rust-produced bit proof with the TypeScript reference.
 * The vector is tests/fixtures/bit-proof.json. A failure here is a real
 * profile mismatch. Do not edit the vector to make this pass.
 */
import { readFileSync } from 'node:fs';
import { bytesToHex } from '@noble/hashes/utils';
import { hashToScalar, pointFromHex, scalarTo32 } from '../src/group.ts';
import { verifyBit } from '../src/proofs.ts';

const file = new URL('../../crates/vvp-crypto/tests/fixtures/bit-proof.json', import.meta.url);
const v = JSON.parse(readFileSync(file, 'utf8')) as Record<string, string>;
const be = (hex: string) => BigInt('0x' + hex);

const pk = pointFromHex(v.pk);
const ct = { a: pointFromHex(v.a), b: pointFromHex(v.b) };
const proof = {
  T0g: pointFromHex(v.t0g), T0h: pointFromHex(v.t0h),
  T1g: pointFromHex(v.t1g), T1h: pointFromHex(v.t1h),
  c0: be(v.c0), c1: be(v.c1), s0: be(v.s0), s1: be(v.s1),
};
if (!verifyBit(pk, ct, proof)) {
  console.error('TypeScript rejected the Rust bit proof');
  process.exit(1);
}
const c = hashToScalar('ballot-bit', [pk, ct.a, ct.b, proof.T0g, proof.T0h, proof.T1g, proof.T1h]);
if (bytesToHex(scalarTo32(c)) === '00'.repeat(32)) {
  console.error('challenge collapsed');
  process.exit(1);
}
console.log('typescript accepted rust bit proof');
