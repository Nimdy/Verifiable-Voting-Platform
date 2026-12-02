/**
 * Execute the wasm-bindgen Node build of vvp-crypto and compare it with the
 * TypeScript reference. This script does not reimplement the hash. A thrown
 * error is a failure; there is no TypeScript fallback that still prints success.
 *
 * Run after `wasm-bindgen --target nodejs` has written pkg/node.
 */
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { addCiphertexts, encrypt } from '../../../reference/src/elgamal.ts';
import { mod, N, pointFromHex, pointToHex } from '../../../reference/src/group.ts';
import { verifyBit, verifySumEqual } from '../../../reference/src/proofs.ts';

const require = createRequire(import.meta.url);
const pkg = fileURLToPath(new URL('../pkg/node/vvp_crypto_wasm.js', import.meta.url));
const wasm = require(pkg) as {
  profile: () => string;
  pedersen_h_hex: () => string;
  hash_to_scalar_hex: (label: string, points: Uint8Array) => string;
  encrypt_hex: (pk: string, message: bigint, randomnessHex: string) => string;
  prove_bit_hex: (
    pk: string, a: string, b: string, message: number,
    randomnessHex: string, fakeC: string, fakeS: string, t: string,
  ) => string;
  verify_bit_hex: (
    pk: string, a: string, b: string,
    t0g: string, t0h: string, t1g: string, t1h: string,
    c0: string, c1: string, s0: string, s1: string,
  ) => boolean;
  prove_sum_equal_hex: (
    h: string, ciphertexts: string, randomnessHex: string, limit: number, tHex: string,
  ) => string;
  verify_sum_equal_hex: (h: string, ciphertexts: string, proofHex: string, limit: number) => boolean;
  __wasm: WebAssembly.Exports;
};

const fixture = JSON.parse(readFileSync(
  fileURLToPath(new URL('../../vvp-crypto/tests/fixtures/hash-to-scalar.json', import.meta.url)),
  'utf8',
)) as { g: string; h: string; hashBallotBitGH: string; hashProbeG: string; hashDecryptionGH: string };

function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) throw new Error('odd hex');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  return [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function randHex(n: number): string {
  if (typeof globalThis.crypto?.getRandomValues !== 'function') {
    throw new Error('crypto.getRandomValues is missing; refusing a Math.random fallback');
  }
  const bytes = new Uint8Array(n);
  globalThis.crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

function check(name: string, ok: boolean): void {
  if (!ok) throw new Error(name);
  console.log(`ok ${name}`);
}

function throws(name: string, fn: () => void): void {
  let threw = false;
  try { fn(); } catch { threw = true; }
  check(`${name} throws`, threw);
}

const wasmBytes = readFileSync(fileURLToPath(new URL('../pkg/node/vvp_crypto_wasm_bg.wasm', import.meta.url)));
check('wasm magic', wasmBytes[0] === 0x00 && wasmBytes[1] === 0x61 && wasmBytes[2] === 0x73 && wasmBytes[3] === 0x6d);
const exportNames = Object.keys(wasm.__wasm);
check('export profile', exportNames.includes('profile'));
check('export hash_to_scalar_hex', exportNames.includes('hash_to_scalar_hex'));
check('export prove_sum_equal_hex', exportNames.includes('prove_sum_equal_hex'));

check('profile', wasm.profile() === 'vvp-ristretto-1');
check('pedersen H', wasm.pedersen_h_hex() === fixture.h);

const gh = new Uint8Array(64);
gh.set(hexToBytes(fixture.g), 0);
gh.set(hexToBytes(fixture.h), 32);
check('hash ballot-bit G||H', wasm.hash_to_scalar_hex('ballot-bit', gh) === fixture.hashBallotBitGH);
check('hash probe G', wasm.hash_to_scalar_hex('probe', gh.slice(0, 32)) === fixture.hashProbeG);
check('hash decryption G||H', wasm.hash_to_scalar_hex('decryption', gh) === fixture.hashDecryptionGH);
throws('31-byte point buffer', () => wasm.hash_to_scalar_hex('ballot-bit', gh.slice(0, 31)));
throws('non-canonical point', () => wasm.hash_to_scalar_hex('probe', new Uint8Array(32).fill(0xff)));

const wide = randHex(64);
const reduced = mod(BigInt(`0x${wide}`), N);
const tsCt = encrypt(pointFromHex(fixture.g), 1n, reduced);
const [aHex, bHex] = wasm.encrypt_hex(fixture.g, 1n, wide).split(',');
check('encrypt matches TypeScript', aHex === pointToHex(tsCt.a) && bHex === pointToHex(tsCt.b));

const proofHex = wasm.prove_bit_hex(fixture.g, aHex!, bHex!, 1, wide, randHex(64), randHex(64), randHex(64));
const [t0g, t0h, t1g, t1h, c0, c1, s0, s1] = proofHex.split(',');
check('wasm verify accepts its proof', wasm.verify_bit_hex(fixture.g, aHex!, bHex!, t0g!, t0h!, t1g!, t1h!, c0!, c1!, s0!, s1!) === true);
const tsOk = verifyBit(pointFromHex(fixture.g), { a: pointFromHex(aHex!), b: pointFromHex(bHex!) }, {
  T0g: pointFromHex(t0g!), T0h: pointFromHex(t0h!), T1g: pointFromHex(t1g!), T1h: pointFromHex(t1h!),
  c0: BigInt(`0x${c0}`), c1: BigInt(`0x${c1}`), s0: BigInt(`0x${s0}`), s1: BigInt(`0x${s1}`),
});
check('TypeScript accepts wasm bit proof', tsOk);

const tampered = s0!.endsWith('00') ? `${s0!.slice(0, -2)}01` : `${s0!.slice(0, -2)}00`;
let rejected = false;
try {
  rejected = wasm.verify_bit_hex(fixture.g, aHex!, bHex!, t0g!, t0h!, t1g!, t1h!, c0!, c1!, tampered, s1!) === false;
} catch {
  rejected = true;
}
check('tampered proof rejected', rejected);
throws('message 2', () => wasm.prove_bit_hex(fixture.g, aHex!, bHex!, 2, wide, randHex(64), randHex(64), randHex(64)));
throws('short randomness', () => wasm.encrypt_hex(fixture.g, 1n, 'aa'));

const w0 = randHex(64);
const w1 = randHex(64);
const r0 = mod(BigInt(`0x${w0}`), N);
const r1 = mod(BigInt(`0x${w1}`), N);
const ct0 = wasm.encrypt_hex(fixture.g, 1n, w0);
const ct1 = wasm.encrypt_hex(fixture.g, 0n, w1);
const packed = `${ct0},${ct1}`;
const sumR = mod(r0 + r1, N).toString(16).padStart(64, '0');
const sumProof = wasm.prove_sum_equal_hex(fixture.g, packed, sumR, 1, randHex(64));
check('wasm sum proof verifies', wasm.verify_sum_equal_hex(fixture.g, packed, sumProof, 1) === true);
check('wasm sum proof rejects limit 2', wasm.verify_sum_equal_hex(fixture.g, packed, sumProof, 2) === false);
const [a0, b0] = ct0.split(',');
const [a1, b1] = ct1.split(',');
const [tg, th, sumC, sumS] = sumProof.split(',');
const tsAgg = addCiphertexts([
  { a: pointFromHex(a0!), b: pointFromHex(b0!) },
  { a: pointFromHex(a1!), b: pointFromHex(b1!) },
]);
check('TypeScript accepts wasm sum proof', verifySumEqual(pointFromHex(fixture.g), tsAgg, {
  Tg: pointFromHex(tg!),
  Th: pointFromHex(th!),
  c: BigInt(`0x${sumC}`),
  s: BigInt(`0x${sumS}`),
}, 1));
const both = `${wasm.encrypt_hex(fixture.g, 1n, w0)},${wasm.encrypt_hex(fixture.g, 1n, w1)}`;
const forged = wasm.prove_sum_equal_hex(fixture.g, both, sumR, 1, randHex(64));
check('two selected bits do not verify as one', wasm.verify_sum_equal_hex(fixture.g, both, forged, 1) === false);
throws('empty ciphertext list', () => wasm.prove_sum_equal_hex(fixture.g, '', sumR, 1, randHex(64)));
throws('wide randomness rejected for the sum', () => wasm.prove_sum_equal_hex(fixture.g, packed, randHex(64), 1, randHex(64)));

console.log('node wasm qualification passed');
