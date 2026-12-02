/**
 * Typed browser loader for the Rust `vvp-crypto-wasm` package.
 *
 * Supported operations are the ones the Rust crate exports: profile identity,
 * Pedersen H, hash-to-scalar, bit encryption, disjunctive bit proofs, and the
 * exactly-one sum proof. A missing export throws. This module does not call
 * the TypeScript prover.
 */
import wasmUrl from '../../../crates/vvp-crypto-wasm/pkg/web/vvp_crypto_wasm_bg.wasm?url';
import init, {
  encrypt_hex,
  hash_to_scalar_hex,
  pedersen_h_hex,
  profile,
  prove_bit_hex,
  prove_sum_equal_hex,
  verify_bit_hex,
  verify_sum_equal_hex,
} from '../../../crates/vvp-crypto-wasm/pkg/web/vvp_crypto_wasm.js';

export const PROFILE = 'vvp-ristretto-1';
export const GENERATOR_HEX = 'e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76';
export const PEDERSEN_H_HEX = 'b66dc28b63ecfbb83fa33aad8148a54f17757fce571ad6b8df258d3cfa2a777a';
/** Frozen `hash_to_scalar("ballot-bit", [G, H])` from the cross-language fixture. */
export const HASH_BALLOT_BIT_GH = '052958b36f57fbe3f907403307abc9726590b56e9fca809df62f9f1900fa2133';

export interface WasmBitCiphertext {
  a: string;
  b: string;
  t0g: string;
  t0h: string;
  t1g: string;
  t1h: string;
  c0: string;
  c1: string;
  s0: string;
  s1: string;
  /** Encryption scalar after reduction modulo the group order. */
  randomness: bigint;
}

export interface WasmEngineReport {
  engine: 'rust-wasm';
  profile: string;
  pedersenH: string;
  hashBallotBitGH: string;
  exports: string[];
}

let booted: Promise<WasmEngineReport> | null = null;

function requireRandomBytes(size: number): Uint8Array {
  if (typeof globalThis.crypto?.getRandomValues !== 'function') {
    throw new Error('crypto.getRandomValues is missing; the Rust/WASM path refuses a fallback');
  }
  const bytes = new Uint8Array(size);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

function bytesToHex(bytes: Uint8Array): string {
  return [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex: string): Uint8Array {
  if (!/^(?:[0-9a-fA-F]{2})+$/.test(hex)) throw new Error('canonical hex required');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

async function boot(): Promise<WasmEngineReport> {
  requireRandomBytes(1);
  const response = await fetch(wasmUrl);
  if (!response.ok) throw new Error(`Rust/WASM module fetch failed (${response.status})`);
  const bytes = new Uint8Array(await response.arrayBuffer());
  if (bytes.length < 4 || bytes[0] !== 0 || bytes[1] !== 0x61 || bytes[2] !== 0x73 || bytes[3] !== 0x6d) {
    throw new Error('Rust/WASM payload is not a WebAssembly module');
  }
  const compiled = await WebAssembly.compile(bytes);
  const exports = WebAssembly.Module.exports(compiled).map((item) => item.name);
  if (!exports.includes('profile') || !exports.includes('hash_to_scalar_hex') || !exports.includes('prove_bit_hex') || !exports.includes('prove_sum_equal_hex')) {
    throw new Error('Rust/WASM module is missing required exports');
  }
  await init({ module_or_path: bytes });
  const gotProfile = profile();
  const gotH = pedersen_h_hex();
  const points = new Uint8Array(64);
  points.set(hexToBytes(GENERATOR_HEX), 0);
  points.set(hexToBytes(PEDERSEN_H_HEX), 32);
  const hash = hash_to_scalar_hex('ballot-bit', points);
  if (gotProfile !== PROFILE || gotH !== PEDERSEN_H_HEX || hash !== HASH_BALLOT_BIT_GH) {
    throw new Error('Rust/WASM output disagrees with the frozen vvp-ristretto-1 fixture');
  }
  let malformedRejected = false;
  try { hash_to_scalar_hex('ballot-bit', points.slice(0, 31)); } catch { malformedRejected = true; }
  if (!malformedRejected) throw new Error('Rust/WASM accepted a malformed point buffer');
  return { engine: 'rust-wasm', profile: gotProfile, pedersenH: gotH, hashBallotBitGH: hash, exports };
}

export function loadWasmEngine(): Promise<WasmEngineReport> {
  if (!booted) {
    booted = boot().catch((err) => {
      booted = null;
      throw err;
    });
  }
  return booted;
}

/** Encrypt one ballot bit and prove it in Rust/WASM. Randomness comes from `crypto.getRandomValues`. */
export async function encryptBit(publicKeyHex: string, message: 0 | 1): Promise<WasmBitCiphertext> {
  await loadWasmEngine();
  if (message !== 0 && message !== 1) throw new Error('ballot bit must be 0 or 1');
  if (!/^[0-9a-fA-F]{64}$/.test(publicKeyHex)) throw new Error('public key must be 32 bytes of hex');
  const wide = bytesToHex(requireRandomBytes(64));
  const encrypted = encrypt_hex(publicKeyHex, BigInt(message), wide);
  const parts = encrypted.split(',');
  if (parts.length !== 2 || parts.some((part) => !/^[0-9a-fA-F]{64}$/.test(part))) {
    throw new Error('Rust/WASM returned a non-canonical ciphertext');
  }
  const [a, b] = parts;
  const proof = prove_bit_hex(
    publicKeyHex,
    a!,
    b!,
    message,
    wide,
    bytesToHex(requireRandomBytes(64)),
    bytesToHex(requireRandomBytes(64)),
    bytesToHex(requireRandomBytes(64)),
  ).split(',');
  if (proof.length !== 8 || proof.some((part) => !/^[0-9a-fA-F]{64}$/.test(part))) {
    throw new Error('Rust/WASM returned a non-canonical bit proof');
  }
  const [t0g, t0h, t1g, t1h, c0, c1, s0, s1] = proof;
  const accepted = verify_bit_hex(publicKeyHex, a!, b!, t0g!, t0h!, t1g!, t1h!, c0!, c1!, s0!, s1!);
  if (accepted !== true) throw new Error('Rust/WASM rejected its own bit proof');
  const randomness = BigInt(`0x${wide}`);
  return { a: a!, b: b!, t0g: t0g!, t0h: t0h!, t1g: t1g!, t1h: t1h!, c0: c0!, c1: c1!, s0: s0!, s1: s1!, randomness };
}

/** Prove that the ciphertexts sum to `limit`. Randomness for the proof comes from `crypto.getRandomValues`. */
export async function proveSumEqualWasm(
  publicKeyHex: string,
  ciphertexts: { a: string; b: string }[],
  randomnessHex: string,
  limit: number,
): Promise<{ tg: string; th: string; c: string; s: string }> {
  await loadWasmEngine();
  if (!Number.isInteger(limit) || limit < 0 || limit > 0xffff_ffff) throw new Error('selection limit is out of range');
  if (ciphertexts.length === 0) throw new Error('at least one ciphertext is required');
  if (!/^[0-9a-fA-F]{64}$/.test(publicKeyHex)) throw new Error('public key must be 32 bytes of hex');
  if (!/^[0-9a-fA-F]{64}$/.test(randomnessHex)) throw new Error('sum randomness must be 32 bytes of hex');
  for (const ciphertext of ciphertexts) {
    if (!/^[0-9a-fA-F]{64}$/.test(ciphertext.a) || !/^[0-9a-fA-F]{64}$/.test(ciphertext.b)) {
      throw new Error('ciphertext must be 32-byte hex points');
    }
  }
  const packed = ciphertexts.map((ciphertext) => `${ciphertext.a},${ciphertext.b}`).join(',');
  const proof = prove_sum_equal_hex(publicKeyHex, packed, randomnessHex, limit, bytesToHex(requireRandomBytes(64)));
  const parts = proof.split(',');
  if (parts.length !== 4 || parts.some((part) => !/^[0-9a-fA-F]{64}$/.test(part))) {
    throw new Error('Rust/WASM returned a non-canonical sum proof');
  }
  if (verify_sum_equal_hex(publicKeyHex, packed, proof, limit) !== true) {
    throw new Error('Rust/WASM rejected its own sum proof');
  }
  const [tg, th, c, s] = parts;
  return { tg: tg!, th: th!, c: c!, s: s! };
}
