// X25519 + HKDF-SHA256 + ChaCha20-Poly1305. Share confidentiality between trustees.
// This is a standard composition, domain-separated by vvp-share-seal-v1. It is not a new cipher.

import { x25519 } from '@noble/curves/ed25519';
import { chacha20poly1305 } from '@noble/ciphers/chacha';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { concatBytes, randomBytes, utf8ToBytes } from '@noble/hashes/utils';

const LABEL = utf8ToBytes('vvp-share-seal-v1');

export function boxKeypair(): { secret: Uint8Array; pub: Uint8Array } {
  const secret = randomBytes(32);
  return { secret, pub: x25519.getPublicKey(secret) };
}

export function sealTo(recipientPub: Uint8Array, plaintext: Uint8Array): Uint8Array {
  const eph = randomBytes(32);
  const ephPub = x25519.getPublicKey(eph);
  const shared = x25519.getSharedSecret(eph, recipientPub);
  const key = hkdf(sha256, shared, ephPub, LABEL, 32);
  const nonce = randomBytes(12);
  const ct = chacha20poly1305(key, nonce).encrypt(plaintext);
  return concatBytes(ephPub, nonce, ct);
}

export function openSeal(recipientSecret: Uint8Array, boxed: Uint8Array): Uint8Array {
  if (boxed.length < 32 + 12 + 16) throw new Error('sealed share is truncated');
  const ephPub = boxed.slice(0, 32);
  const nonce = boxed.slice(32, 44);
  const ct = boxed.slice(44);
  const shared = x25519.getSharedSecret(recipientSecret, ephPub);
  const key = hkdf(sha256, shared, ephPub, LABEL, 32);
  return chacha20poly1305(key, nonce).decrypt(ct);
}
