// Experimental hybrid signatures for a public checkpoint root.
//
// ML-DSA-65 is FIPS 204, via @noble/post-quantum. Ed25519 is the existing
// board signature algorithm. Verification accepts a bundle only when both
// signatures verify. This module is not imported by the election host.
// A checkpoint signature does not make ballot encryption or the
// zero-knowledge proofs quantum-resistant.

import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

const PREFIX = 'vvp-pq-checkpoint-v1';

function random32() {
  if (typeof globalThis.crypto?.getRandomValues !== 'function') {
    throw new Error('crypto.getRandomValues is missing');
  }
  const bytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

function bytesToHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex) {
  if (!/^(?:[0-9a-f]{2})+$/.test(hex)) throw new Error('hex required');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function flipHex(hex) {
  const last = hex.slice(-1);
  const replacement = last === '0' ? '1' : '0';
  return `${hex.slice(0, -1)}${replacement}`;
}

export function checkpointMessage(rootHex) {
  if (!/^[0-9a-f]{64}$/.test(rootHex)) throw new Error('checkpoint root must be 32-byte hex');
  return new TextEncoder().encode(`${PREFIX}|${rootHex}`);
}

export function hybridSign(rootHex, edSecret, mlSeed) {
  const message = checkpointMessage(rootHex);
  const ml = ml_dsa65.keygen(mlSeed);
  return {
    alg: 'hybrid-ed25519-ml-dsa-65',
    rootHex,
    ed25519: {
      publicKey: bytesToHex(ed25519.getPublicKey(edSecret)),
      signature: bytesToHex(ed25519.sign(message, edSecret)),
    },
    mlDsa65: {
      publicKey: bytesToHex(ml.publicKey),
      signature: bytesToHex(ml_dsa65.sign(message, ml.secretKey)),
    },
  };
}

/** Both algorithms must verify. A missing or relabeled algorithm is rejected. */
export function hybridVerify(bundle) {
  if (!bundle || bundle.alg !== 'hybrid-ed25519-ml-dsa-65') return false;
  if (!bundle.ed25519 || !bundle.mlDsa65) return false;
  let message;
  try {
    message = checkpointMessage(bundle.rootHex);
  } catch {
    return false;
  }
  try {
    const edOk = ed25519.verify(
      hexToBytes(bundle.ed25519.signature),
      message,
      hexToBytes(bundle.ed25519.publicKey),
    );
    const pqOk = ml_dsa65.verify(
      hexToBytes(bundle.mlDsa65.signature),
      message,
      hexToBytes(bundle.mlDsa65.publicKey),
    );
    return edOk === true && pqOk === true;
  } catch {
    return false;
  }
}

export function measureCheckpoint() {
  const rootHex = bytesToHex(random32());
  const edSecret = random32();
  const mlSeed = random32();
  const started = performance.now();
  const bundle = hybridSign(rootHex, edSecret, mlSeed);
  const signMs = performance.now() - started;
  const verifyStarted = performance.now();
  const valid = hybridVerify(bundle);
  const verifyMs = performance.now() - verifyStarted;
  const stripped = { ...bundle, mlDsa65: undefined };
  const edOnly = { alg: 'ed25519', rootHex, ed25519: bundle.ed25519 };
  const badEd = {
    ...bundle,
    ed25519: { ...bundle.ed25519, signature: flipHex(bundle.ed25519.signature) },
  };
  const badPq = {
    ...bundle,
    mlDsa65: { ...bundle.mlDsa65, signature: flipHex(bundle.mlDsa65.signature) },
  };
  const downgradeRejected = !hybridVerify(stripped) && !hybridVerify(edOnly) && !hybridVerify(badEd) && !hybridVerify(badPq);
  return {
    pass: valid && downgradeRejected,
    standard: 'FIPS 204 ML-DSA-65',
    publicKeyBytes: bundle.mlDsa65.publicKey.length / 2,
    signatureBytes: bundle.mlDsa65.signature.length / 2,
    ed25519PublicKeyBytes: bundle.ed25519.publicKey.length / 2,
    ed25519SignatureBytes: bundle.ed25519.signature.length / 2,
    signMs,
    verifyMs,
    downgradeRejected,
    activatedInVoting: false,
    ballotEncryptionUnchanged: true,
    quantumResistantBallots: false,
  };
}
