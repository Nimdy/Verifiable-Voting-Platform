import { createHash } from 'node:crypto';

// Executable property checks, not proofs.
// Merkle rule matches RFC 6962 and CRYPTO_SPEC §7 / reference/src/bulletin.ts:
// leaf prefix 0x00, node prefix 0x01, split at the largest power of two
// strictly less than n, empty root = SHA-256(""), no duplicated lone node.

export const PHASES = Object.freeze([
  'draft',
  'registration',
  'opening',
  'casting',
  'closed',
  'tallying',
  'published',
]);

const NEXT = Object.freeze({
  draft: 'registration',
  registration: 'opening',
  opening: 'casting',
  casting: 'closed',
  closed: 'tallying',
  tallying: 'published',
});

const LEAF = Buffer.from([0x00]);
const NODE = Buffer.from([0x01]);

function sha256(bytes) {
  return createHash('sha256').update(bytes).digest();
}

function asBuffer(leaf) {
  if (Buffer.isBuffer(leaf)) return leaf;
  if (leaf instanceof Uint8Array) return Buffer.from(leaf);
  throw new TypeError('leaf must be bytes');
}

function splitK(n) {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

export function mth(items) {
  const leaves = items.map(asBuffer);
  const n = leaves.length;
  if (n === 0) return sha256(Buffer.alloc(0));
  if (n === 1) return sha256(Buffer.concat([LEAF, leaves[0]]));
  const k = splitK(n);
  return sha256(Buffer.concat([NODE, mth(leaves.slice(0, k)), mth(leaves.slice(k))]));
}

export function mthHex(items) {
  return mth(items).toString('hex');
}

export function transit(from, to) {
  if (!Object.prototype.hasOwnProperty.call(NEXT, from) && from !== 'published') {
    return { ok: false, reason: 'unknown phase' };
  }
  if (NEXT[from] !== to) return { ok: false, reason: 'illegal edge' };
  return { ok: true, phase: to };
}

export function checkLifecycle() {
  const failures = [];
  let phase = 'draft';
  for (const next of ['registration', 'opening', 'casting', 'closed', 'tallying', 'published']) {
    const step = transit(phase, next);
    if (!step.ok) failures.push(`legal path broke at ${phase}->${next}`);
    else phase = step.phase;
  }
  if (phase !== 'published') failures.push('legal path did not end at published');
  if (transit('published', 'tallying').ok) failures.push('reverse out of published was accepted');

  for (const from of PHASES) {
    for (const to of PHASES) {
      const legal = NEXT[from] === to;
      const got = transit(from, to).ok;
      if (got !== legal) failures.push(`${from}->${to} ok=${got} expected ${legal}`);
    }
  }
  return { pass: failures.length === 0, failures };
}

export function addNullifier(seen, value) {
  if (!(seen instanceof Set)) throw new TypeError('seen must be a Set');
  if (seen.has(value)) return { detected: true };
  seen.add(value);
  return { detected: false };
}

export function checkNullifierUniqueness() {
  const failures = [];
  const seen = new Set();
  const first = addNullifier(seen, 'nullifier-a');
  const dup = addNullifier(seen, 'nullifier-a');
  const second = addNullifier(seen, 'nullifier-b');
  if (first.detected !== false) failures.push('first insert was flagged');
  if (dup.detected !== true) failures.push('duplicate was not detected');
  if (second.detected !== false) failures.push('distinct nullifier was flagged');
  if (seen.size !== 2) failures.push(`size ${seen.size} after one duplicate`);
  return { pass: failures.length === 0, failures };
}

export function inclusionProof(index, items) {
  const leaves = items.map(asBuffer);
  const n = leaves.length;
  if (!Number.isInteger(index) || index < 0 || index >= n) {
    throw new RangeError('leaf index out of range');
  }
  function prove(i, slice) {
    const len = slice.length;
    if (len === 1) return [];
    const k = splitK(len);
    if (i < k) return [...prove(i, slice.slice(0, k)), mth(slice.slice(k)).toString('hex')];
    return [...prove(i - k, slice.slice(k)), mth(slice.slice(0, k)).toString('hex')];
  }
  return prove(index, leaves);
}

function foldProof(index, treeSize, leafHash, proof) {
  if (treeSize === 1) return proof.length === 0 ? leafHash : null;
  if (proof.length === 0) return null;
  const k = splitK(treeSize);
  const sibling = Buffer.from(proof[proof.length - 1], 'hex');
  if (sibling.length !== 32) return null;
  const rest = proof.slice(0, -1);
  if (index < k) {
    const left = foldProof(index, k, leafHash, rest);
    if (!left) return null;
    return sha256(Buffer.concat([NODE, left, sibling]));
  }
  const right = foldProof(index - k, treeSize - k, leafHash, rest);
  if (!right) return null;
  return sha256(Buffer.concat([NODE, sibling, right]));
}

export function verifyInclusion(index, treeSize, leaf, proof, rootHex) {
  if (!Number.isInteger(index) || !Number.isInteger(treeSize) || index < 0 || index >= treeSize) return false;
  if (!Array.isArray(proof)) return false;
  const folded = foldProof(index, treeSize, mth([asBuffer(leaf)]), proof);
  if (!folded) return false;
  return folded.toString('hex') === rootHex;
}

export function checkMerkleConsistency() {
  const failures = [];
  const empty = mthHex([]);
  const one = mthHex([Buffer.from('a')]);
  const twoLeaves = [Buffer.from('a'), Buffer.from('b')];
  const two = mthHex(twoLeaves);
  if (empty !== 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855') failures.push('empty root');
  if (one !== '022a6979e6dab7aa5ae4c3e5e45f7e977112a7e63593820dbec1ec738a24f93c') failures.push('MTH(["a"])');
  if (two !== 'b137985ff484fb600db93107c77b0365c80d78f5b429ded0fd97361d077999eb') failures.push('MTH(["a","b"])');

  const proofA = inclusionProof(0, [Buffer.from('a')]);
  if (!verifyInclusion(0, 1, Buffer.from('a'), proofA, one)) failures.push('one-leaf inclusion');
  for (let i = 0; i < twoLeaves.length; i += 1) {
    const proof = inclusionProof(i, twoLeaves);
    if (!verifyInclusion(i, 2, twoLeaves[i], proof, two)) failures.push(`two-leaf inclusion ${i}`);
  }

  const five = ['a', 'b', 'c', 'd', 'e'].map((ch) => Buffer.from(ch));
  const fiveRoot = mthHex(five);
  for (let i = 0; i < five.length; i += 1) {
    const proof = inclusionProof(i, five);
    if (!verifyInclusion(i, 5, five[i], proof, fiveRoot)) failures.push(`five-leaf inclusion ${i}`);
  }

  const mutatedOk = verifyInclusion(0, 2, Buffer.from('c'), inclusionProof(0, twoLeaves), two);
  if (mutatedOk) failures.push('mutated leaf was accepted');
  if (verifyInclusion(1, 2, twoLeaves[0], inclusionProof(0, twoLeaves), two)) {
    failures.push('proof for index 0 accepted at index 1');
  }

  return {
    pass: failures.length === 0,
    failures,
    empty,
    one,
    two,
    mutatedRejected: !mutatedOk,
  };
}
