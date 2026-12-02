// Durable RFC 6962 bulletin board. Payloads are opaque bytes. The Merkle
// construction matches reference/src/bulletin.ts (CVE-2012-2459 hardening).

import { sha256 } from '@noble/hashes/sha256';
import { concatBytes, bytesToHex } from '@noble/hashes/utils';
import { DatabaseSync } from 'node:sqlite';
import { ed25519 } from '@noble/curves/ed25519';

export const MERKLE_LEAF_PREFIX = 0x00;
export const MERKLE_NODE_PREFIX = 0x01;
const LEAF = new Uint8Array([MERKLE_LEAF_PREFIX]);
const NODE = new Uint8Array([MERKLE_NODE_PREFIX]);

export function merkleHash(items: Uint8Array[]): Uint8Array {
  const n = items.length;
  if (n === 0) return sha256(new Uint8Array());
  if (n === 1) return sha256(concatBytes(LEAF, items[0]!));
  let k = 1;
  while (k * 2 < n) k *= 2;
  return sha256(concatBytes(NODE, merkleHash(items.slice(0, k)), merkleHash(items.slice(k))));
}

export interface ProofStep { side: 'L' | 'R'; hash: string }

/** Audit path for leaf `index` in an RFC 6962 tree with the same split as merkleHash. */
export function inclusionProof(items: Uint8Array[], index: number): ProofStep[] {
  if (index < 0 || index >= items.length) throw new Error('inclusion index out of range');
  const steps: ProofStep[] = [];
  collect(items, index, steps);
  return steps;
}

function collect(slice: Uint8Array[], idx: number, steps: ProofStep[]): void {
  const n = slice.length;
  if (n === 1) return;
  let k = 1;
  while (k * 2 < n) k *= 2;
  if (idx < k) {
    collect(slice.slice(0, k), idx, steps);
    steps.push({ side: 'R', hash: bytesToHex(merkleHash(slice.slice(k))) });
  } else {
    collect(slice.slice(k), idx - k, steps);
    steps.push({ side: 'L', hash: bytesToHex(merkleHash(slice.slice(0, k))) });
  }
}

export function verifyInclusion(leaf: Uint8Array, index: number, steps: ProofStep[], rootHex: string, size: number): boolean {
  if (index < 0 || index >= size) return false;
  let hash = sha256(concatBytes(LEAF, leaf));
  for (const step of steps) {
    const sib = hexToBytes(step.hash);
    hash = step.side === 'R'
      ? sha256(concatBytes(NODE, hash, sib))
      : sha256(concatBytes(NODE, sib, hash));
  }
  return bytesToHex(hash) === rootHex;
}

function hexToBytes(hex: string): Uint8Array {
  if (!/^[0-9a-f]+$/i.test(hex) || hex.length % 2) throw new Error('bad hex');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export interface SignedRoot {
  seq: number;
  root: string;
  sigHex: string;
  signerPubHex: string;
}

/** A signer outside this process. The host stores the public key and asks for signatures. */
export interface ExternalSigner {
  signerPubHex: string;
  sign(message: Uint8Array): Uint8Array;
}

function isExternal(value: Uint8Array | ExternalSigner): value is ExternalSigner {
  return typeof (value as ExternalSigner).sign === 'function';
}

export class DurableBoard {
  readonly db: DatabaseSync;
  private signerSecret: Uint8Array | null;
  private external: ExternalSigner | null;
  readonly signerPub: Uint8Array;

  constructor(path: string, signer?: Uint8Array | ExternalSigner) {
    this.db = new DatabaseSync(path, { timeout: 5000 });
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS entries (seq INTEGER PRIMARY KEY, payload BLOB NOT NULL);
      CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS spoiled (ballot_id TEXT PRIMARY KEY);
    `);
    if (signer && isExternal(signer)) {
      if (this.meta('signer_secret')) throw new Error('board file still contains a signing secret');
      const pubHex = signer.signerPubHex.toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(pubHex)) throw new Error('bad signer public key');
      const existing = this.meta('signer_pub');
      if (existing && existing !== pubHex) throw new Error('board signer does not match the signer process');
      this.external = signer;
      this.signerSecret = null;
      this.signerPub = hexToBytes(pubHex);
      this.setMeta('signer_pub', pubHex);
    } else {
      if (signer) {
        this.signerSecret = signer;
        this.external = null;
        this.signerPub = ed25519.getPublicKey(this.signerSecret);
        this.setMeta('signer_secret', bytesToHex(this.signerSecret));
        this.setMeta('signer_pub', bytesToHex(this.signerPub));
      } else {
        const existing = this.meta('signer_secret');
        if (existing) {
          this.signerSecret = hexToBytes(existing);
          this.external = null;
          this.signerPub = ed25519.getPublicKey(this.signerSecret);
          this.setMeta('signer_secret', bytesToHex(this.signerSecret));
          this.setMeta('signer_pub', bytesToHex(this.signerPub));
        } else if (this.meta('signer_pub')) {
          this.external = null;
          this.signerSecret = null;
          this.signerPub = hexToBytes(this.meta('signer_pub')!);
        } else {
          this.signerSecret = ed25519.utils.randomPrivateKey();
          this.external = null;
          this.signerPub = ed25519.getPublicKey(this.signerSecret);
          this.setMeta('signer_secret', bytesToHex(this.signerSecret));
          this.setMeta('signer_pub', bytesToHex(this.signerPub));
        }
      }
    }
    if (!this.meta('frozen')) this.setMeta('frozen', '0');
  }

  private signature(message: Uint8Array): Uint8Array {
    if (this.external) return this.external.sign(message);
    if (!this.signerSecret) throw new Error('this process cannot sign');
    return ed25519.sign(message, this.signerSecret);
  }

  private meta(k: string): string | undefined {
    const row = this.db.prepare('SELECT v FROM meta WHERE k = ?').get(k) as { v: string } | undefined;
    return row?.v;
  }

  setMeta(k: string, v: string): void {
    this.db.prepare('INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v').run(k, v);
  }

  getMeta(k: string): string | undefined {
    return this.meta(k);
  }

  get frozen(): boolean {
    return this.meta('frozen') === '1';
  }

  freeze(): void {
    this.setMeta('frozen', '1');
  }

  payloads(): Uint8Array[] {
    const rows = this.db.prepare('SELECT payload FROM entries ORDER BY seq').all() as { payload: Uint8Array }[];
    return rows.map((r) => (r.payload instanceof Uint8Array ? r.payload : new Uint8Array(r.payload)));
  }

  size(): number {
    const row = this.db.prepare('SELECT COUNT(*) AS n FROM entries').get() as { n: number };
    return Number(row.n);
  }

  root(): string {
    return bytesToHex(merkleHash(this.payloads()));
  }

  append(payload: Uint8Array): { seq: number; root: string; proof: ProofStep[] } {
    if (this.frozen) throw new Error('board is frozen');
    this.db.exec('BEGIN');
    try {
      const seq = this.size();
      this.db.prepare('INSERT INTO entries (seq, payload) VALUES (?, ?)').run(seq, payload);
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
    const items = this.payloads();
    const proof = inclusionProof(items, items.length - 1);
    const root = bytesToHex(merkleHash(items));
    if (!verifyInclusion(payload, items.length - 1, proof, root, items.length)) {
      throw new Error('inclusion proof failed closed');
    }
    return { seq: items.length - 1, root, proof };
  }

  signRoot(anchoredAt: string): SignedRoot {
    const root = this.root();
    const msg = new TextEncoder().encode(`vvp-board-root-v1|${this.size()}|${root}|${anchoredAt}`);
    const sig = this.signature(msg);
    return { seq: this.size(), root, sigHex: bytesToHex(sig), signerPubHex: bytesToHex(this.signerPub) };
  }

  static verifySignedRoot(signed: SignedRoot, anchoredAt: string): boolean {
    const msg = new TextEncoder().encode(`vvp-board-root-v1|${signed.seq}|${signed.root}|${anchoredAt}`);
    return ed25519.verify(hexToBytes(signed.sigHex), msg, hexToBytes(signed.signerPubHex));
  }

  spoil(ballotId: string): void {
    this.db.prepare('INSERT OR IGNORE INTO spoiled (ballot_id) VALUES (?)').run(ballotId);
  }

  isSpoiled(ballotId: string): boolean {
    const row = this.db.prepare('SELECT 1 AS x FROM spoiled WHERE ballot_id = ?').get(ballotId) as { x: number } | undefined;
    return !!row;
  }

  close(): void {
    this.db.close();
  }

  private tableExists(name: string): boolean {
    const row = this.db.prepare(`SELECT 1 AS x FROM sqlite_master WHERE type = 'table' AND name = ?`).get(name) as { x: number } | undefined;
    return !!row;
  }

  stagedCount(): number {
    if (!this.tableExists('staged')) return 0;
    const row = this.db.prepare('SELECT COUNT(*) AS n FROM staged').get() as { n: number };
    return Number(row.n);
  }

  /** The signature stored with the staged row. It does not reveal the plaintext. */
  acceptance(hash: string): { hash: string; sigHex: string; signerPubHex: string } | null {
    if (!/^[0-9a-f]{64}$/.test(hash) || !this.tableExists('staged')) return null;
    const row = this.db.prepare('SELECT hash, sig_hex AS sigHex, signer_pub AS signerPubHex FROM staged WHERE hash = ?').get(hash) as
      { hash: string; sigHex: string; signerPubHex: string } | undefined;
    return row ?? null;
  }

  /**
   * Signed promise that a ballot hash will be in the public log.
   * The signature is written in the same transaction as the nullifier.
   * The acceptance does not reveal the plaintext.
   */
  accept(nullifier: string, sortKey: string, payload: Uint8Array): { hash: string; sigHex: string; signerPubHex: string } {
    if (this.frozen) throw new Error('board is frozen');
    if (!/^[0-9a-f]{64}$/.test(nullifier)) throw new Error('nullifier must be 32-byte hex');
    const hash = bytesToHex(sha256(payload));
    const msg = new TextEncoder().encode(`vvp-accept-v1|${hash}`);
    const sigHex = bytesToHex(this.signature(msg));
    const signerPubHex = bytesToHex(this.signerPub);
    this.db.exec('BEGIN');
    try {
      this.db.exec(`
        CREATE TABLE IF NOT EXISTS nullifiers (id TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS staged (
          hash TEXT PRIMARY KEY,
          sort_key TEXT NOT NULL,
          payload BLOB NOT NULL,
          sig_hex TEXT NOT NULL,
          signer_pub TEXT NOT NULL
        );
      `);
      this.db.prepare('INSERT INTO nullifiers (id) VALUES (?)').run(nullifier);
      this.db.prepare('INSERT INTO staged (hash, sort_key, payload, sig_hex, signer_pub) VALUES (?, ?, ?, ?, ?)').run(
        hash, sortKey, payload, sigHex, signerPubHex,
      );
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err instanceof Error && /UNIQUE/i.test(err.message) ? new Error('duplicate nullifier') : err;
    }
    return { hash, sigHex, signerPubHex };
  }

  static verifyAcceptance(hash: string, sigHex: string, signerPubHex: string): boolean {
    const msg = new TextEncoder().encode(`vvp-accept-v1|${hash}`);
    return ed25519.verify(hexToBytes(sigHex), msg, hexToBytes(signerPubHex));
  }

  /** Publish staged ballots in sort-key order. Arrival order is not the public order. */
  publishStaged(): number {
    if (this.frozen) throw new Error('board is frozen');
    if (this.size() !== 0) throw new Error('public log already has entries');
    if (!this.tableExists('staged')) return 0;
    const rows = this.db.prepare('SELECT payload FROM staged ORDER BY sort_key, hash').all() as { payload: Uint8Array }[];
    for (const row of rows) {
      const payload = row.payload instanceof Uint8Array ? row.payload : new Uint8Array(row.payload);
      this.append(payload);
    }
    return rows.length;
  }
}

/** Two signed roots that disagree at the same size are a conflicting history. */
export function conflictingHistory(a: SignedRoot, b: SignedRoot): boolean {
  return a.seq === b.seq && a.root !== b.root;
}

function largestPowerOfTwoLessThan(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/**
 * RFC 6962 §2.1.2 consistency proof between a prefix of `m` leaves and the
 * full list. Generation follows SUBPROOF in that section. It does not prove
 * SHA-256 collision resistance.
 */
export function consistencyProof(items: Uint8Array[], m: number): string[] {
  const n = items.length;
  if (!Number.isInteger(m) || m < 1 || m > n) throw new Error('consistency size out of range');
  if (m === n) return [];
  return subproof(items, m, true).map((h) => bytesToHex(h));
}

function subproof(slice: Uint8Array[], m: number, b: boolean): Uint8Array[] {
  const n = slice.length;
  if (m === n) return b ? [] : [merkleHash(slice)];
  const k = largestPowerOfTwoLessThan(n);
  if (m <= k) return [...subproof(slice.slice(0, k), m, b), merkleHash(slice.slice(k))];
  return [...subproof(slice.slice(k), m - k, false), merkleHash(slice.slice(0, k))];
}

/**
 * RFC 6962 consistency check. `oldRoot` is the root of the first `oldSize`
 * leaves. A proof that rebuilds a different new root is a conflicting history
 * or a truncation, within the collision resistance of SHA-256.
 */
/**
 * Check an RFC 6962 §2.1.2 consistency proof.
 *
 * The walk is the one in RFC 9162 §2.1.4.2, which is the published checker
 * for proofs produced by RFC 6962 §2.1.2. A passing check means the new root
 * commits to a list that starts with the old list, within SHA-256 collision
 * resistance. It is not a proof that SHA-256 is collision resistant.
 */
export function verifyConsistency(oldSize: number, newSize: number, oldRoot: string, newRoot: string, proof: string[]): boolean {
  if (!Number.isInteger(oldSize) || !Number.isInteger(newSize) || oldSize < 1 || newSize < oldSize) return false;
  if (!/^[0-9a-f]{64}$/.test(oldRoot) || !/^[0-9a-f]{64}$/.test(newRoot)) return false;
  if (oldSize === newSize) return proof.length === 0 && oldRoot === newRoot;
  if (proof.length === 0) return false;
  const nodes = [...proof];
  for (const node of nodes) if (!/^[0-9a-f]{64}$/.test(node)) return false;
  // When the old tree is a complete binary tree, the old root is itself the first proof node.
  if ((oldSize & (oldSize - 1)) === 0) nodes.unshift(oldRoot);
  let fn = oldSize - 1;
  let sn = newSize - 1;
  while ((fn & 1) === 1) {
    fn >>= 1;
    sn >>= 1;
  }
  let fr = nodes[0]!;
  let sr = nodes[0]!;
  for (const node of nodes.slice(1)) {
    if (sn === 0) return false;
    if ((fn & 1) === 1 || fn === sn) {
      fr = bytesToHex(sha256(concatBytes(NODE, hexToBytes(node), hexToBytes(fr))));
      sr = bytesToHex(sha256(concatBytes(NODE, hexToBytes(node), hexToBytes(sr))));
      while ((fn & 1) === 0 && fn !== 0) {
        fn >>= 1;
        sn >>= 1;
      }
    } else {
      sr = bytesToHex(sha256(concatBytes(NODE, hexToBytes(sr), hexToBytes(node))));
    }
    fn >>= 1;
    sn >>= 1;
  }
  return sn === 0 && fr === oldRoot && sr === newRoot;
}

export interface WitnessedRoot {
  seq: number;
  root: string;
  sigHex: string;
  witnessPubHex: string;
}

/** A second key signs the same checkpoint. The witness is not the board operator. */
export function signWitness(root: SignedRoot, anchoredAt: string, witnessSecret: Uint8Array): WitnessedRoot {
  const pub = ed25519.getPublicKey(witnessSecret);
  const witnessPubHex = bytesToHex(pub);
  if (witnessPubHex === root.signerPubHex) throw new Error('witness key must differ from the board signing key');
  const msg = new TextEncoder().encode(`vvp-witness-root-v1|${root.seq}|${root.root}|${anchoredAt}`);
  return { seq: root.seq, root: root.root, sigHex: bytesToHex(ed25519.sign(msg, witnessSecret)), witnessPubHex };
}

export function verifyWitness(witnessed: WitnessedRoot, anchoredAt: string): boolean {
  const msg = new TextEncoder().encode(`vvp-witness-root-v1|${witnessed.seq}|${witnessed.root}|${anchoredAt}`);
  return ed25519.verify(hexToBytes(witnessed.sigHex), msg, hexToBytes(witnessed.witnessPubHex));
}

/**
 * A signed acceptance whose hash is missing from the published leaves is
 * public evidence of omission. The acceptance does not reveal the plaintext.
 */
export function acceptedButOmitted(hash: string, sigHex: string, signerPubHex: string, leaves: Uint8Array[]): boolean {
  if (!DurableBoard.verifyAcceptance(hash, sigHex, signerPubHex)) return false;
  return !leaves.some((leaf) => bytesToHex(sha256(leaf)) === hash);
}

export interface WitnessRecord {
  anchoredAt: string;
  checkpoint: SignedRoot;
  witness: WitnessedRoot;
}

/**
 * Compare a leaf list with a checkpoint that a witness already signed.
 * A shorter list is truncation. A different root at the witnessed size is a
 * conflicting history. A longer list must extend that prefix. An inclusion
 * proof is not this check and does not show that the list is complete.
 */
export function verifyWitnessRecord(payloads: Uint8Array[], record: WitnessRecord): { ok: boolean; reason: string } {
  if (!DurableBoard.verifySignedRoot(record.checkpoint, record.anchoredAt)) return { ok: false, reason: 'checkpoint signature rejected' };
  if (!verifyWitness(record.witness, record.anchoredAt)) return { ok: false, reason: 'witness signature rejected' };
  if (record.witness.seq !== record.checkpoint.seq || record.witness.root !== record.checkpoint.root) {
    return { ok: false, reason: 'witness does not match the checkpoint' };
  }
  if (record.witness.witnessPubHex === record.checkpoint.signerPubHex) return { ok: false, reason: 'witness key repeats the board key' };
  if (payloads.length < record.checkpoint.seq) return { ok: false, reason: 'truncation against a witnessed checkpoint' };
  const prefix = payloads.slice(0, record.checkpoint.seq);
  const prefixRoot = bytesToHex(merkleHash(prefix));
  if (prefixRoot !== record.checkpoint.root) return { ok: false, reason: 'witnessed prefix was replaced' };
  if (payloads.length === record.checkpoint.seq) return { ok: true, reason: 'witnessed checkpoint matches this history' };
  const proof = consistencyProof(payloads, record.checkpoint.seq);
  const root = bytesToHex(merkleHash(payloads));
  if (!verifyConsistency(record.checkpoint.seq, payloads.length, record.checkpoint.root, root, proof)) {
    return { ok: false, reason: 'consistency with the witnessed checkpoint failed' };
  }
  return { ok: true, reason: 'history extends the witnessed checkpoint' };
}

/** Methods the election host uses. SQLite and the remote Postgres board both provide them. */
export interface BoardStore {
  setMeta(k: string, v: string): void;
  getMeta(k: string): string | undefined;
  readonly frozen: boolean;
  freeze(): void;
  payloads(): Uint8Array[];
  size(): number;
  root(): string;
  append(payload: Uint8Array): { seq: number; root: string; proof: ProofStep[] };
  signRoot(anchoredAt: string): SignedRoot;
  spoil(ballotId: string): void;
  isSpoiled(ballotId: string): boolean;
  close(): void;
  stagedCount(): number;
  acceptance(hash: string): { hash: string; sigHex: string; signerPubHex: string } | null;
  accept(nullifier: string, sortKey: string, payload: Uint8Array): { hash: string; sigHex: string; signerPubHex: string };
  publishStaged(): number;
}
