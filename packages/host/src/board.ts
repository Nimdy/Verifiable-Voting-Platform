// Durable RFC 6962 bulletin board. Payloads are opaque bytes. The Merkle
// construction matches reference/src/bulletin.ts (CVE-2012-2459 hardening).

import { sha256 } from '@noble/hashes/sha256';
import { concatBytes, bytesToHex } from '@noble/hashes/utils';
import { DatabaseSync } from 'node:sqlite';
import { ed25519 } from '@noble/curves/ed25519';

const LEAF = new Uint8Array([0x00]);
const NODE = new Uint8Array([0x01]);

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

export class DurableBoard {
  readonly db: DatabaseSync;
  private signerSecret: Uint8Array;
  readonly signerPub: Uint8Array;

  constructor(path: string, signerSecret?: Uint8Array) {
    this.db = new DatabaseSync(path);
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS entries (seq INTEGER PRIMARY KEY, payload BLOB NOT NULL);
      CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS spoiled (ballot_id TEXT PRIMARY KEY);
    `);
    if (signerSecret) {
      this.signerSecret = signerSecret;
    } else {
      const existing = this.meta('signer_secret');
      this.signerSecret = existing ? hexToBytes(existing) : ed25519.utils.randomPrivateKey();
    }
    this.signerPub = ed25519.getPublicKey(this.signerSecret);
    this.setMeta('signer_secret', bytesToHex(this.signerSecret));
    this.setMeta('signer_pub', bytesToHex(this.signerPub));
    if (!this.meta('frozen')) this.setMeta('frozen', '0');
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
    const sig = ed25519.sign(msg, this.signerSecret);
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
}

/** Two signed roots that disagree at the same size are a conflicting history. */
export function conflictingHistory(a: SignedRoot, b: SignedRoot): boolean {
  return a.seq === b.seq && a.root !== b.root;
}
