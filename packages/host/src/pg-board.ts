// PostgreSQL bulletin board. The signer secret stays in this process.
// It is not written into the database. Trust authentication on a disposable
// local server is not a production setting.

import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex } from '@noble/hashes/utils';
import { ed25519 } from '@noble/curves/ed25519';
import type { Client } from 'pg';
import {
  acceptedButOmitted,
  consistencyProof,
  inclusionProof,
  merkleHash,
  signWitness,
  verifyConsistency,
  verifyInclusion,
  verifyWitness,
  type ProofStep,
  type SignedRoot,
  type WitnessedRoot,
} from './board.ts';

function ident(schema: string): string {
  if (!/^[a-z][a-z0-9_]*$/.test(schema)) throw new Error('schema name is not a safe identifier');
  return schema;
}

export class PgBoard {
  private ready = false;

  constructor(
    private readonly db: Client,
    private readonly signerSecret: Uint8Array,
    private readonly schema: string = 'public',
  ) {}

  get signerPub(): Uint8Array {
    return ed25519.getPublicKey(this.signerSecret);
  }

  private q(name: string): string {
    return `${ident(this.schema)}.${name}`;
  }

  async open(): Promise<void> {
    const schema = ident(this.schema);
    await this.db.query(`CREATE SCHEMA IF NOT EXISTS ${schema}`);
    await this.db.query(`
      CREATE TABLE IF NOT EXISTS ${this.q('entries')} (
        seq INTEGER PRIMARY KEY,
        payload BYTEA NOT NULL
      );
      CREATE TABLE IF NOT EXISTS ${this.q('nullifiers')} (
        id TEXT PRIMARY KEY
      );
      CREATE TABLE IF NOT EXISTS ${this.q('staged')} (
        hash TEXT PRIMARY KEY,
        sort_key TEXT NOT NULL,
        payload BYTEA NOT NULL,
        sig_hex TEXT NOT NULL,
        signer_pub TEXT NOT NULL
      );
    `);
    this.ready = true;
  }

  /** Insert the nullifier, the staged ballot, and its signature in one transaction. */
  async accept(nullifier: string, sortKey: string, payload: Uint8Array): Promise<{ hash: string; sigHex: string; signerPubHex: string }> {
    if (!this.ready) throw new Error('board is not open');
    if (!/^[0-9a-f]{64}$/.test(nullifier)) throw new Error('nullifier must be 32-byte hex');
    const hash = bytesToHex(sha256(payload));
    const msg = new TextEncoder().encode(`vvp-accept-v1|${hash}`);
    const sigHex = bytesToHex(ed25519.sign(msg, this.signerSecret));
    const signerPubHex = bytesToHex(this.signerPub);
    try {
      await this.db.query('BEGIN');
      await this.db.query(`INSERT INTO ${this.q('nullifiers')} (id) VALUES ($1)`, [nullifier]);
      await this.db.query(
        `INSERT INTO ${this.q('staged')} (hash, sort_key, payload, sig_hex, signer_pub) VALUES ($1, $2, $3, $4, $5)`,
        [hash, sortKey, Buffer.from(payload), sigHex, signerPubHex],
      );
      await this.db.query('COMMIT');
    } catch (err) {
      try { await this.db.query('ROLLBACK'); } catch { /* the connection may already be dead */ }
      const code = err && typeof err === 'object' && 'code' in err ? String((err as { code: unknown }).code) : '';
      if (code === '23505') throw new Error('duplicate nullifier');
      throw err;
    }
    return { hash, sigHex, signerPubHex };
  }

  async publishStaged(): Promise<number> {
    if ((await this.size()) !== 0) throw new Error('public log already has entries');
    const rows = await this.db.query(`SELECT payload FROM ${this.q('staged')} ORDER BY sort_key, hash`);
    for (const row of rows.rows) {
      await this.append(new Uint8Array(row.payload as Buffer));
    }
    return rows.rows.length;
  }

  async append(payload: Uint8Array): Promise<{ seq: number; root: string; proof: ProofStep[] }> {
    await this.db.query('BEGIN');
    try {
      const seq = await this.size();
      await this.db.query(`INSERT INTO ${this.q('entries')} (seq, payload) VALUES ($1, $2)`, [seq, Buffer.from(payload)]);
      await this.db.query('COMMIT');
    } catch (err) {
      try { await this.db.query('ROLLBACK'); } catch { /* already closed */ }
      throw err;
    }
    const items = await this.payloads();
    const proof = inclusionProof(items, items.length - 1);
    const root = bytesToHex(merkleHash(items));
    if (!verifyInclusion(payload, items.length - 1, proof, root, items.length)) throw new Error('inclusion proof failed closed');
    return { seq: items.length - 1, root, proof };
  }

  async payloads(): Promise<Uint8Array[]> {
    const rows = await this.db.query(`SELECT payload FROM ${this.q('entries')} ORDER BY seq`);
    return rows.rows.map((row) => new Uint8Array(row.payload as Buffer));
  }

  async size(): Promise<number> {
    const row = await this.db.query(`SELECT COUNT(*)::int AS n FROM ${this.q('entries')}`);
    return Number(row.rows[0].n);
  }

  async root(): Promise<string> {
    return bytesToHex(merkleHash(await this.payloads()));
  }

  async signRoot(anchoredAt: string): Promise<SignedRoot> {
    const root = await this.root();
    const seq = await this.size();
    const msg = new TextEncoder().encode(`vvp-board-root-v1|${seq}|${root}|${anchoredAt}`);
    return { seq, root, sigHex: bytesToHex(ed25519.sign(msg, this.signerSecret)), signerPubHex: bytesToHex(this.signerPub) };
  }

  /** Every byte the database holds, for the secret-scan test. */
  async dump(): Promise<string> {
    const entries = await this.db.query(`SELECT seq, encode(payload, 'hex') AS payload FROM ${this.q('entries')} ORDER BY seq`);
    const staged = await this.db.query(`SELECT hash, sort_key, encode(payload, 'hex') AS payload FROM ${this.q('staged')} ORDER BY hash`);
    const nullifiers = await this.db.query(`SELECT id FROM ${this.q('nullifiers')} ORDER BY id`);
    return JSON.stringify({ entries: entries.rows, staged: staged.rows, nullifiers: nullifiers.rows });
  }
}

export interface OfflineBoard {
  payloadsHex: string[];
  anchoredAt: string;
  checkpoint: SignedRoot;
  witness: WitnessedRoot;
  prefixSize: number;
  prefixRoot: string;
  consistency: string[];
}

/** Check a board export with no database connection. */
export function verifyOffline(board: OfflineBoard): { ok: boolean; reason: string } {
  const payloads = board.payloadsHex.map((hex) => {
    if (!/^[0-9a-f]*$/.test(hex) || hex.length % 2 !== 0) return null;
    return Uint8Array.from(hex.match(/../g)!.map((byte) => parseInt(byte, 16)));
  });
  if (payloads.some((item) => item === null)) return { ok: false, reason: 'payload hex is malformed' };
  const leaves = payloads as Uint8Array[];
  const root = bytesToHex(merkleHash(leaves));
  if (root !== board.checkpoint.root || leaves.length !== board.checkpoint.seq) return { ok: false, reason: 'checkpoint does not match the exported leaves' };
  const anchored = new TextEncoder().encode(`vvp-board-root-v1|${board.checkpoint.seq}|${board.checkpoint.root}|${board.anchoredAt}`);
  if (!ed25519.verify(
    Uint8Array.from(board.checkpoint.sigHex.match(/../g)!.map((byte) => parseInt(byte, 16))),
    anchored,
    Uint8Array.from(board.checkpoint.signerPubHex.match(/../g)!.map((byte) => parseInt(byte, 16))),
  )) return { ok: false, reason: 'checkpoint signature rejected' };
  if (board.witness.witnessPubHex === board.checkpoint.signerPubHex) return { ok: false, reason: 'witness key repeats the board key' };
  if (!verifyWitness(board.witness, board.anchoredAt)) return { ok: false, reason: 'witness signature rejected' };
  if (board.prefixSize < 1 || board.prefixSize > leaves.length) return { ok: false, reason: 'prefix size is out of range' };
  const prefixRoot = bytesToHex(merkleHash(leaves.slice(0, board.prefixSize)));
  if (prefixRoot !== board.prefixRoot) return { ok: false, reason: 'prefix root does not match the exported prefix' };
  if (!verifyConsistency(board.prefixSize, leaves.length, board.prefixRoot, root, board.consistency)) {
    return { ok: false, reason: 'consistency proof rejected' };
  }
  for (let i = 0; i < leaves.length; i += 1) {
    if (!verifyInclusion(leaves[i]!, i, inclusionProof(leaves, i), root, leaves.length)) return { ok: false, reason: `inclusion failed at ${i}` };
  }
  return { ok: true, reason: 'export matches the checkpoint, the witness, and the prefix' };
}

export { acceptedButOmitted, consistencyProof, signWitness };
