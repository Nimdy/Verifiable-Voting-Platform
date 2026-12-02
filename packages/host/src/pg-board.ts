// PostgreSQL bulletin board. This class does not hold a signing secret.
// A caller that can sign passes signatures in, or supplies a signer callback
// that lives outside the database. Trust authentication on a disposable local
// server is not a production setting. Database access is not signing authority.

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
  verifyWitnessRecord,
  type ProofStep,
  type SignedRoot,
  type WitnessedRoot,
  type WitnessRecord,
} from './board.ts';

type Querier = Pick<Client, 'query'>;

export interface PgSigner {
  readonly signerPubHex: string;
  sign(message: Uint8Array): Uint8Array | Promise<Uint8Array>;
}

function ident(schema: string): string {
  if (!/^[a-z][a-z0-9_]*$/.test(schema)) throw new Error('schema name is not a safe identifier');
  if (schema.startsWith('pg_')) throw new Error('schema name is reserved');
  return schema;
}

function hexToBytes(hex: string): Uint8Array {
  if (!/^[0-9a-f]+$/i.test(hex) || hex.length % 2) throw new Error('bad hex');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function pgCode(err: unknown): string {
  return err && typeof err === 'object' && 'code' in err ? String((err as { code: unknown }).code) : '';
}

export class PgBoard {
  private ready = false;

  constructor(
    private readonly db: Querier,
    private readonly schema: string = 'public',
    private readonly signer: PgSigner | null = null,
  ) {}

  get signerPub(): Uint8Array {
    if (!this.signer) throw new Error('this process cannot sign');
    return hexToBytes(this.signer.signerPubHex);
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
      CREATE TABLE IF NOT EXISTS ${this.q('meta')} (
        k TEXT PRIMARY KEY,
        v TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS ${this.q('spoiled')} (
        ballot_id TEXT PRIMARY KEY
      );
      CREATE TABLE IF NOT EXISTS ${this.q('checkpoints')} (
        anchored_at TEXT PRIMARY KEY,
        seq INTEGER NOT NULL,
        root TEXT NOT NULL,
        sig_hex TEXT NOT NULL,
        signer_pub TEXT NOT NULL
      );
    `);
    await this.db.query(`ALTER TABLE ${this.q('staged')} ADD COLUMN IF NOT EXISTS nullifier TEXT`);
    this.ready = true;
  }

  private async signature(message: Uint8Array): Promise<Uint8Array> {
    if (!this.signer) throw new Error('this process cannot sign');
    const sig = await this.signer.sign(message);
    if (!(sig instanceof Uint8Array) || sig.length !== 64) throw new Error('signer returned a bad signature');
    if (!ed25519.verify(sig, message, hexToBytes(this.signer.signerPubHex))) throw new Error('signer signature rejected');
    return sig;
  }

  async setMeta(k: string, v: string): Promise<void> {
    if (!this.ready) throw new Error('board is not open');
    if (k.toLowerCase().includes('secret')) throw new Error('meta key cannot name a secret');
    await this.db.query(
      `INSERT INTO ${this.q('meta')} (k, v) VALUES ($1, $2) ON CONFLICT (k) DO UPDATE SET v = EXCLUDED.v`,
      [k, v],
    );
  }

  async getMeta(k: string): Promise<string | undefined> {
    if (!this.ready) throw new Error('board is not open');
    const row = await this.db.query(`SELECT v FROM ${this.q('meta')} WHERE k = $1`, [k]);
    const value = row.rows[0]?.v;
    return typeof value === 'string' ? value : undefined;
  }

  async isFrozen(): Promise<boolean> {
    return (await this.getMeta('frozen')) === '1';
  }

  async freeze(): Promise<void> {
    await this.setMeta('frozen', '1');
  }

  async spoil(ballotId: string): Promise<void> {
    if (!this.ready) throw new Error('board is not open');
    await this.db.query(`INSERT INTO ${this.q('spoiled')} (ballot_id) VALUES ($1) ON CONFLICT DO NOTHING`, [ballotId]);
  }

  async isSpoiled(ballotId: string): Promise<boolean> {
    if (!this.ready) throw new Error('board is not open');
    const row = await this.db.query(`SELECT 1 FROM ${this.q('spoiled')} WHERE ballot_id = $1`, [ballotId]);
    return row.rows.length > 0;
  }

  /** Insert the nullifier, the staged ballot, and a signature this process did not create. */
  async stageSigned(
    nullifier: string,
    sortKey: string,
    payload: Uint8Array,
    sigHex: string,
    signerPubHex: string,
    opts?: { requireRegisteredSigner?: boolean; beforeCommit?: () => Promise<void> },
  ): Promise<{ hash: string; sigHex: string; signerPubHex: string }> {
    if (!this.ready) throw new Error('board is not open');
    if (await this.isFrozen()) throw new Error('board is frozen');
    if (!/^[0-9a-f]{64}$/.test(nullifier)) throw new Error('nullifier must be 32-byte hex');
    if (!/^[0-9a-f]{128}$/.test(sigHex)) throw new Error('bad acceptance signature');
    if (!/^[0-9a-f]{64}$/.test(signerPubHex)) throw new Error('bad signer public key');
    const hash = bytesToHex(sha256(payload));
    const msg = new TextEncoder().encode(`vvp-accept-v1|${hash}`);
    if (!ed25519.verify(hexToBytes(sigHex), msg, hexToBytes(signerPubHex))) throw new Error('acceptance signature rejected');
    if (opts?.requireRegisteredSigner) {
      const expected = await this.getMeta('signer_pub');
      if (!expected) throw new Error('board signer is not set');
      if (expected !== signerPubHex) throw new Error('signature is not from the board signer');
    }
    const prior = await this.sameAcceptance(nullifier, hash, payload);
    if (prior) return prior;
    try {
      await this.db.query('BEGIN');
      await this.db.query(`INSERT INTO ${this.q('nullifiers')} (id) VALUES ($1)`, [nullifier]);
      await this.db.query(
        `INSERT INTO ${this.q('staged')} (hash, sort_key, payload, sig_hex, signer_pub, nullifier) VALUES ($1, $2, $3, $4, $5, $6)`,
        [hash, sortKey, Buffer.from(payload), sigHex, signerPubHex, nullifier],
      );
      if (opts?.beforeCommit) await opts.beforeCommit();
      await this.db.query('COMMIT');
    } catch (err) {
      try { await this.db.query('ROLLBACK'); } catch { /* the connection may already be dead */ }
      const again = await this.sameAcceptance(nullifier, hash, payload);
      if (again) return again;
      if (pgCode(err) === '23505') throw new Error('duplicate nullifier');
      throw err;
    }
    return { hash, sigHex, signerPubHex };
  }

  private async sameAcceptance(
    nullifier: string,
    hash: string,
    payload: Uint8Array,
  ): Promise<{ hash: string; sigHex: string; signerPubHex: string } | null> {
    const known = await this.db.query(`SELECT 1 FROM ${this.q('nullifiers')} WHERE id = $1`, [nullifier]);
    if (known.rows.length === 0) return null;
    const row = await this.db.query(
      `SELECT sig_hex, signer_pub, encode(payload, 'hex') AS payload, nullifier FROM ${this.q('staged')} WHERE hash = $1`,
      [hash],
    );
    const got = row.rows[0] as { sig_hex?: string; signer_pub?: string; payload?: string; nullifier?: string | null } | undefined;
    if (!got || typeof got.sig_hex !== 'string' || typeof got.signer_pub !== 'string' || typeof got.payload !== 'string') return null;
    if (got.nullifier && got.nullifier !== nullifier) return null;
    if (got.payload !== bytesToHex(payload)) return null;
    return { hash, sigHex: got.sig_hex, signerPubHex: got.signer_pub };
  }

  /** Sign with the callback, then store that signature. The callback is not a database role. */
  async accept(nullifier: string, sortKey: string, payload: Uint8Array): Promise<{ hash: string; sigHex: string; signerPubHex: string }> {
    if (!this.signer) throw new Error('this process cannot sign');
    const hash = bytesToHex(sha256(payload));
    const msg = new TextEncoder().encode(`vvp-accept-v1|${hash}`);
    const sigHex = bytesToHex(await this.signature(msg));
    return this.stageSigned(nullifier, sortKey, payload, sigHex, this.signer.signerPubHex);
  }

  async acceptance(hash: string): Promise<{ hash: string; sigHex: string; signerPubHex: string } | null> {
    if (!this.ready) throw new Error('board is not open');
    if (!/^[0-9a-f]{64}$/.test(hash)) return null;
    const row = await this.db.query(
      `SELECT hash, sig_hex AS "sigHex", signer_pub AS "signerPubHex" FROM ${this.q('staged')} WHERE hash = $1`,
      [hash],
    );
    const got = row.rows[0] as { hash?: string; sigHex?: string; signerPubHex?: string } | undefined;
    if (!got || got.hash !== hash || typeof got.sigHex !== 'string' || typeof got.signerPubHex !== 'string') return null;
    return { hash, sigHex: got.sigHex, signerPubHex: got.signerPubHex };
  }

  async stagedCount(): Promise<number> {
    if (!this.ready) throw new Error('board is not open');
    const row = await this.db.query(`SELECT COUNT(*)::int AS n FROM ${this.q('staged')}`);
    return Number(row.rows[0].n);
  }

  async publishStaged(): Promise<number> {
    if (!this.ready) throw new Error('board is not open');
    if (await this.isFrozen()) throw new Error('board is frozen');
    await this.db.query('BEGIN');
    try {
      if (await this.size() !== 0) throw new Error('public log already has entries');
      const rows = await this.db.query(`SELECT payload FROM ${this.q('staged')} ORDER BY sort_key, hash`);
      let seq = 0;
      for (const row of rows.rows) {
        await this.db.query(`INSERT INTO ${this.q('entries')} (seq, payload) VALUES ($1, $2)`, [seq, row.payload]);
        seq += 1;
      }
      await this.db.query('COMMIT');
      return rows.rows.length;
    } catch (err) {
      try { await this.db.query('ROLLBACK'); } catch { /* already closed */ }
      throw err;
    }
  }

  async append(payload: Uint8Array): Promise<{ seq: number; root: string; proof: ProofStep[] }> {
    if (!this.ready) throw new Error('board is not open');
    if (await this.isFrozen()) throw new Error('board is frozen');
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

  async storeSignedRoot(anchoredAt: string, sigHex: string, signerPubHex: string, opts?: { requireRegisteredSigner?: boolean }): Promise<SignedRoot> {
    if (!this.ready) throw new Error('board is not open');
    if (!/^[0-9a-f]{128}$/.test(sigHex) || !/^[0-9a-f]{64}$/.test(signerPubHex)) throw new Error('bad checkpoint signature');
    await this.db.query('BEGIN');
    try {
      const seq = await this.size();
      const root = bytesToHex(merkleHash(await this.payloads()));
      const msg = new TextEncoder().encode(`vvp-board-root-v1|${seq}|${root}|${anchoredAt}`);
      if (!ed25519.verify(hexToBytes(sigHex), msg, hexToBytes(signerPubHex))) throw new Error('checkpoint signature rejected');
      if (opts?.requireRegisteredSigner) {
        const expectedRow = await this.db.query(`SELECT v FROM ${this.q('meta')} WHERE k = 'signer_pub'`);
        const expected = expectedRow.rows[0]?.v;
        if (typeof expected !== 'string' || expected !== signerPubHex) throw new Error('signature is not from the board signer');
      }
      await this.db.query(
        `INSERT INTO ${this.q('checkpoints')} (anchored_at, seq, root, sig_hex, signer_pub) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (anchored_at) DO NOTHING`,
        [anchoredAt, seq, root, sigHex, signerPubHex],
      );
      const stored = await this.db.query(
        `SELECT seq, root, sig_hex, signer_pub FROM ${this.q('checkpoints')} WHERE anchored_at = $1`,
        [anchoredAt],
      );
      const row = stored.rows[0] as { seq: number; root: string; sig_hex: string; signer_pub: string } | undefined;
      if (!row || row.root !== root || Number(row.seq) !== seq || row.sig_hex !== sigHex || row.signer_pub !== signerPubHex) {
        throw new Error('conflicting checkpoint');
      }
      await this.db.query('COMMIT');
      return { seq, root, sigHex, signerPubHex };
    } catch (err) {
      try { await this.db.query('ROLLBACK'); } catch { /* already closed */ }
      throw err;
    }
  }

  async signRoot(anchoredAt: string): Promise<SignedRoot> {
    if (!this.signer) throw new Error('this process cannot sign');
    const seq = await this.size();
    const root = await this.root();
    const msg = new TextEncoder().encode(`vvp-board-root-v1|${seq}|${root}|${anchoredAt}`);
    const sigHex = bytesToHex(await this.signature(msg));
    return this.storeSignedRoot(anchoredAt, sigHex, this.signer.signerPubHex);
  }

  async checkpoint(anchoredAt: string): Promise<SignedRoot | null> {
    if (!this.ready) throw new Error('board is not open');
    const stored = await this.db.query(
      `SELECT seq, root, sig_hex AS "sigHex", signer_pub AS "signerPubHex" FROM ${this.q('checkpoints')} WHERE anchored_at = $1`,
      [anchoredAt],
    );
    const row = stored.rows[0] as { seq?: number; root?: string; sigHex?: string; signerPubHex?: string } | undefined;
    if (!row || typeof row.root !== 'string' || typeof row.sigHex !== 'string' || typeof row.signerPubHex !== 'string') return null;
    return { seq: Number(row.seq), root: row.root, sigHex: row.sigHex, signerPubHex: row.signerPubHex };
  }

  /** True when the schema has a column or meta key that names a secret. */
  async signingMaterialInDatabase(): Promise<boolean> {
    const cols = await this.db.query(
      `SELECT column_name FROM information_schema.columns WHERE table_schema = $1 AND column_name ILIKE '%secret%'`,
      [this.schema],
    );
    if (cols.rows.length > 0) return true;
    const meta = await this.db.query(`SELECT k FROM ${this.q('meta')} WHERE k ILIKE '%secret%'`);
    return meta.rows.length > 0;
  }

  /** Every byte the database holds, for the secret-scan test. */
  async dump(): Promise<string> {
    const entries = await this.db.query(`SELECT seq, encode(payload, 'hex') AS payload FROM ${this.q('entries')} ORDER BY seq`);
    const staged = await this.db.query(`SELECT hash, sort_key, encode(payload, 'hex') AS payload, nullifier FROM ${this.q('staged')} ORDER BY hash`);
    const nullifiers = await this.db.query(`SELECT id FROM ${this.q('nullifiers')} ORDER BY id`);
    const meta = await this.db.query(`SELECT k, v FROM ${this.q('meta')} ORDER BY k`);
    const checkpoints = await this.db.query(`SELECT anchored_at, seq, root, sig_hex, signer_pub FROM ${this.q('checkpoints')} ORDER BY anchored_at`);
    return JSON.stringify({
      entries: entries.rows,
      staged: staged.rows,
      nullifiers: nullifiers.rows,
      meta: meta.rows,
      checkpoints: checkpoints.rows,
    });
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
  const witnessed: WitnessRecord = { anchoredAt: board.anchoredAt, checkpoint: board.checkpoint, witness: board.witness };
  const history = verifyWitnessRecord(leaves, witnessed);
  if (!history.ok) return history;
  return { ok: true, reason: 'export matches the checkpoint, the witness, and the prefix' };
}

export { acceptedButOmitted, consistencyProof, signWitness, verifyWitnessRecord };
