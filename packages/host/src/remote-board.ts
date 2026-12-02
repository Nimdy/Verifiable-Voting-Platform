// Synchronous client for the Postgres board service. This module does not open
// a database connection and does not read the signing secret. The bearer it
// reads is the board credential for one authority. Loopback on this kernel is
// a shared host. A separate process under the same user is not a separate
// trust boundary.

import { spawn, type ChildProcess } from 'node:child_process';
import { chmodSync, closeSync, existsSync, mkdirSync, openSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { Worker } from 'node:worker_threads';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';
import type { BoardStore, ExternalSigner, ProofStep, SignedRoot } from './board.ts';
import { verifyInclusion } from './board.ts';
import type { HostRole } from './service.ts';

export type BoardAuthority = 'admin' | 'coordinator' | 'cast' | 'reader';

interface BoardProc {
  pid: number;
  port: number;
  child: ChildProcess | null;
}

const boards = new Map<string, BoardProc>();
let credentialReads = 0;

export function boardCredentialReads(): number {
  return credentialReads;
}

export function authorityForRole(role: HostRole): BoardAuthority {
  if (role === 'orchestrator') return 'admin';
  if (role === 'coordinator') return 'coordinator';
  if (role === 'cast' || role === 'casting') return 'cast';
  return 'reader';
}

export function boardSchema(electionId: string, leafId?: string): string {
  if (!/^[a-f0-9]{16}$/.test(electionId)) throw new Error('bad election id');
  if (!leafId) return `b${electionId}`;
  if (!/^[a-z0-9][a-z0-9-]{0,40}$/.test(leafId)) throw new Error('bad contest id');
  return `b${electionId}_${leafId.replace(/-/g, '_')}`;
}

export function postgresBoardConfigured(dataDir: string): boolean {
  if (process.env.VVP_BOARD_URL) return true;
  if (process.env.VVP_BOARD === 'postgres') return true;
  if (process.env.VVP_DATABASE_URL) return true;
  return existsSync(path.join(path.resolve(dataDir), 'board-service', 'ready'));
}

let fetchWorker: Worker | null = null;
const fetchBuffer = new SharedArrayBuffer(4 * 1024 * 1024);

function fetchWorkerOf(): Worker {
  if (!fetchWorker) {
    fetchWorker = new Worker(new URL('./board-fetch-worker.mjs', import.meta.url));
    fetchWorker.unref();
  }
  return fetchWorker;
}

function dead(pid: number): boolean {
  if (!existsSync('/proc')) {
    try {
      process.kill(pid, 0);
      return false;
    } catch {
      return true;
    }
  }
  try {
    const stat = readFileSync(`/proc/${pid}/stat`, 'utf8');
    const state = stat.slice(stat.lastIndexOf(')') + 2, stat.lastIndexOf(')') + 3);
    return state === 'Z' || state === 'X';
  } catch {
    return true;
  }
}

function waitUntil(predicate: () => boolean, timeoutMs: number): boolean {
  const view = new Int32Array(new SharedArrayBuffer(4));
  const start = Date.now();
  while (!predicate() && Date.now() - start < timeoutMs) Atomics.wait(view, 0, 0, 20);
  return predicate();
}

function readNumber(file: string): number | null {
  if (!existsSync(file)) return null;
  const value = Number(readFileSync(file, 'utf8').trim());
  if (!Number.isInteger(value) || value <= 0) return null;
  return value;
}

function boardDir(dataDir: string): string {
  return path.join(path.resolve(dataDir), 'board-service');
}

function httpRaw(base: string, token: string, body?: string): Record<string, unknown> {
  const url = body === undefined ? `${base}/health` : `${base}/rpc`;
  const view = new Int32Array(fetchBuffer);
  Atomics.store(view, 0, 0);
  Atomics.store(view, 1, 0);
  fetchWorkerOf().postMessage({ url, token, body, sab: fetchBuffer });
  const start = Date.now();
  while (Atomics.load(view, 0) === 0) {
    if (Date.now() - start > 20000) throw new Error('board request timed out');
    Atomics.wait(view, 0, 0, 20000);
  }
  const status = Atomics.load(view, 0);
  const len = Atomics.load(view, 1);
  const packed = JSON.parse(Buffer.from(new Uint8Array(fetchBuffer, 8, len)).toString('utf8')) as { status: number; text: string };
  if (status === 3) throw new Error(`board request failed: ${packed.text}`);
  if (status !== 1) {
    try {
      const parsed = JSON.parse(packed.text) as { error?: unknown };
      if (typeof parsed.error === 'string') throw new Error(parsed.error);
    } catch (err) {
      if (err instanceof SyntaxError) throw new Error(`board request failed: ${packed.text || packed.status}`);
      throw err;
    }
    throw new Error(`board request failed: ${packed.text || packed.status}`);
  }
  return JSON.parse(packed.text) as Record<string, unknown>;
}

function readToken(dataDir: string, authority: BoardAuthority): string {
  credentialReads += 1;
  const token = readFileSync(path.join(boardDir(dataDir), `${authority}.token`), 'utf8').trim();
  if (!/^[0-9a-f]{64}$/.test(token)) throw new Error('board credential is malformed');
  return token;
}

function tryAdopt(dataDir: string): BoardProc | null {
  const dir = boardDir(dataDir);
  const pid = readNumber(path.join(dir, 'pid'));
  if (!pid || dead(pid)) return null;
  const port = readNumber(path.join(dir, 'ready'));
  if (!port) return null;
  const health = httpRaw(`http://127.0.0.1:${port}`, '');
  if (health.ok !== true || health.role !== 'board' || health.holdsSignerKey !== false || health.holdsTrusteeShare !== false || health.holdsCoordinatorKey !== false) {
    throw new Error('board health refused');
  }
  return { pid, port, child: null };
}

function spawnBoard(dataDir: string): BoardProc {
  const key = path.resolve(dataDir);
  const dir = boardDir(key);
  mkdirSync(dir, { recursive: true });
  if (!process.env.VVP_DATABASE_URL) throw new Error('board service is not ready');
  rmSync(path.join(dir, 'ready'), { force: true });
  const tsx = path.join(import.meta.dirname, '../node_modules/.bin/tsx');
  const main = path.join(import.meta.dirname, 'board-main.ts');
  const errFd = openSync(path.join(dir, 'stderr.log'), 'a', 0o600);
  const child = spawn(tsx, [main], {
    cwd: dir,
    env: { ...process.env, VVP_BOARD_DIR: dir, VVP_DATABASE_URL: process.env.VVP_DATABASE_URL },
    detached: true,
    stdio: ['ignore', 'ignore', errFd],
  });
  closeSync(errFd);
  if (!child.pid) throw new Error('board service did not start');
  const pid = child.pid;
  writeFileSync(path.join(dir, 'pid'), `${pid}\n`, { mode: 0o600 });
  chmodSync(path.join(dir, 'pid'), 0o600);
  try {
    const ready = waitUntil(() => existsSync(path.join(dir, 'ready')) || dead(pid), 20000);
    if (!ready || dead(pid) || !existsSync(path.join(dir, 'ready'))) {
      const logged = existsSync(path.join(dir, 'stderr.log')) ? readFileSync(path.join(dir, 'stderr.log'), 'utf8') : '';
      throw new Error(`board service exited before it was ready\n${logged.trim()}`);
    }
    const port = readNumber(path.join(dir, 'ready'));
    if (!port) throw new Error('board ready file was empty');
    const health = httpRaw(`http://127.0.0.1:${port}`, '');
    if (health.role !== 'board' || health.holdsSignerKey !== false) throw new Error('board health refused');
    const proc: BoardProc = { pid, port, child };
    boards.set(key, proc);
    return proc;
  } catch (err) {
    if (!dead(pid)) {
      try { process.kill(-pid, 'SIGKILL'); } catch {
        try { process.kill(pid, 'SIGKILL'); } catch { /* already gone */ }
      }
    }
    boards.delete(key);
    throw err;
  }
}

export function ensureBoard(dataDir: string): { port: number; pid: number } {
  if (process.env.VVP_BOARD_URL) throw new Error('board service is remote');
  const key = path.resolve(dataDir);
  const cached = boards.get(key);
  if (cached && !dead(cached.pid)) return cached;
  if (cached) boards.delete(key);
  const adopted = tryAdopt(key);
  if (adopted) {
    boards.set(key, adopted);
    return adopted;
  }
  return spawnBoard(key);
}

export function boardPort(dataDir: string): number | null {
  const row = boards.get(path.resolve(dataDir));
  if (row && !dead(row.pid)) return row.port;
  const pid = readNumber(path.join(boardDir(dataDir), 'pid'));
  const port = readNumber(path.join(boardDir(dataDir), 'ready'));
  if (!pid || !port || dead(pid)) return null;
  return port;
}

export function stopBoard(dataDir: string): void {
  if (process.env.VVP_BOARD_URL) return;
  const key = path.resolve(dataDir);
  const row = boards.get(key);
  boards.delete(key);
  const dir = boardDir(key);
  const pid = row?.pid ?? readNumber(path.join(dir, 'pid'));
  rmSync(path.join(dir, 'ready'), { force: true });
  rmSync(path.join(dir, 'pid'), { force: true });
  if (!pid || dead(pid)) return;
  try { process.kill(-pid, 'SIGTERM'); } catch {
    try { process.kill(pid, 'SIGTERM'); } catch { return; }
  }
  if (!waitUntil(() => dead(pid), 2000)) {
    try { process.kill(-pid, 'SIGKILL'); } catch {
      try { process.kill(pid, 'SIGKILL'); } catch { /* already gone */ }
    }
    waitUntil(() => dead(pid), 1000);
  }
}

function rpc(dataDir: string, authority: BoardAuthority, body: Record<string, unknown>): Record<string, unknown> {
  const remote = process.env.VVP_BOARD_URL?.replace(/\/$/, '');
  if (remote) {
    const token = process.env.VVP_BOARD_TOKEN ?? '';
    if (!/^[0-9a-f]{64}$/.test(token)) throw new Error('board credential is malformed');
    const expected = process.env.VVP_BOARD_AUTHORITY;
    if (expected && expected !== authority) throw new Error('this process cannot use that board credential');
    credentialReads += 1;
    return httpRaw(remote, token, JSON.stringify(body));
  }
  const proc = ensureBoard(dataDir);
  const token = readToken(dataDir, authority);
  return httpRaw(`http://127.0.0.1:${proc.port}`, token, JSON.stringify(body));
}

/** A qualified board call. Tests use this for credentials the host role does not hold. */
export function boardRpc(dataDir: string, authority: BoardAuthority, body: Record<string, unknown>): Record<string, unknown> {
  return rpc(dataDir, authority, body);
}

function hexToPayloads(value: unknown): Uint8Array[] {
  if (!Array.isArray(value)) throw new Error('board returned no payloads');
  return value.map((item) => {
    if (typeof item !== 'string' || !/^[0-9a-f]*$/.test(item) || item.length % 2) throw new Error('board returned a bad payload');
    return hexToBytes(item);
  });
}

export class RemoteBoard implements BoardStore {
  private didOpen = false;

  constructor(
    private readonly dataDir: string,
    private readonly schema: string,
    private readonly authority: BoardAuthority,
    private readonly signer?: ExternalSigner,
  ) {}

  private call(body: Record<string, unknown>): Record<string, unknown> {
    const ensure = this.authority === 'admin' || this.authority === 'coordinator';
    if (ensure && !this.didOpen) {
      rpc(this.dataDir, this.authority, { op: 'open', schema: this.schema });
      this.didOpen = true;
    }
    return rpc(this.dataDir, this.authority, { schema: this.schema, ...body });
  }

  setMeta(k: string, v: string): void {
    this.call({ op: 'meta-set', k, v });
  }

  getMeta(k: string): string | undefined {
    const body = this.call({ op: 'meta-get', k });
    return typeof body.value === 'string' ? body.value : undefined;
  }

  get frozen(): boolean {
    return this.call({ op: 'frozen' }).frozen === true;
  }

  freeze(): void {
    this.call({ op: 'freeze' });
  }

  payloads(): Uint8Array[] {
    return hexToPayloads(this.call({ op: 'payloads' }).payloadsHex);
  }

  size(): number {
    const size = this.call({ op: 'size' }).size;
    if (typeof size !== 'number') throw new Error('board returned no size');
    return size;
  }

  root(): string {
    const root = this.call({ op: 'root' }).root;
    if (typeof root !== 'string' || !/^[0-9a-f]{64}$/.test(root)) throw new Error('board returned no root');
    return root;
  }

  append(payload: Uint8Array): { seq: number; root: string; proof: ProofStep[] } {
    const body = this.call({ op: 'append', payloadHex: bytesToHex(payload) });
    const seq = body.seq;
    const root = body.root;
    const proof = body.proof;
    if (typeof seq !== 'number' || typeof root !== 'string' || !Array.isArray(proof)) throw new Error('board append was malformed');
    const steps = proof.map((step) => {
      const row = step as { side?: unknown; hash?: unknown };
      if ((row.side !== 'L' && row.side !== 'R') || typeof row.hash !== 'string') throw new Error('board append proof was malformed');
      return { side: row.side, hash: row.hash };
    });
    if (!verifyInclusion(payload, seq, steps, root, seq + 1)) throw new Error('inclusion proof failed closed');
    return { seq, root, proof: steps };
  }

  signRoot(anchoredAt: string): SignedRoot {
    if (!this.signer) throw new Error('this process cannot sign');
    const seq = this.size();
    const root = this.root();
    const message = new TextEncoder().encode(`vvp-board-root-v1|${seq}|${root}|${anchoredAt}`);
    const sigHex = bytesToHex(this.signer.sign(message));
    const body = this.call({ op: 'store-root', anchoredAt, sigHex, signerPubHex: this.signer.signerPubHex });
    if (body.seq !== seq || body.root !== root || body.sigHex !== sigHex || body.signerPubHex !== this.signer.signerPubHex) {
      throw new Error('stored checkpoint does not match the signature');
    }
    return { seq, root, sigHex, signerPubHex: this.signer.signerPubHex };
  }

  spoil(ballotId: string): void {
    this.call({ op: 'spoil', ballotId });
  }

  isSpoiled(ballotId: string): boolean {
    return this.call({ op: 'is-spoiled', ballotId }).spoiled === true;
  }

  close(): void {}

  stagedCount(): number {
    const staged = this.call({ op: 'staged-count' }).staged;
    if (typeof staged !== 'number') throw new Error('board returned no staged count');
    return staged;
  }

  acceptance(hash: string): { hash: string; sigHex: string; signerPubHex: string } | null {
    const row = this.call({ op: 'acceptance', hash }).row;
    if (row === null || row === undefined) return null;
    const parsed = row as { hash?: unknown; sigHex?: unknown; signerPubHex?: unknown };
    if (typeof parsed.hash !== 'string' || typeof parsed.sigHex !== 'string' || typeof parsed.signerPubHex !== 'string') return null;
    return { hash: parsed.hash, sigHex: parsed.sigHex, signerPubHex: parsed.signerPubHex };
  }

  accept(nullifier: string, sortKey: string, payload: Uint8Array): { hash: string; sigHex: string; signerPubHex: string } {
    if (!this.signer) throw new Error('this process cannot sign');
    const hash = bytesToHex(sha256(payload));
    const message = new TextEncoder().encode(`vvp-accept-v1|${hash}`);
    const sigHex = bytesToHex(this.signer.sign(message));
    const body = this.call({
      op: 'accept',
      nullifier,
      sortKey,
      payloadHex: bytesToHex(payload),
      sigHex,
      signerPubHex: this.signer.signerPubHex,
    });
    if (body.hash !== hash || body.sigHex !== sigHex || body.signerPubHex !== this.signer.signerPubHex) {
      const sameHash = body.hash === hash && body.signerPubHex === this.signer.signerPubHex && typeof body.sigHex === 'string';
      if (sameHash) return { hash, sigHex: body.sigHex as string, signerPubHex: this.signer.signerPubHex };
      throw new Error('board stored a different acceptance');
    }
    return { hash, sigHex, signerPubHex: this.signer.signerPubHex };
  }

  publishStaged(): number {
    const published = this.call({ op: 'publish' }).published;
    if (typeof published !== 'number') throw new Error('board returned no publication count');
    return published;
  }
}

export function openRemoteBoard(dataDir: string, schema: string, role: HostRole, signer?: ExternalSigner): RemoteBoard {
  if (!/^[a-z][a-z0-9_]{0,62}$/.test(schema) || schema.startsWith('pg_')) throw new Error('bad schema');
  return new RemoteBoard(dataDir, schema, authorityForRole(role), signer);
}
