// Bulletin-board service. It opens PostgreSQL and verifies signatures.
// It does not have the signing secret, a trustee share, or the coordinator key.
// A database password is not signing authority. The same operating-system user
// on this kernel can still open sibling secret files. This process does not.

import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import pg from 'pg';
import { bytesToHex } from '@noble/hashes/utils';
import { PgBoard } from './pg-board.ts';

type Authority = 'admin' | 'coordinator' | 'cast' | 'reader';

function readBody(req: IncomingMessage, cap: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > cap) {
        reject(new Error('body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function send(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(JSON.stringify(body));
}

function tokenFile(dir: string, name: Authority): string {
  return path.join(dir, `${name}.token`);
}

function configuredToken(name: Authority): string | undefined {
  const value = process.env[`VVP_BOARD_TOKEN_${name.toUpperCase()}`];
  if (value === undefined) return undefined;
  if (!/^[0-9a-f]{64}$/.test(value)) throw new Error(`board ${name} token is malformed`);
  return value;
}

function ensureToken(dir: string, name: Authority): string {
  const file = tokenFile(dir, name);
  const configured = configuredToken(name);
  if (configured) {
    writeFileSync(file, `${configured}\n`, { mode: 0o600 });
    chmodSync(file, 0o600);
    return configured;
  }
  if (existsSync(file)) {
    const token = readFileSync(file, 'utf8').trim();
    if (!/^[0-9a-f]{64}$/.test(token)) throw new Error(`board ${name} token is malformed`);
    return token;
  }
  const token = randomBytes(32).toString('hex');
  writeFileSync(file, `${token}\n`, { mode: 0o600 });
  chmodSync(file, 0o600);
  return token;
}

function matches(got: string, expect: string): boolean {
  const a = Buffer.from(got);
  const b = Buffer.from(expect);
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

function authorityOf(header: string, tokens: Record<Authority, string>): Authority | null {
  const prefix = 'Bearer ';
  if (!header.startsWith(prefix)) return null;
  const got = header.slice(prefix.length).trim();
  if (!/^[0-9a-f]{64}$/.test(got)) return null;
  for (const name of ['admin', 'coordinator', 'cast', 'reader'] as const) {
    if (matches(got, tokens[name])) return name;
  }
  return null;
}

function allowed(authority: Authority, op: string, metaKey?: string): boolean {
  if (authority === 'admin') return true;
  const read = new Set(['meta-get', 'size', 'root', 'payloads', 'staged-count', 'frozen', 'acceptance', 'is-spoiled', 'checkpoint']);
  if (read.has(op)) return true;
  if (authority === 'cast') {
    if (op === 'accept' || op === 'spoil' || op === 'append' || op === 'store-root') return true;
    if (op === 'meta-set' && metaKey && /^(accepted:[0-9a-f]{64}|gov-used|gov-ballots)$/.test(metaKey)) return true;
    return false;
  }
  if (authority === 'coordinator') {
    return op === 'open' || op === 'meta-set' || op === 'freeze' || op === 'publish' || op === 'append';
  }
  return false;
}

function hexBytes(hex: unknown, label: string): Uint8Array {
  if (typeof hex !== 'string' || !/^[0-9a-f]*$/.test(hex) || hex.length % 2) throw new Error(`bad ${label}`);
  return Uint8Array.from(hex.match(/../g)?.map((byte) => parseInt(byte, 16)) ?? []);
}

const dir = path.resolve(process.env.VVP_BOARD_DIR ?? '');
if (!dir) throw new Error('missing VVP_BOARD_DIR');
const databaseUrl = process.env.VVP_DATABASE_URL ?? '';
if (!databaseUrl) throw new Error('missing VVP_DATABASE_URL');
mkdirSync(dir, { recursive: true });
const configuredCount = (['admin', 'coordinator', 'cast', 'reader'] as const).filter((name) => process.env[`VVP_BOARD_TOKEN_${name.toUpperCase()}`] !== undefined).length;
if (configuredCount !== 0 && configuredCount !== 4) throw new Error('board tokens must all be set or all be generated');
const tokens = {
  admin: ensureToken(dir, 'admin'),
  coordinator: ensureToken(dir, 'coordinator'),
  cast: ensureToken(dir, 'cast'),
  reader: ensureToken(dir, 'reader'),
};
const pool = new pg.Pool({ connectionString: databaseUrl, max: 8 });
// An idle client emits error when the database process restarts. Without this
// listener the board process exits, and the supervisor cannot start another
// one because it does not keep the database URL.
pool.on('error', () => undefined);

function schemaName(value: unknown): string {
  if (typeof value !== 'string' || !/^[a-z][a-z0-9_]{0,62}$/.test(value) || value.startsWith('pg_')) {
    throw new Error('bad schema');
  }
  return value;
}

async function boardFor(schema: string, ensure: boolean): Promise<{ board: PgBoard; release: (err?: Error) => void }> {
  const client = await pool.connect();
  const board = new PgBoard(client, schema, null);
  try {
    if (!ensure) {
      const exists = await client.query('SELECT 1 FROM information_schema.schemata WHERE schema_name = $1', [schema]);
      if (exists.rows.length === 0) throw new Error('board is not ready');
    }
    await board.open();
    return {
      board,
      release(err?: Error) { client.release(err); },
    };
  } catch (err) {
    client.release(err instanceof Error ? err : new Error('board open failed'));
    throw err;
  }
}

async function pauseForKill(): Promise<void> {
  const paused = path.join(dir, 'paused');
  writeFileSync(paused, `${process.pid}\n`, { mode: 0o600 });
  const release = path.join(dir, 'release');
  const start = Date.now();
  while (!existsSync(release) && Date.now() - start < 20000) {
    await new Promise((resolve) => setTimeout(resolve, 40));
  }
}

const server = createServer(async (req, res) => {
  let release: ((err?: Error) => void) | null = null;
  try {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (req.method === 'GET' && url.pathname === '/health') {
      return send(res, 200, {
        ok: true,
        role: 'board',
        holdsSignerKey: false,
        holdsTrusteeShare: false,
        holdsCoordinatorKey: false,
        databaseConfigured: true,
        trustBoundary: 'shared-host',
        sameUserCanReadFiles: true,
        note: 'This process can write the database and cannot sign. The same user on this kernel can still read secret files. That is not a separate machine.',
      });
    }
    if (req.method !== 'POST' || url.pathname !== '/rpc') return send(res, 404, { error: 'not found' });
    const authority = authorityOf(req.headers.authorization ?? '', tokens);
    if (!authority) return send(res, 401, { error: 'unauthorized' });
    const parsed = JSON.parse(await readBody(req, 2_000_000)) as Record<string, unknown>;
    const op = parsed.op;
    if (typeof op !== 'string') return send(res, 400, { error: 'bad op' });
    const metaKey = typeof parsed.k === 'string' ? parsed.k : undefined;
    if (!allowed(authority, op, metaKey)) return send(res, 403, { error: `this credential cannot ${op}` });
    const schema = schemaName(parsed.schema);
    const canEnsure = authority === 'admin' || authority === 'coordinator';
    const held = await boardFor(schema, op === 'open' || canEnsure);
    release = held.release;
    const board = held.board;
    if (op === 'open') return send(res, 200, { ok: true });
    if (op === 'meta-set') {
      if (typeof parsed.k !== 'string' || typeof parsed.v !== 'string') throw new Error('bad meta');
      await board.setMeta(parsed.k, parsed.v);
      return send(res, 200, { ok: true });
    }
    if (op === 'meta-get') {
      if (typeof parsed.k !== 'string') throw new Error('bad meta');
      const value = await board.getMeta(parsed.k);
      return send(res, 200, { value: value ?? null });
    }
    if (op === 'size') return send(res, 200, { size: await board.size() });
    if (op === 'root') return send(res, 200, { root: await board.root() });
    if (op === 'staged-count') return send(res, 200, { staged: await board.stagedCount() });
    if (op === 'frozen') return send(res, 200, { frozen: await board.isFrozen() });
    if (op === 'freeze') {
      await board.freeze();
      return send(res, 200, { ok: true });
    }
    if (op === 'spoil') {
      if (typeof parsed.ballotId !== 'string') throw new Error('bad ballot id');
      await board.spoil(parsed.ballotId);
      return send(res, 200, { ok: true });
    }
    if (op === 'is-spoiled') {
      if (typeof parsed.ballotId !== 'string') throw new Error('bad ballot id');
      return send(res, 200, { spoiled: await board.isSpoiled(parsed.ballotId) });
    }
    if (op === 'acceptance') {
      if (typeof parsed.hash !== 'string') throw new Error('bad hash');
      return send(res, 200, { row: await board.acceptance(parsed.hash) });
    }
    if (op === 'payloads') {
      const payloads = await board.payloads();
      return send(res, 200, { payloadsHex: payloads.map((item) => bytesToHex(item)) });
    }
    if (op === 'append') {
      const payload = hexBytes(parsed.payloadHex, 'payload');
      const appended = await board.append(payload);
      return send(res, 200, appended);
    }
    if (op === 'publish') return send(res, 200, { published: await board.publishStaged() });
    if (op === 'accept') {
      const payload = hexBytes(parsed.payloadHex, 'payload');
      if (typeof parsed.nullifier !== 'string' || typeof parsed.sortKey !== 'string' || typeof parsed.sigHex !== 'string' || typeof parsed.signerPubHex !== 'string') {
        throw new Error('bad acceptance');
      }
      const pause = process.env.VVP_BOARD_FAULT === '1' && parsed.fault === 'pause-before-commit';
      const row = await board.stageSigned(parsed.nullifier, parsed.sortKey, payload, parsed.sigHex, parsed.signerPubHex, {
        requireRegisteredSigner: true,
        beforeCommit: pause ? pauseForKill : undefined,
      });
      return send(res, 200, row);
    }
    if (op === 'store-root') {
      if (typeof parsed.anchoredAt !== 'string' || typeof parsed.sigHex !== 'string' || typeof parsed.signerPubHex !== 'string') {
        throw new Error('bad checkpoint');
      }
      const signed = await board.storeSignedRoot(parsed.anchoredAt, parsed.sigHex, parsed.signerPubHex, { requireRegisteredSigner: true });
      return send(res, 200, signed);
    }
    if (op === 'checkpoint') {
      if (typeof parsed.anchoredAt !== 'string') throw new Error('bad checkpoint');
      return send(res, 200, { checkpoint: await board.checkpoint(parsed.anchoredAt) });
    }
    send(res, 404, { error: 'not found' });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'error';
    const status = message === 'duplicate nullifier' ? 409 : 400;
    if (!res.headersSent) send(res, status, { error: message });
  } finally {
    release?.();
  }
});

const bind = process.env.VVP_BIND ?? '127.0.0.1';
const requested = Number(process.env.VVP_BOARD_PORT ?? 0);
if (!Number.isInteger(requested) || requested < 0 || requested > 65535) throw new Error('bad board port');
await new Promise<void>((resolve, reject) => {
  server.once('error', reject);
  server.listen(requested, bind, () => resolve());
});
const bound = server.address();
if (!bound || typeof bound === 'string') throw new Error('board service did not bind');
const readyTmp = path.join(dir, 'ready.tmp');
writeFileSync(readyTmp, `${bound.port}\n`, { mode: 0o644 });
renameSync(readyTmp, path.join(dir, 'ready'));
process.stdout.write(`vvp-board-listening ${bound.port}\n`);

function shutdown(): void {
  server.close(() => {
    pool.end().catch(() => undefined).finally(() => process.exit(0));
  });
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
