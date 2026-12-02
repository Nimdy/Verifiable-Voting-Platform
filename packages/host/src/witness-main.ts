// Independent checkpoint witness. It holds its own ed25519 key and signs only
// the witness message. It does not open the database, the board signer key, a
// trustee share, or the coordinator key. The same user on this kernel can
// still read those files. This process does not. A witness on the same host
// is not a separate machine and is not a blockchain.

import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { ed25519 } from '@noble/curves/ed25519';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';
import { signWitness, verifyWitness, type SignedRoot, type WitnessedRoot } from './board.ts';

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > 8192) {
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

interface WitnessEntry {
  schema: string;
  anchoredAt: string;
  checkpoint: SignedRoot;
  witness: WitnessedRoot;
}

const dir = path.resolve(process.env.VVP_WITNESS_DIR ?? '');
if (!dir) throw new Error('missing VVP_WITNESS_DIR');
mkdirSync(dir, { recursive: true });
const tokenPath = path.join(dir, 'auth.token');
const preset = process.env.VVP_WITNESS_TOKEN;
if (preset !== undefined && !/^[0-9a-f]{64}$/.test(preset)) throw new Error('witness auth token is malformed');
if (!existsSync(tokenPath)) writeFileSync(tokenPath, `${preset ?? randomBytes(32).toString('hex')}\n`, { mode: 0o600 });
chmodSync(tokenPath, 0o600);
if (preset && readFileSync(tokenPath, 'utf8').trim() !== preset) throw new Error('witness auth token does not match the configured token');
const token = readFileSync(tokenPath, 'utf8').trim();
if (!/^[0-9a-f]{64}$/.test(token)) throw new Error('witness auth token is malformed');
const keyPath = path.join(dir, 'witness.key');
if (!existsSync(keyPath)) writeFileSync(keyPath, `${bytesToHex(ed25519.utils.randomPrivateKey())}\n`, { mode: 0o600 });
chmodSync(keyPath, 0o600);
const secret = hexToBytes(readFileSync(keyPath, 'utf8').trim());
if (secret.length !== 32) throw new Error('witness key is malformed');
const witnessPubHex = bytesToHex(ed25519.getPublicKey(secret));
const logPath = path.join(dir, 'log.json');

function readLog(): WitnessEntry[] {
  if (!existsSync(logPath)) return [];
  const parsed = JSON.parse(readFileSync(logPath, 'utf8')) as WitnessEntry[];
  if (!Array.isArray(parsed)) throw new Error('witness log is malformed');
  return parsed;
}

function writeLog(entries: WitnessEntry[]): void {
  const tmp = path.join(dir, 'log.json.tmp');
  writeFileSync(tmp, `${JSON.stringify(entries)}\n`, { mode: 0o644 });
  renameSync(tmp, logPath);
}

function authorized(req: IncomingMessage): boolean {
  const header = req.headers.authorization ?? '';
  const prefix = 'Bearer ';
  if (!header.startsWith(prefix)) return false;
  const got = Buffer.from(header.slice(prefix.length).trim());
  const expect = Buffer.from(token);
  if (got.length !== expect.length) return false;
  return timingSafeEqual(got, expect);
}

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (req.method === 'GET' && url.pathname === '/health') {
      return send(res, 200, {
        ok: true,
        role: 'witness',
        holdsSignerKey: false,
        holdsDatabaseUrl: false,
        holdsTrusteeShare: false,
        holdsCoordinatorKey: false,
        witnessPubHex,
        trustBoundary: 'shared-host',
        sameUserCanReadFiles: true,
      });
    }
    if (req.method === 'GET' && url.pathname === '/log') {
      if (!authorized(req)) return send(res, 401, { error: 'unauthorized' });
      return send(res, 200, { entries: readLog() });
    }
    if (req.method !== 'POST' || url.pathname !== '/witness') return send(res, 404, { error: 'not found' });
    if (!authorized(req)) return send(res, 401, { error: 'unauthorized' });
    const parsed = JSON.parse(await readBody(req)) as { schema?: unknown; anchoredAt?: unknown; checkpoint?: SignedRoot };
    if (typeof parsed.schema !== 'string' || !/^[a-z][a-z0-9_]{0,62}$/.test(parsed.schema)) throw new Error('bad schema');
    if (typeof parsed.anchoredAt !== 'string' || parsed.anchoredAt.length > 80) throw new Error('bad anchor time');
    const checkpoint = parsed.checkpoint;
    if (!checkpoint || typeof checkpoint.root !== 'string' || typeof checkpoint.sigHex !== 'string' || typeof checkpoint.signerPubHex !== 'string' || typeof checkpoint.seq !== 'number') {
      throw new Error('bad checkpoint');
    }
    if (checkpoint.signerPubHex === witnessPubHex) throw new Error('witness key must differ from the board signing key');
    const existing = readLog().find((entry) => entry.schema === parsed.schema && entry.anchoredAt === parsed.anchoredAt && entry.checkpoint.seq === checkpoint.seq && entry.checkpoint.root === checkpoint.root);
    if (existing) {
      if (!verifyWitness(existing.witness, parsed.anchoredAt)) throw new Error('stored witness failed');
      return send(res, 200, existing);
    }
    const witness = signWitness(checkpoint, parsed.anchoredAt, secret);
    const entry: WitnessEntry = { schema: parsed.schema, anchoredAt: parsed.anchoredAt, checkpoint, witness };
    const entries = readLog();
    entries.push(entry);
    writeLog(entries);
    send(res, 200, entry);
  } catch (err) {
    send(res, 400, { error: err instanceof Error ? err.message : 'error' });
  }
});

const bind = process.env.VVP_BIND ?? '127.0.0.1';
const requested = Number(process.env.VVP_PORT ?? 0);
if (!Number.isInteger(requested) || requested < 0 || requested > 65535) throw new Error('bad witness port');
await new Promise<void>((resolve, reject) => {
  server.once('error', reject);
  server.listen(requested, bind, () => resolve());
});
const bound = server.address();
if (!bound || typeof bound === 'string') throw new Error('witness did not bind');
const readyTmp = path.join(dir, 'ready.tmp');
writeFileSync(readyTmp, `${bound.port}\n`, { mode: 0o644 });
renameSync(readyTmp, path.join(dir, 'ready'));
process.stdout.write(`vvp-witness-listening ${bound.port}\n`);

function shutdown(): void {
  server.close(() => process.exit(0));
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
