// Casting process for one election. It verifies ballots and asks the board
// signer to sign acceptances and checkpoints. It does not load the signing
// secret, the registrar key, or the coordinator key. The same user can still
// read those files. This process does not open them. Loopback on this kernel
// is a shared host trust boundary.

import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { ensureSigner } from './remote-signer.ts';
import { ElectionHost } from './service.ts';

function arg(name: string): string {
  const index = process.argv.indexOf(name);
  const value = index >= 0 ? process.argv[index + 1] : undefined;
  if (!value) throw new Error(`missing ${name}`);
  return value;
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > 1_000_000) {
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

const dataDir = path.resolve(arg('--data'));
const electionId = arg('--election');
if (!/^[a-f0-9]{16}$/.test(electionId)) throw new Error('bad election id');
const requested = Number(arg('--port'));
if (!Number.isInteger(requested) || requested < 0 || requested > 65535) throw new Error('bad port');

const electionDir = path.join(dataDir, electionId);
const tokenPath = path.join(electionDir, 'casting', 'auth.token');
if (!existsSync(tokenPath)) {
  mkdirSync(path.dirname(tokenPath), { recursive: true });
  writeFileSync(tokenPath, `${randomBytes(32).toString('hex')}\n`, { mode: 0o600 });
  chmodSync(tokenPath, 0o600);
}
const token = readFileSync(tokenPath, 'utf8').trim();
if (!/^[0-9a-f]{64}$/.test(token)) throw new Error('casting auth token is malformed');
const signer = ensureSigner(electionDir);
const host = new ElectionHost(dataDir, 'casting');

function authorized(req: IncomingMessage): boolean {
  const header = req.headers.authorization ?? '';
  const prefix = 'Bearer ';
  if (!header.startsWith(prefix)) return false;
  const got = Buffer.from(header.slice(prefix.length));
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
        role: 'casting',
        holdsCoordinatorKey: false,
        holdsRegistrarKey: false,
        holdsBoardSigner: false,
        holdsSignerBearer: true,
        signerPubHex: signer.signerPubHex,
      });
    }
    if (req.method === 'GET' && url.pathname === '/signer-pub') {
      if (!authorized(req)) return send(res, 401, { error: 'unauthorized' });
      return send(res, 200, { signerPubHex: signer.signerPubHex });
    }
    if (req.method !== 'POST') return send(res, 404, { error: 'not found' });
    if (!authorized(req)) return send(res, 401, { error: 'unauthorized' });
    let parsed: unknown;
    try {
      parsed = JSON.parse(await readBody(req));
    } catch {
      return send(res, 400, { error: 'bad json' });
    }
    if (url.pathname === '/cast') return send(res, 200, host.cast(electionId, parsed));
    if (url.pathname === '/sign-root') {
      const body = parsed as { anchoredAt?: unknown; contestId?: unknown };
      if (typeof body.anchoredAt !== 'string') return send(res, 400, { error: 'bad checkpoint' });
      const contestId = typeof body.contestId === 'string' ? body.contestId : undefined;
      return send(res, 200, host.signCheckpoint(electionId, body.anchoredAt, contestId));
    }
    send(res, 404, { error: 'not found' });
  } catch (err) {
    send(res, 400, { error: err instanceof Error ? err.message : 'error' });
  }
});

await new Promise<void>((resolve, reject) => {
  server.once('error', reject);
  server.listen(requested, '127.0.0.1', () => resolve());
});
const bound = server.address();
if (!bound || typeof bound === 'string') throw new Error('casting did not bind');
const readyTmp = path.join(electionDir, 'casting', 'ready.tmp');
writeFileSync(readyTmp, `${bound.port}\n`, { mode: 0o644 });
renameSync(readyTmp, path.join(electionDir, 'casting', 'ready'));
process.stdout.write(`vvp-casting-listening ${bound.port}\n`);

function shutdown(): void {
  server.close(() => process.exit(0));
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
