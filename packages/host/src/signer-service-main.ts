// Signer service. It is the only process here that creates board signing keys.
// Callers with the service credential can open an election signer and receive
// that election's bearer. They do not receive the signing secret. The secret
// stays in this service's directory. A caller on the same kernel who can mount
// this directory can still read it. This container is not a separate machine.

import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { spawn, type ChildProcess } from 'node:child_process';
import { chmodSync, closeSync, existsSync, mkdirSync, openSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { serviceChildEnv } from './child-env.ts';

interface OpenSigner {
  pid: number;
  port: number;
  token: string;
  signerPubHex: string;
}

const root = path.resolve(process.env.VVP_SIGNER_ROOT ?? '');
if (!root) throw new Error('missing VVP_SIGNER_ROOT');
const serviceToken = process.env.VVP_SIGNER_SERVICE_TOKEN ?? '';
if (!/^[0-9a-f]{64}$/.test(serviceToken)) throw new Error('signer service credential is malformed');
mkdirSync(root, { recursive: true });

const bind = process.env.VVP_BIND ?? '127.0.0.1';
const requested = Number(process.env.VVP_PORT ?? 8092);
if (!Number.isInteger(requested) || requested < 0 || requested > 65535) throw new Error('bad signer port');

const open = new Map<string, OpenSigner>();
const children: ChildProcess[] = [];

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

function authorized(req: IncomingMessage, token: string): boolean {
  const header = req.headers.authorization ?? '';
  if (!header.startsWith('Bearer ')) return false;
  const got = Buffer.from(header.slice('Bearer '.length).trim());
  const expect = Buffer.from(token);
  if (got.length !== expect.length) return false;
  return timingSafeEqual(got, expect);
}

function electionDir(electionId: string): string {
  if (!/^[a-f0-9]{16}$/.test(electionId)) throw new Error('bad election id');
  return path.join(root, electionId);
}

function dead(pid: number): boolean {
  try {
    const stat = readFileSync(`/proc/${pid}/stat`, 'utf8');
    const state = stat.slice(stat.lastIndexOf(')') + 2, stat.lastIndexOf(')') + 3);
    return state === 'Z' || state === 'X';
  } catch {
    return true;
  }
}

async function waitReady(pid: number, readyPath: string): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < 20000) {
    if (existsSync(readyPath)) return;
    if (dead(pid)) throw new Error('board signer exited before it was ready');
    await new Promise((resolve) => setTimeout(resolve, 40));
  }
  throw new Error('board signer was not ready');
}

async function healthOf(port: number): Promise<string> {
  const response = await fetch(`http://127.0.0.1:${port}/health`);
  const body = await response.json() as { ok?: boolean; role?: string; holdsCoordinatorKey?: boolean; holdsTrusteeShare?: boolean; signerPubHex?: string };
  if (!response.ok || body.ok !== true || body.role !== 'board-signer' || body.holdsCoordinatorKey !== false || body.holdsTrusteeShare !== false) {
    throw new Error('board signer health refused');
  }
  if (typeof body.signerPubHex !== 'string' || !/^[0-9a-f]{64}$/.test(body.signerPubHex)) throw new Error('board signer health had no public key');
  return body.signerPubHex;
}

async function ensureOpen(electionId: string): Promise<OpenSigner> {
  const cached = open.get(electionId);
  if (cached && !dead(cached.pid)) return cached;
  const dir = electionDir(electionId);
  mkdirSync(dir, { recursive: true });
  const tokenPath = path.join(dir, 'auth.token');
  if (!existsSync(tokenPath)) {
    writeFileSync(tokenPath, `${randomBytes(32).toString('hex')}\n`, { mode: 0o600 });
    chmodSync(tokenPath, 0o600);
  }
  const token = readFileSync(tokenPath, 'utf8').trim();
  if (!/^[0-9a-f]{64}$/.test(token)) throw new Error('board signer auth token is malformed');
  const readyPath = path.join(dir, 'ready');
  const readyPort = existsSync(readyPath) ? Number(readFileSync(readyPath, 'utf8').trim()) : 0;
  const pidPath = path.join(dir, 'pid');
  const existingPid = existsSync(pidPath) ? Number(readFileSync(pidPath, 'utf8').trim()) : 0;
  if (existingPid && readyPort && !dead(existingPid)) {
    const signerPubHex = await healthOf(readyPort);
    const row = { pid: existingPid, port: readyPort, token, signerPubHex };
    open.set(electionId, row);
    return row;
  }
  rmSync(readyPath, { force: true });
  const tsx = path.join(import.meta.dirname, '../node_modules/.bin/tsx');
  const main = path.join(import.meta.dirname, 'signer-main.ts');
  const errFd = openSync(path.join(dir, 'stderr.log'), 'a', 0o600);
  const env = serviceChildEnv();
  delete env.VVP_SIGNER_SERVICE_TOKEN;
  const child = spawn(tsx, [main, '--dir', dir, '--port', '0'], {
    cwd: dir,
    env,
    stdio: ['ignore', 'ignore', errFd],
  });
  closeSync(errFd);
  if (!child.pid) throw new Error('board signer did not start');
  children.push(child);
  const pid = child.pid;
  writeFileSync(pidPath, `${pid}\n`, { mode: 0o600 });
  chmodSync(pidPath, 0o600);
  try {
    await waitReady(pid, readyPath);
  } catch (err) {
    const logged = existsSync(path.join(dir, 'stderr.log')) ? readFileSync(path.join(dir, 'stderr.log'), 'utf8') : '';
    throw new Error(`${err instanceof Error ? err.message : 'board signer was not ready'}\n${logged.trim()}`);
  }
  const port = Number(readFileSync(readyPath, 'utf8').trim());
  if (!Number.isInteger(port) || port <= 0) throw new Error('board signer ready file was empty');
  const signerPubHex = await healthOf(port);
  const row = { pid, port, token, signerPubHex };
  open.set(electionId, row);
  return row;
}

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (req.method === 'GET' && url.pathname === '/health') {
      return send(res, 200, {
        ok: true,
        role: 'signer-service',
        holdsDatabaseUrl: false,
        holdsTrusteeShare: false,
        holdsCoordinatorKey: false,
        holdsSignerKey: true,
        trustBoundary: 'shared-host',
        sameUserCanReadFiles: true,
      });
    }
    if (req.method === 'POST' && url.pathname === '/open') {
      if (!authorized(req, serviceToken)) return send(res, 401, { error: 'unauthorized' });
      const parsed = JSON.parse(await readBody(req)) as { electionId?: unknown };
      if (typeof parsed.electionId !== 'string') return send(res, 400, { error: 'bad election id' });
      const row = await ensureOpen(parsed.electionId);
      return send(res, 200, { signerPubHex: row.signerPubHex, token: row.token });
    }
    if (req.method === 'POST' && url.pathname === '/sign') {
      const parsed = JSON.parse(await readBody(req)) as { electionId?: unknown; messageHex?: unknown };
      if (typeof parsed.electionId !== 'string' || typeof parsed.messageHex !== 'string') return send(res, 400, { error: 'bad signing request' });
      const row = open.get(parsed.electionId) ?? await ensureOpen(parsed.electionId);
      if (!authorized(req, row.token)) return send(res, 401, { error: 'unauthorized' });
      const response = await fetch(`http://127.0.0.1:${row.port}/sign`, {
        method: 'POST',
        headers: { authorization: `Bearer ${row.token}`, 'content-type': 'application/json' },
        body: JSON.stringify({ messageHex: parsed.messageHex }),
      });
      const text = await response.text();
      res.writeHead(response.status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
      res.end(text);
      return;
    }
    send(res, 404, { error: 'not found' });
  } catch (err) {
    if (!res.headersSent) send(res, 400, { error: err instanceof Error ? err.message : 'error' });
  }
});

await new Promise<void>((resolve, reject) => {
  server.once('error', reject);
  server.listen(requested, bind, () => resolve());
});
const bound = server.address();
if (!bound || typeof bound === 'string') throw new Error('signer service did not bind');
process.stdout.write(`vvp-signer-service-listening ${bound.port}\n`);

function shutdown(): void {
  for (const child of children) {
    if (child.pid) {
      try { process.kill(child.pid, 'SIGTERM'); } catch { /* already gone */ }
    }
  }
  server.close(() => process.exit(0));
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
