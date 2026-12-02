// Board signer process. It holds the ed25519 signing secret for one election
// and signs only the two board messages. It does not load a coordinator key
// or a trustee share. The same user can still read sibling files on this
// kernel. This process does not open them, and that is not a separate trust
// boundary.

import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { timingSafeEqual } from 'node:crypto';
import { ed25519 } from '@noble/curves/ed25519';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';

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
      if (size > 4096) {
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
  const prefix = 'Bearer ';
  if (!header.startsWith(prefix)) return false;
  const got = Buffer.from(header.slice(prefix.length));
  const expect = Buffer.from(token);
  if (got.length !== expect.length) return false;
  return timingSafeEqual(got, expect);
}

const dir = path.resolve(arg('--dir'));
const requested = Number(arg('--port'));
if (!Number.isInteger(requested) || requested < 0 || requested > 65535) throw new Error('bad port');

const tokenPath = path.join(dir, 'auth.token');
if (!existsSync(tokenPath)) throw new Error('board signer auth token is missing');
const token = readFileSync(tokenPath, 'utf8').trim();
if (!/^[0-9a-f]{64}$/.test(token)) throw new Error('board signer auth token is malformed');

const keyPath = path.join(dir, 'signer.key');
if (!existsSync(keyPath)) {
  const created = ed25519.utils.randomPrivateKey();
  writeFileSync(keyPath, `${bytesToHex(created)}\n`, { mode: 0o600 });
}
const secret = hexToBytes(readFileSync(keyPath, 'utf8').trim());
if (secret.length !== 32) throw new Error('board signer key is malformed');
const signerPubHex = bytesToHex(ed25519.getPublicKey(secret));

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (req.method === 'GET' && url.pathname === '/health') {
      return send(res, 200, {
        ok: true,
        role: 'board-signer',
        holdsCoordinatorKey: false,
        holdsTrusteeShare: false,
        signerPubHex,
      });
    }
    if (req.method === 'POST' && url.pathname === '/sign') {
      if (!authorized(req, token)) return send(res, 401, { error: 'unauthorized' });
      let parsed: { messageHex?: unknown };
      try {
        parsed = JSON.parse(await readBody(req)) as { messageHex?: unknown };
      } catch {
        return send(res, 400, { error: 'bad json' });
      }
      const messageHex = parsed.messageHex;
      if (typeof messageHex !== 'string' || !/^[0-9a-f]+$/i.test(messageHex) || messageHex.length % 2 || messageHex.length > 1024) {
        return send(res, 400, { error: 'bad message' });
      }
      const message = hexToBytes(messageHex);
      let text: string;
      try {
        text = new TextDecoder('utf-8', { fatal: true }).decode(message);
      } catch {
        return send(res, 400, { error: 'bad message' });
      }
      if (text.length > 512 || (!text.startsWith('vvp-accept-v1|') && !text.startsWith('vvp-board-root-v1|'))) {
        return send(res, 403, { error: 'message is not a board signing request' });
      }
      return send(res, 200, { sigHex: bytesToHex(ed25519.sign(message, secret)) });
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
if (!bound || typeof bound === 'string') throw new Error('board signer did not bind');
const readyTmp = path.join(dir, 'ready.tmp');
writeFileSync(readyTmp, `${bound.port}\n`, { mode: 0o644 });
renameSync(readyTmp, path.join(dir, 'ready'));
process.stdout.write(`vvp-signer-listening ${bound.port}\n`);

function shutdown(): void {
  server.close(() => process.exit(0));
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
