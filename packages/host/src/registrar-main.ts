// Registrar process. It holds the roster database and the roll-signing key.
// It does not load a coordinator key, a trustee share, or the board signing
// key. The same user can still read sibling files on this kernel. This
// process does not open them, and that is not a separate trust boundary.
// Casting does not run here.

import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { ed25519 } from '@noble/curves/ed25519';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';
import { pointFromHex, pointToHex } from '../../../reference/src/group.ts';
import { canonicalRoll, rollSigningMessage, type RollVoter } from './roll-signature.ts';

function arg(name: string): string {
  const index = process.argv.indexOf(name);
  const value = index >= 0 ? process.argv[index + 1] : undefined;
  if (!value) throw new Error(`missing ${name}`);
  return value;
}

function sha256hex(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > 65536) {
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

function meta(db: DatabaseSync, key: string): string | undefined {
  const row = db.prepare('SELECT v FROM meta WHERE k = ?').get(key) as { v: string } | undefined;
  return row?.v;
}

function setMeta(db: DatabaseSync, key: string, value: string): void {
  db.prepare('INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v').run(key, value);
}

function claimed(db: DatabaseSync): RollVoter[] {
  const rows = db.prepare('SELECT voter_id AS voterId, credential_pub AS credentialPub FROM voters WHERE credential_pub IS NOT NULL').all() as RollVoter[];
  return rows;
}

const dir = path.resolve(arg('--dir'));
const requested = Number(arg('--port'));
if (!Number.isInteger(requested) || requested < 0 || requested > 65535) throw new Error('bad port');

const tokenPath = path.join(dir, 'auth.token');
if (!existsSync(tokenPath)) {
  mkdirSync(dir, { recursive: true });
  writeFileSync(tokenPath, `${randomBytes(32).toString('hex')}\n`, { mode: 0o600 });
  chmodSync(tokenPath, 0o600);
}
const token = readFileSync(tokenPath, 'utf8').trim();
if (!/^[0-9a-f]{64}$/.test(token)) throw new Error('registrar auth token is malformed');

const keyPath = path.join(dir, 'registrar.key');
if (!existsSync(keyPath)) {
  const created = ed25519.utils.randomPrivateKey();
  writeFileSync(keyPath, `${bytesToHex(created)}\n`, { mode: 0o600 });
}
const secret = hexToBytes(readFileSync(keyPath, 'utf8').trim());
if (secret.length !== 32) throw new Error('registrar key is malformed');
const registrarPubHex = bytesToHex(ed25519.getPublicKey(secret));

const db = new DatabaseSync(path.join(dir, 'registrar.sqlite'));
db.exec(`
  CREATE TABLE IF NOT EXISTS voters (
    voter_id TEXT PRIMARY KEY,
    pickup_hash TEXT NOT NULL,
    credential_pub TEXT
  );
  CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
`);

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (req.method === 'GET' && url.pathname === '/health') {
      return send(res, 200, {
        ok: true,
        role: 'registrar',
        holdsCoordinatorKey: false,
        holdsTrusteeShare: false,
        holdsBoardSigner: false,
        registrarPubHex,
      });
    }
    if (req.method !== 'POST' || !authorized(req, token)) return send(res, 401, { error: 'unauthorized' });
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(await readBody(req)) as Record<string, unknown>;
    } catch {
      return send(res, 400, { error: 'bad json' });
    }
    const frozen = meta(db, 'frozen') === '1';
    if (url.pathname === '/enroll') {
      if (frozen) return send(res, 409, { error: 'roll is frozen' });
      const voterIds = parsed.voterIds;
      if (!Array.isArray(voterIds) || voterIds.some((id) => typeof id !== 'string')) return send(res, 400, { error: 'bad voter id' });
      for (const voterId of voterIds) {
        if (!/^[A-Za-z0-9._:-]{1,64}$/.test(voterId)) return send(res, 400, { error: `bad voter id ${voterId}` });
      }
      const voters: { voterId: string; pickupToken: string }[] = [];
      db.exec('BEGIN');
      try {
        const ins = db.prepare('INSERT INTO voters (voter_id, pickup_hash) VALUES (?, ?)');
        for (const voterId of voterIds as string[]) {
          const pickupToken = randomBytes(16).toString('hex');
          ins.run(voterId, sha256hex(pickupToken));
          voters.push({ voterId, pickupToken });
        }
        db.exec('COMMIT');
      } catch (err) {
        db.exec('ROLLBACK');
        const message = err instanceof Error && /UNIQUE/i.test(err.message) ? 'voter already enrolled' : err;
        throw message instanceof Error ? message : new Error(String(message));
      }
      return send(res, 200, { voters });
    }
    if (url.pathname === '/claim') {
      if (frozen) return send(res, 409, { error: 'roll is frozen' });
      const voterId = parsed.voterId;
      const pickupToken = parsed.pickupToken;
      const credentialPub = parsed.credentialPub;
      if (typeof voterId !== 'string' || typeof pickupToken !== 'string' || typeof credentialPub !== 'string') {
        return send(res, 400, { error: 'bad claim' });
      }
      let canonicalPub: string;
      try {
        canonicalPub = pointToHex(pointFromHex(credentialPub));
      } catch {
        return send(res, 400, { error: 'credential public key rejected' });
      }
      const row = db.prepare('SELECT pickup_hash, credential_pub FROM voters WHERE voter_id = ?').get(voterId) as { pickup_hash: string; credential_pub: string | null } | undefined;
      if (!row) return send(res, 400, { error: 'unknown voter' });
      if (row.credential_pub) return send(res, 400, { error: 'credential already claimed' });
      if (row.pickup_hash !== sha256hex(pickupToken)) return send(res, 400, { error: 'pickup token rejected' });
      const dup = db.prepare('SELECT 1 AS x FROM voters WHERE credential_pub = ?').get(canonicalPub) as { x: number } | undefined;
      if (dup) return send(res, 400, { error: 'credential public key already enrolled' });
      db.prepare('UPDATE voters SET credential_pub = ? WHERE voter_id = ?').run(canonicalPub, voterId);
      return send(res, 200, { credentialPub: canonicalPub });
    }
    if (url.pathname === '/freeze') {
      const voters = claimed(db);
      if (voters.length < 1) return send(res, 400, { error: 'registration is empty' });
      const canon = canonicalRoll(voters);
      if (frozen) {
        const previous = meta(db, 'roll_voters');
        if (previous !== JSON.stringify(canon.voters)) return send(res, 409, { error: 'roll changed after freeze' });
        return send(res, 200, {
          pubs: canon.pubs,
          voters: canon.voters,
          sigHex: meta(db, 'roll_sig'),
          registrarPubHex,
        });
      }
      const sigHex = bytesToHex(ed25519.sign(rollSigningMessage(canon.voters), secret));
      setMeta(db, 'frozen', '1');
      setMeta(db, 'roll_voters', JSON.stringify(canon.voters));
      setMeta(db, 'roll_sig', sigHex);
      return send(res, 200, { pubs: canon.pubs, voters: canon.voters, sigHex, registrarPubHex });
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
if (!bound || typeof bound === 'string') throw new Error('registrar did not bind');
const readyTmp = path.join(dir, 'ready.tmp');
writeFileSync(readyTmp, `${bound.port}\n`, { mode: 0o644 });
renameSync(readyTmp, path.join(dir, 'ready'));
process.stdout.write(`vvp-registrar-listening ${bound.port}\n`);

function shutdown(): void {
  server.close(() => {
    db.close();
    process.exit(0);
  });
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
