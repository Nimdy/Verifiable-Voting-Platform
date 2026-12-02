// One trustee process. The scalar share stays in this process and is not an API.
// Peer commands are ed25519-authenticated. A decryption request is accepted
// only from a coordinator public key named in this process's directory.

import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { ed25519 } from '@noble/curves/ed25519';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils';
import { pointFromHex, pointToHex, scalarFromDecimal, type Point } from '../../../reference/src/group.ts';
import { proveDecryption, verifyDecryption, type DecProof } from '../../../reference/src/proofs.ts';
import { decryptionShare } from '../../../reference/src/elgamal.ts';
import { canonicalJson } from './canon.ts';
import { boundaryNote } from './config.ts';
import {
  Trustee,
  type Defense,
  type Envelope,
  type PublicDealer,
} from './pedersen-dkg.ts';

interface NodeConfig {
  index: number;
  n: number;
  k: number;
  boundary: 'shared-host' | 'separate-machine';
  coordinatorPubs: string[];
  sealCorrupt?: boolean;
  defendLie?: boolean;
}

interface Peer {
  index: number;
  url: string;
  boxPub: string;
  signPub: string;
}

export interface TrusteeRecord {
  index: number;
  share: string;
  verificationKey: string;
  signSecret: string;
  signPub: string;
  coordinatorPubs: string[];
}

interface ResolutionRow {
  from: number;
  against: number;
  matchesCommitments: boolean;
  equalsOpened: boolean;
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk) => chunks.push(chunk as Buffer));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function send(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(JSON.stringify(body));
}

function wireProof(proof: DecProof) {
  return { Tg: pointToHex(proof.Tg), Ta: pointToHex(proof.Ta), c: proof.c.toString(10), s: proof.s.toString(10) };
}

function partialDecrypt(share: bigint, vk: Point, a: Point): { d: Point; proof: DecProof } {
  const d = decryptionShare(a, share);
  const proof = proveDecryption(a, vk, d, share);
  if (!verifyDecryption(a, vk, d, proof)) throw new Error('decryption proof failed');
  return { d, proof };
}

function commandMessage(payload: unknown): Uint8Array {
  return utf8ToBytes(`vvp-dkg-cmd-v1|${canonicalJson(payload)}`);
}

export function startTrusteeHttp(dir: string, port: number): Promise<{ port: number; close: () => Promise<void> }> {
  mkdirSync(dir, { recursive: true });
  const config = JSON.parse(readFileSync(path.join(dir, 'node.json'), 'utf8')) as NodeConfig;
  if (!Array.isArray(config.coordinatorPubs) || config.coordinatorPubs.length === 0) {
    throw new Error('trustee requires an allow-list of coordinator keys');
  }
  const coordinatorPubs = new Map(config.coordinatorPubs.map((hex) => [hex, hexToBytes(hex)]));
  const noncePath = path.join(dir, 'nonces.txt');
  const usedNonces = new Set<string>(existsSync(noncePath) ? readFileSync(noncePath, 'utf8').split('\n').filter(Boolean) : []);
  const sharePath = path.join(dir, 'share.json');
  let record: TrusteeRecord | null = existsSync(sharePath) ? JSON.parse(readFileSync(sharePath, 'utf8')) as TrusteeRecord : null;
  let trustee: Trustee | null = record ? null : new Trustee(config.index, config.n, config.k, {
    sealCorrupt: config.sealCorrupt === true,
    defendLie: config.defendLie === true,
  });
  let peers: Peer[] = [];
  let revealedSelf: PublicDealer | null = null;
  let revealedAll: PublicDealer[] = [];
  const resolutions: ResolutionRow[] = [];
  let envelopesIn = 0;
  let erased = false;

  function signPubHex(): string {
    if (record) return record.signPub;
    return bytesToHex(trustee!.signPub);
  }

  function authed(bodyText: string): unknown {
    const wrapped = JSON.parse(bodyText || '{}') as { payload?: unknown; signerPub?: string; sig?: string };
    if (!wrapped.signerPub || !wrapped.sig || !coordinatorPubs.has(wrapped.signerPub)) {
      throw Object.assign(new Error('coordinator signature rejected'), { status: 401 });
    }
    const ok = ed25519.verify(hexToBytes(wrapped.sig), commandMessage(wrapped.payload), coordinatorPubs.get(wrapped.signerPub)!);
    if (!ok) throw Object.assign(new Error('coordinator signature rejected'), { status: 401 });
    return wrapped.payload;
  }

  async function postJson(url: string, payload: unknown): Promise<unknown> {
    const response = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const json = await response.json() as { error?: string };
    if (!response.ok) throw new Error(json.error ?? `peer rejected the message (${response.status})`);
    return json;
  }

  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (req.method === 'GET' && url.pathname === '/health') {
        return send(res, 200, {
          role: 'trustee',
          index: config.index,
          trustBoundary: config.boundary,
          trustBoundaryNote: boundaryNote(config.boundary),
          holdsJointSecret: false,
          finalized: record !== null,
          disqualified: erased,
          signPub: signPubHex(),
        });
      }
      if (req.method === 'GET' && url.pathname === '/dkg/status') {
        return send(res, 200, {
          envelopes: envelopesIn,
          complaints: trustee?.complaints ?? [],
          resolutions,
        });
      }
      if (req.method === 'GET' && url.pathname === '/dkg/complaints') {
        return send(res, 200, { complaints: trustee?.complaints ?? [] });
      }
      if (req.method === 'GET' && url.pathname === '/dkg/resolutions') {
        return send(res, 200, { resolutions });
      }
      if (req.method === 'POST' && url.pathname === '/share') {
        return send(res, 403, { error: 'the scalar share is not an API' });
      }
      if (req.method === 'POST' && url.pathname === '/decrypt') {
        if (!record) return send(res, 409, { error: 'trustee has no share yet' });
        const body = JSON.parse(await readBody(req) || '{}') as { a?: string; nonce?: string; sig?: string; signerPub?: string };
        if (!body.a || !body.nonce || !body.sig || !body.signerPub) return send(res, 401, { error: 'missing authentication' });
        const pub = coordinatorPubs.get(body.signerPub);
        const msg = utf8ToBytes(`vvp-decrypt-req-v1|${config.index}|${body.a}|${body.nonce}`);
        if (!pub || !ed25519.verify(hexToBytes(body.sig), msg, pub)) return send(res, 401, { error: 'coordinator signature rejected' });
        if (usedNonces.has(body.nonce)) return send(res, 401, { error: 'nonce already used' });
        usedNonces.add(body.nonce);
        appendFileSync(noncePath, `${body.nonce}\n`, { mode: 0o600 });
        const opened = partialDecrypt(BigInt(record.share), pointFromHex(record.verificationKey), pointFromHex(body.a));
        const payload = { d: pointToHex(opened.d), proof: wireProof(opened.proof) };
        const responseMsg = utf8ToBytes(`vvp-decrypt-res-v1|${body.a}|${payload.d}|${payload.proof.Tg}|${payload.proof.Ta}|${payload.proof.c}|${payload.proof.s}`);
        const sig = bytesToHex(ed25519.sign(responseMsg, hexToBytes(record.signSecret)));
        const response = { ...payload, sig };
        if (JSON.stringify(response).includes(JSON.stringify(record.share))) {
          return send(res, 500, { error: 'refusing to emit the scalar share' });
        }
        return send(res, 200, response);
      }
      if (req.method === 'POST' && url.pathname === '/dkg/envelope') {
        if (!trustee) return send(res, 409, { error: 'ceremony is already finished' });
        const env = JSON.parse(await readBody(req) || '{}') as Envelope;
        const peer = peers.find((item) => item.index === env.from);
        if (!peer) return send(res, 401, { error: 'envelope signer is not a peer' });
        trustee.ingest([env], revealedAll, new Map([[env.from, hexToBytes(peer.signPub)]]));
        envelopesIn += 1;
        return send(res, 200, { ok: true });
      }
      if (req.method === 'POST' && url.pathname === '/dkg/defense') {
        if (!trustee) return send(res, 409, { error: 'ceremony is already finished' });
        const defense = JSON.parse(await readBody(req) || '{}') as Defense;
        const peer = peers.find((item) => item.index === defense.from);
        const row = revealedAll.find((item) => item.index === defense.from);
        if (!peer || !row) return send(res, 401, { error: 'defense signer is not a peer' });
        const verdict = trustee.receiveDefense(defense, hexToBytes(peer.signPub), row.commitments);
        resolutions.push({ from: defense.to, against: defense.from, ...verdict });
        return send(res, 200, { ok: true });
      }

      const payload = authed(await readBody(req));
      if (!trustee && url.pathname.startsWith('/dkg/') && url.pathname !== '/dkg/erase') {
        return send(res, 409, { error: 'ceremony is already finished' });
      }
      if (req.method === 'POST' && url.pathname === '/dkg/commit') {
        const hash = trustee!.commit();
        return send(res, 200, {
          index: config.index,
          hash,
          boxPub: bytesToHex(trustee!.boxPub),
          signPub: bytesToHex(trustee!.signPub),
        });
      }
      if (req.method === 'POST' && url.pathname === '/dkg/reveal') {
        const published = (payload as { published?: { index: number; hash: string }[] }).published ?? [];
        revealedSelf = trustee!.reveal(published);
        return send(res, 200, revealedSelf);
      }
      if (req.method === 'POST' && url.pathname === '/dkg/peers') {
        const body = payload as { peers?: Peer[]; revealed?: PublicDealer[] };
        peers = body.peers ?? [];
        revealedAll = body.revealed ?? [];
        return send(res, 200, { peers: peers.length });
      }
      if (req.method === 'POST' && url.pathname === '/dkg/dispatch') {
        let sent = 0;
        for (const peer of peers) {
          if (peer.index === config.index) continue;
          const env = trustee!.sealShare(peer.index, hexToBytes(peer.boxPub));
          await postJson(`${peer.url}/dkg/envelope`, env);
          sent += 1;
        }
        return send(res, 200, { sent });
      }
      if (req.method === 'POST' && url.pathname === '/dkg/open') {
        const body = payload as { toIndex?: number; recipientUrl?: string };
        if (!body.toIndex || !body.recipientUrl) return send(res, 400, { error: 'missing defense target' });
        const allowed = peers.some((peer) => peer.url === body.recipientUrl && peer.index === body.toIndex);
        if (!allowed) return send(res, 401, { error: 'defense target is not an allowed peer' });
        const defense = trustee!.defend(body.toIndex);
        await postJson(`${body.recipientUrl}/dkg/defense`, defense);
        return send(res, 200, { delivered: true });
      }
      if (req.method === 'POST' && url.pathname === '/dkg/finalize') {
        const body = payload as { qualified?: number[]; revealed?: PublicDealer[] };
        const qualified = body.qualified ?? [];
        for (const complaint of trustee!.complaints) {
          const verdict = resolutions.find((item) => item.from === config.index && item.against === complaint.against);
          if (!verdict) throw new Error('complaint has no defense');
          if (!verdict.matchesCommitments && qualified.includes(complaint.against)) {
            throw new Error('qualified set keeps a dealer whose opening failed');
          }
          if (verdict.matchesCommitments && verdict.equalsOpened && qualified.includes(config.index)) {
            throw new Error('a false complaint keeps its author qualified');
          }
        }
        const done = trustee!.finalize(qualified, body.revealed ?? []);
        const stored: TrusteeRecord = {
          ...trustee!.persisted(),
          verificationKey: done.verificationKey,
          coordinatorPubs: config.coordinatorPubs,
        };
        writeFileSync(sharePath, `${JSON.stringify(stored)}\n`, { mode: 0o600 });
        record = stored;
        const response = {
          index: done.index,
          verificationKey: done.verificationKey,
          pok: done.pok,
          jointCommitments: done.jointCommitments,
        };
        if (JSON.stringify(response).includes(JSON.stringify(stored.share))) {
          return send(res, 500, { error: 'refusing to emit the scalar share' });
        }
        trustee = null;
        return send(res, 200, response);
      }
      if (req.method === 'POST' && url.pathname === '/dkg/erase') {
        trustee?.erase();
        trustee = null;
        erased = true;
        return send(res, 200, { erased: true });
      }
      return send(res, 404, { error: 'not found' });
    } catch (err) {
      const status = err && typeof err === 'object' && 'status' in err ? Number((err as { status: number }).status) : 400;
      return send(res, status, { error: err instanceof Error ? err.message : 'error' });
    }
  });

  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, process.env.VVP_BIND ?? '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        port: typeof addr === 'object' && addr ? addr.port : port,
        close: () => new Promise((done, fail) => server.close((err) => (err ? fail(err) : done()))),
      });
    });
  });
}

export function decryptResponseMessage(a: string, d: string, proof: { Tg: string; Ta: string; c: string; s: string }): Uint8Array {
  return utf8ToBytes(`vvp-decrypt-res-v1|${a}|${d}|${proof.Tg}|${proof.Ta}|${proof.c}|${proof.s}`);
}

export function parseShareDecimal(value: string): bigint {
  return scalarFromDecimal(value);
}
