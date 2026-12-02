// Coordinator side of Pedersen DKG. This module routes public messages and
// decryption shares. It does not import a share, a polynomial, or Lagrange
// reconstruction of the joint scalar.

import { writeFileSync } from 'node:fs';
import { ed25519 } from '@noble/curves/ed25519';
import { bytesToHex, hexToBytes, randomBytes, utf8ToBytes } from '@noble/hashes/utils';
import { pointFromHex } from '../../../reference/src/group.ts';
import { canonicalJson } from './canon.ts';
import { verifyShareKnowledge, type PublicDealer, type SharePok } from './pedersen-dkg.ts';
import { decryptResponseMessage } from './trustee-http.ts';

export interface CoordinatorKey { secret: Uint8Array; pub: Uint8Array }

export function coordinatorKey(): CoordinatorKey {
  const secret = ed25519.utils.randomPrivateKey();
  return { secret, pub: ed25519.getPublicKey(secret) };
}

interface CommitRow { index: number; url: string; hash: string; boxPub: string; signPub: string }

export interface RemoteCeremony {
  qualified: number[];
  publicKey: string;
  jointCommitments: string[];
  verificationKeys: { index: number; verificationKey: string; pok: SharePok }[];
  transcript: unknown[];
}

async function post(url: string, coordinator: CoordinatorKey, payload: unknown): Promise<Record<string, unknown>> {
  const body = {
    payload,
    signerPub: bytesToHex(coordinator.pub),
    sig: bytesToHex(ed25519.sign(utf8ToBytes(`vvp-dkg-cmd-v1|${canonicalJson(payload)}`), coordinator.secret)),
  };
  const response = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  const json = await response.json() as Record<string, unknown>;
  if (!response.ok) throw new Error(`${url} ${response.status} ${String(json.error ?? 'error')}`);
  return json;
}

async function get(url: string): Promise<Record<string, unknown>> {
  const response = await fetch(url);
  const json = await response.json() as Record<string, unknown>;
  if (!response.ok) throw new Error(`${url} ${response.status} ${String(json.error ?? 'error')}`);
  return json;
}

export async function runRemoteDkg(urls: string[], k: number, coordinator: CoordinatorKey, transcriptPath: string): Promise<RemoteCeremony> {
  const transcript: unknown[] = [];
  const note = (entry: unknown) => { transcript.push(entry); };
  const commits: CommitRow[] = [];
  for (const url of urls) {
    const row = await post(`${url}/dkg/commit`, coordinator, {});
    const commit = {
      index: Number(row.index),
      url,
      hash: String(row.hash),
      boxPub: String(row.boxPub),
      signPub: String(row.signPub),
    };
    commits.push(commit);
    note({ commit });
  }
  commits.sort((a, b) => a.index - b.index);
  const published = commits.map((row) => ({ index: row.index, hash: row.hash }));
  const revealed: PublicDealer[] = [];
  for (const row of commits) {
    const opened = await post(`${row.url}/dkg/reveal`, coordinator, { published });
    const dealer = { index: Number(opened.index), commitments: opened.commitments as string[] };
    revealed.push(dealer);
    note({ revealed: dealer });
  }
  const peers = commits.map((row) => ({ index: row.index, url: row.url, boxPub: row.boxPub, signPub: row.signPub }));
  for (const row of commits) {
    const ack = await post(`${row.url}/dkg/peers`, coordinator, { peers, revealed });
    note({ peers: row.index, count: ack.peers });
  }
  for (const row of commits) {
    const sent = await post(`${row.url}/dkg/dispatch`, coordinator, {});
    note({ dispatch: row.index, sent: sent.sent });
  }
  const complaints: { from: number; against: number; dealerUrl: string; recipientUrl: string }[] = [];
  for (const row of commits) {
    const body = await get(`${row.url}/dkg/complaints`);
    for (const complaint of body.complaints as { from: number; against: number }[]) {
      const dealer = commits.find((item) => item.index === complaint.against);
      if (!dealer) throw new Error('complaint names an unknown dealer');
      complaints.push({ ...complaint, dealerUrl: dealer.url, recipientUrl: row.url });
    }
  }
  note({ complaints: complaints.map(({ from, against }) => ({ from, against })) });
  for (const complaint of complaints) {
    await post(`${complaint.dealerUrl}/dkg/open`, coordinator, { toIndex: complaint.from, recipientUrl: complaint.recipientUrl });
  }
  const verdicts: { from: number; against: number; matchesCommitments: boolean; equalsOpened: boolean }[] = [];
  for (const row of commits) {
    const body = await get(`${row.url}/dkg/resolutions`);
    for (const verdict of body.resolutions as typeof verdicts) verdicts.push(verdict);
  }
  note({ verdicts });
  const banned = new Set<number>();
  for (const complaint of complaints) {
    const verdict = verdicts.find((item) => item.from === complaint.from && item.against === complaint.against);
    if (!verdict || !verdict.matchesCommitments) banned.add(complaint.against);
    else if (verdict.equalsOpened) banned.add(complaint.from);
  }
  const qualified = commits.map((row) => row.index).filter((index) => !banned.has(index));
  if (qualified.length < k) throw new Error('fewer than k qualified dealers');
  note({ qualified });
  const done = [];
  for (const row of commits) {
    if (!qualified.includes(row.index)) {
      await post(`${row.url}/dkg/erase`, coordinator, {});
      note({ erased: row.index });
      continue;
    }
    const result = await post(`${row.url}/dkg/finalize`, coordinator, { qualified, revealed });
    const pok = result.pok as SharePok;
    if (!verifyShareKnowledge(pointFromHex(String(result.verificationKey)), pok)) throw new Error('proof of knowledge failed');
    done.push({
      index: Number(result.index),
      verificationKey: String(result.verificationKey),
      pok,
      jointCommitments: result.jointCommitments as string[],
    });
    note({ finalized: { index: result.index, verificationKey: result.verificationKey, jointCommitments: result.jointCommitments } });
  }
  const joint = done[0]?.jointCommitments;
  if (!joint) throw new Error('no qualified dealer finalized');
  for (const row of done) {
    if (row.jointCommitments.join() !== joint.join()) throw new Error('trustees disagree on the joint key');
  }
  const ceremony: RemoteCeremony = {
    qualified,
    publicKey: joint[0]!,
    jointCommitments: joint,
    verificationKeys: done.map((row) => ({ index: row.index, verificationKey: row.verificationKey, pok: row.pok })),
    transcript,
  };
  writeFileSync(transcriptPath, `${JSON.stringify(ceremony)}\n`, { mode: 0o644 });
  return ceremony;
}

export interface DecryptShare {
  index: number;
  d: string;
  proof: { Tg: string; Ta: string; c: string; s: string };
  sig: string;
  signPub: string;
}

export async function requestDecryption(url: string, index: number, aHex: string, coordinator: CoordinatorKey, signPub: string): Promise<DecryptShare> {
  const nonce = bytesToHex(randomBytes(16));
  const msg = utf8ToBytes(`vvp-decrypt-req-v1|${index}|${aHex}|${nonce}`);
  const response = await fetch(`${url}/decrypt`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      a: aHex,
      nonce,
      signerPub: bytesToHex(coordinator.pub),
      sig: bytesToHex(ed25519.sign(msg, coordinator.secret)),
    }),
  });
  const json = await response.json() as DecryptShare & { error?: string };
  if (!response.ok) throw new Error(json.error ?? 'decrypt rejected');
  const proof = json.proof;
  const signed = decryptResponseMessage(aHex, json.d, proof);
  if (!ed25519.verify(hexToBytes(json.sig), signed, hexToBytes(signPub))) throw new Error('trustee response signature rejected');
  return { index, d: json.d, proof, sig: json.sig, signPub };
}
