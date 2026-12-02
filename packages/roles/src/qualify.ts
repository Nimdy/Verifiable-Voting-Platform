// Pedersen DKG, separate trustee processes, and bulletin-board inclusion.
// Synthetic data only. A passing run is not a production qualification.

import { spawn, type ChildProcess } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import { ed25519 } from '@noble/curves/ed25519';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, concatBytes, utf8ToBytes } from '@noble/hashes/utils';
import { G, N, mod, mul, pointFromHex, pointToHex } from '../../../reference/src/group.ts';
import { encrypt, discreteLog, type Ciphertext } from '../../../reference/src/elgamal.ts';
import { combineShares, lagrange0 } from '../../../reference/src/threshold.ts';
import { verifyDecryption } from '../../../reference/src/proofs.ts';
import {
  DurableBoard,
  acceptedButOmitted,
  conflictingHistory,
  consistencyProof,
  inclusionProof,
  merkleHash,
  signWitness,
  verifyConsistency,
  verifyWitness,
} from '../../host/src/board.ts';
import { boundaryNote, parseDeployment } from './config.ts';
import {
  Trustee,
  publicCeremonyView,
  runPedersenDkg,
  type Ceremony,
} from './pedersen-dkg.ts';
import { coordinatorKey, requestDecryption, runRemoteDkg, type CoordinatorKey } from './remote-dkg.ts';

let failed = 0;
async function check(name: string, fn: () => Promise<void> | void): Promise<void> {
  try {
    await fn();
    console.log('ok', name);
  } catch (err) {
    failed += 1;
    console.error('FAIL', name, err instanceof Error ? err.stack ?? err.message : err);
  }
}

function recover(ct: Ciphertext, parts: { index: number; d: ReturnType<typeof pointFromHex> }[]): number | null {
  try {
    return discreteLog(ct.b.subtract(combineShares(parts)), 8);
  } catch {
    return null;
  }
}

function decryptSubset(ceremony: Ceremony, indexes: number[], message: bigint): number | null {
  const pk = pointFromHex(ceremony.publicKey);
  const ct = encrypt(pk, message, 9n);
  const parts = indexes.map((index) => {
    const trustee = ceremony.trustees.find((item) => item.index === index);
    const vk = ceremony.verificationKeys.find((item) => item.index === index);
    if (!trustee || !vk) throw new Error(`missing trustee ${index}`);
    const opened = trustee.partialDecrypt(ct.a, pointFromHex(vk.verificationKey));
    assert.equal(verifyDecryption(ct.a, pointFromHex(vk.verificationKey), opened.d, opened.proof), true);
    return { index, d: opened.d };
  });
  return recover(ct, parts);
}

function jointScalar(ceremony: Ceremony, indexes: number[]): bigint {
  const shares = indexes.map((index) => {
    const trustee = ceremony.trustees.find((item) => item.index === index);
    if (!trustee) throw new Error(`missing trustee ${index}`);
    return { index, share: BigInt(trustee.persisted().share) };
  });
  let x = 0n;
  const set = shares.map((item) => item.index);
  for (const item of shares) x = mod(x + mod(item.share * lagrange0(item.index, set), N), N);
  return x;
}

const root = mkdtempSync(path.join(tmpdir(), 'vvp-roles-'));

await check('any two of three trustees decrypt and one does not', () => {
  const ceremony = runPedersenDkg(3, 2);
  assert.deepEqual(ceremony.qualified, [1, 2, 3]);
  assert.equal(decryptSubset(ceremony, [2, 3], 4n), 4);
  assert.notEqual(decryptSubset(ceremony, [3], 4n), 4);
  const x = jointScalar(ceremony, [1, 3]);
  assert.equal(pointToHex(mul(G, x)), ceremony.publicKey);
  const view = JSON.stringify(publicCeremonyView(ceremony));
  assert.equal(view.includes(x.toString(10)), false);
  for (const trustee of ceremony.trustees) {
    const stored = trustee.persisted();
    const residue = trustee.residual();
    assert.equal(residue.polynomial, false);
    assert.equal(residue.outgoing, 0);
    assert.equal(residue.received, 0);
    assert.equal(residue.seen, 0);
    assert.equal(residue.hasShare, true);
    assert.equal(Object.keys(trustee).some((key) => /secret|share|coeff/i.test(key)), false);
    assert.equal(view.includes(stored.share), false);
    assert.equal(view.includes(stored.signSecret), false);
    assert.notEqual(stored.share, x.toString(10));
  }
});

await check('a damaged share is repaired when the dealer opens the real evaluation', () => {
  const ceremony = runPedersenDkg(3, 2, { sealCorrupt: 2 });
  assert.deepEqual(ceremony.qualified, [1, 2, 3]);
  assert.deepEqual(ceremony.resolution.disqualifiedDealers, []);
  assert.equal(decryptSubset(ceremony, [1, 2], 1n), 1);
});

await check('a dealer who defends a bad share is excluded and the rest still decrypt', () => {
  const ceremony = runPedersenDkg(3, 2, { sealCorrupt: 2, defendLie: 2 });
  assert.deepEqual(ceremony.qualified, [1, 3]);
  assert.deepEqual(ceremony.resolution.disqualifiedDealers, [2]);
  const dropped = ceremony.trustees.find((item) => item.index === 2)!;
  assert.equal(dropped.residual().hasShare, false);
  assert.equal(dropped.holdsPolynomial(), false);
  assert.throws(() => dropped.persisted(), /nothing to persist/);
  assert.equal(decryptSubset(ceremony, [1, 3], 2n), 2);
});

await check('a false complaint removes the complainant, not the accused dealer', () => {
  const ceremony = runPedersenDkg(3, 2, { falseComplaint: { from: 3, against: 1 } });
  assert.deepEqual(ceremony.resolution.falseComplainants, [3]);
  assert.deepEqual(ceremony.qualified, [1, 2]);
  assert.equal(decryptSubset(ceremony, [1, 2], 3n), 3);
});

await check('commit-then-reveal rejects a swapped hash and a bad envelope signature', () => {
  const alone = new Trustee(1, 1, 1);
  alone.commit();
  assert.throws(() => alone.reveal([{ index: 1, hash: 'f'.repeat(64) }]), /commit-then-reveal mismatch/);
  const a = new Trustee(1, 2, 2);
  const b = new Trustee(2, 2, 2);
  const published = [{ index: 1, hash: a.commit() }, { index: 2, hash: b.commit() }];
  const revealed = [a.reveal(published), b.reveal(published)];
  const env = a.sealShare(2, b.boxPub);
  env.sig = `${env.sig.slice(0, 1) === 'a' ? 'b' : 'a'}${env.sig.slice(1)}`;
  assert.throws(
    () => b.ingest([env], revealed, new Map([[1, a.signPub]])),
    /signature rejected/,
  );
});

await check('loopback cannot be labeled as separate machines', () => {
  const shared = parseDeployment(JSON.parse(readFileSync(path.join(import.meta.dirname, '..', 'deploy.shared-host.example.json'), 'utf8')));
  assert.equal(shared.trustBoundary, 'shared-host');
  assert.match(boundaryNote('shared-host'), /shared host trust boundary/);
  assert.throws(() => parseDeployment({ ...shared, trustBoundary: 'separate-machine' }), /loopback/);
  const separate = parseDeployment(JSON.parse(readFileSync(path.join(import.meta.dirname, '..', 'deploy.separate-hosts.example.json'), 'utf8')));
  assert.equal(separate.trustBoundary, 'separate-machine');
  assert.equal(separate.trustees.length, 3);
  const coordinatorSrc = readFileSync(new URL('./remote-dkg.ts', import.meta.url), 'utf8');
  assert.equal(coordinatorSrc.includes('lagrange0'), false);
  assert.equal(coordinatorSrc.includes('ownShare'), false);
});

await check('RFC 6962 consistency, witness, and omission evidence', () => {
  const leaves = [0, 1, 2, 3, 4, 5, 6].map((i) => utf8ToBytes(`d${i}`));
  const leaf = (d: Uint8Array) => sha256(concatBytes(new Uint8Array([0x00]), d));
  const node = (left: Uint8Array, right: Uint8Array) => sha256(concatBytes(new Uint8Array([0x01]), left, right));
  const a = leaf(leaves[0]!);
  const b = leaf(leaves[1]!);
  const c = leaf(leaves[2]!);
  const d = leaf(leaves[3]!);
  const e = leaf(leaves[4]!);
  const f = leaf(leaves[5]!);
  const d6 = leaf(leaves[6]!);
  const g = node(a, b);
  const h = node(c, d);
  const i = node(e, f);
  const j = d6;
  const k = node(g, h);
  const l = node(i, j);
  const rootHash = node(k, l);
  const hex = (bytes: Uint8Array) => bytesToHex(bytes);
  assert.equal(hex(merkleHash(leaves)), hex(rootHash));
  assert.equal(hex(merkleHash(leaves.slice(0, 3))), hex(node(g, c)));
  assert.equal(hex(merkleHash(leaves.slice(0, 4))), hex(k));
  assert.equal(hex(merkleHash(leaves.slice(0, 6))), hex(node(k, i)));
  assert.deepEqual(consistencyProof(leaves, 3), [c, d, g, l].map(hex));
  assert.deepEqual(consistencyProof(leaves, 4), [hex(l)]);
  assert.deepEqual(consistencyProof(leaves, 6), [i, j, k].map(hex));
  assert.equal(verifyConsistency(3, 7, hex(node(g, c)), hex(rootHash), consistencyProof(leaves, 3)), true);
  assert.equal(verifyConsistency(4, 7, hex(k), hex(rootHash), consistencyProof(leaves, 4)), true);
  assert.equal(verifyConsistency(6, 7, hex(node(k, i)), hex(rootHash), consistencyProof(leaves, 6)), true);
  assert.equal(verifyConsistency(7, 7, hex(rootHash), hex(rootHash), []), true);
  assert.equal(verifyConsistency(7, 6, hex(rootHash), hex(rootHash), []), false);
  const broken = consistencyProof(leaves, 3);
  broken[0] = `${broken[0]!.slice(0, 1) === 'a' ? 'b' : 'a'}${broken[0]!.slice(1)}`;
  assert.equal(verifyConsistency(3, 7, hex(node(g, c)), hex(rootHash), broken), false);
  const steps = inclusionProof(leaves, 0);
  assert.deepEqual(steps.map((step) => step.hash), [b, h, l].map(hex));

  const boardPath = path.join(root, 'board.sqlite');
  const board = new DurableBoard(boardPath);
  const first = utf8ToBytes('first-ballot');
  const second = utf8ToBytes('second-ballot');
  const late = board.accept('ab'.repeat(32), 'm-late', second);
  const early = board.accept('cd'.repeat(32), 'a-early', first);
  assert.equal(DurableBoard.verifyAcceptance(early.hash, early.sigHex, early.signerPubHex), true);
  assert.throws(() => board.accept('ab'.repeat(32), 'z-other', utf8ToBytes('other')), /duplicate nullifier/);
  assert.equal(board.publishStaged(), 2);
  const published = board.payloads();
  assert.deepEqual(published.map((item) => new TextDecoder().decode(item)), ['first-ballot', 'second-ballot']);
  assert.equal(acceptedButOmitted(early.hash, early.sigHex, early.signerPubHex, published), false);
  const omitted = new DurableBoard(path.join(root, 'omit.sqlite'));
  const kept = omitted.accept('11'.repeat(32), 'a', utf8ToBytes('kept'));
  const dropped = omitted.accept('22'.repeat(32), 'b', utf8ToBytes('dropped'));
  omitted.db.prepare('DELETE FROM staged WHERE hash = ?').run(dropped.hash);
  omitted.publishStaged();
  assert.equal(acceptedButOmitted(dropped.hash, dropped.sigHex, dropped.signerPubHex, omitted.payloads()), true);
  assert.equal(acceptedButOmitted(kept.hash, kept.sigHex, kept.signerPubHex, omitted.payloads()), false);
  const anchoredAt = '2026-12-02T00:00:00.000Z';
  const signed = omitted.signRoot(anchoredAt);
  assert.equal(DurableBoard.verifySignedRoot(signed, anchoredAt), true);
  const witnessSecret = ed25519.utils.randomPrivateKey();
  const witnessed = signWitness(signed, anchoredAt, witnessSecret);
  assert.equal(verifyWitness(witnessed, anchoredAt), true);
  assert.notEqual(witnessed.witnessPubHex, signed.signerPubHex);
  assert.throws(() => signWitness(signed, anchoredAt, hexToSigner(signed.signerPubHex, omitted)), /witness key must differ/);
  const other = new DurableBoard(path.join(root, 'other.sqlite'));
  other.append(utf8ToBytes('different'));
  const otherSigned = other.signRoot(anchoredAt);
  assert.equal(conflictingHistory(
    { seq: signed.seq, root: signed.root, sigHex: signed.sigHex, signerPubHex: signed.signerPubHex },
    { seq: otherSigned.seq, root: otherSigned.root, sigHex: otherSigned.sigHex, signerPubHex: otherSigned.signerPubHex },
  ), signed.seq === otherSigned.seq && signed.root !== otherSigned.root);
  board.close();
  omitted.close();
  other.close();
});

function hexToSigner(pubHex: string, board: DurableBoard): Uint8Array {
  const secret = board.getMeta('signer_secret');
  if (!secret) throw new Error('missing board key');
  const bytes = Uint8Array.from(secret.match(/../g)!.map((byte) => parseInt(byte, 16)));
  assert.equal(bytesToHex(ed25519.getPublicKey(bytes)), pubHex);
  return bytes;
}

interface Running { url: string; child: ChildProcess; dir: string; log: () => string }

function spawnTrustee(dir: string): Promise<Running> {
  const tsx = path.join(import.meta.dirname, '..', 'node_modules', '.bin', 'tsx');
  const main = path.join(import.meta.dirname, 'trustee-main.ts');
  return new Promise((resolve, reject) => {
    const child = spawn(tsx, [main, '--dir', dir, '--port', '0'], {
      cwd: path.join(import.meta.dirname, '..'),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let text = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`trustee did not listen\n${text}`));
    }, 20000);
    const take = (chunk: Buffer) => {
      text += chunk.toString();
      const line = text.split('\n').find((item) => item.startsWith('vvp-trustee-listening '));
      if (!line) return;
      clearTimeout(timer);
      const port = Number(line.trim().split(' ').at(-1));
      resolve({ url: `http://127.0.0.1:${port}`, child, dir, log: () => text });
    };
    child.stdout!.on('data', take);
    child.stderr!.on('data', take);
    child.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`trustee exited ${code} before listening\n${text}`));
    });
  });
}

async function stop(running: Running | undefined): Promise<void> {
  if (!running || running.child.exitCode !== null) return;
  running.child.kill('SIGTERM');
  await new Promise((resolve) => setTimeout(resolve, 300));
  if (running.child.exitCode === null) running.child.kill('SIGKILL');
}

async function startTrio(label: string, coordinator: CoordinatorKey, faults: { index: number; sealCorrupt?: boolean; defendLie?: boolean }[] = []): Promise<Running[]> {
  const nodes: Running[] = [];
  for (let index = 1; index <= 3; index += 1) {
    const dir = path.join(root, `${label}-${index}`);
    mkdirSync(dir, { recursive: true });
    const fault = faults.find((item) => item.index === index);
    writeFileSync(path.join(dir, 'node.json'), JSON.stringify({
      index,
      n: 3,
      k: 2,
      boundary: 'shared-host',
      coordinatorPubs: [bytesToHex(coordinator.pub)],
      sealCorrupt: fault?.sealCorrupt === true,
      defendLie: fault?.defendLie === true,
    }));
    nodes.push(await spawnTrustee(dir));
  }
  return nodes;
}

await check('three processes decrypt without returning a scalar share', async () => {
  const coordinator = coordinatorKey();
  const boardSecret = ed25519.utils.randomPrivateKey();
  const boardPub = ed25519.getPublicKey(boardSecret);
  writeFileSync(path.join(root, 'board-signer.json'), JSON.stringify({ secret: bytesToHex(boardSecret) }), { mode: 0o600 });
  const nodes = await startTrio('honest', coordinator);
  try {
    const transcriptPath = path.join(root, 'honest-transcript.json');
    const ceremony = await runRemoteDkg(nodes.map((node) => node.url), 2, coordinator, transcriptPath);
    assert.deepEqual(ceremony.qualified, [1, 2, 3]);
    const transcript = readFileSync(transcriptPath, 'utf8');
    const pk = pointFromHex(ceremony.publicKey);
    const ct = encrypt(pk, 4n, 11n);
    const aHex = pointToHex(ct.a);
    const shares = [];
    for (const index of [2, 3]) {
      const node = nodes[index - 1]!;
      const health = await fetch(`${node.url}/health`).then((res) => res.json()) as { trustBoundary: string; trustBoundaryNote: string; holdsJointSecret: boolean; signPub: string };
      assert.equal(health.trustBoundary, 'shared-host');
      assert.match(health.trustBoundaryNote, /shared host trust boundary/);
      assert.equal(health.holdsJointSecret, false);
      const refused = await fetch(`${node.url}/share`, { method: 'POST' });
      assert.equal(refused.status, 403);
      const anonymous = await fetch(`${node.url}/decrypt`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ a: aHex }),
      });
      assert.equal(anonymous.status, 401);
      const opened = await requestDecryption(node.url, index, aHex, coordinator, health.signPub);
      const vk = pointFromHex(ceremony.verificationKeys.find((item) => item.index === index)!.verificationKey);
      const proof = {
        Tg: pointFromHex(opened.proof.Tg),
        Ta: pointFromHex(opened.proof.Ta),
        c: BigInt(opened.proof.c),
        s: BigInt(opened.proof.s),
      };
      assert.equal(verifyDecryption(ct.a, vk, pointFromHex(opened.d), proof), true);
      shares.push({ index, d: pointFromHex(opened.d) });
      const stored = JSON.parse(readFileSync(path.join(node.dir, 'share.json'), 'utf8')) as { share: string; signSecret: string };
      assert.equal(JSON.stringify(opened).includes(stored.share), false);
      assert.equal(transcript.includes(stored.share), false);
      assert.equal(transcript.includes(stored.signSecret), false);
      assert.equal(node.log().includes(stored.share), false);
      assert.equal(readFileSync(path.join(node.dir, 'share.json'), 'utf8').includes(bytesToHex(boardSecret)), false);
    }
    assert.equal(discreteLog(ct.b.subtract(combineShares(shares)), 8), 4);
    const only = shares.slice(1);
    assert.notEqual(recover(ct, only), 4);
    const files = nodes.map((node) => readFileSync(path.join(node.dir, 'share.json'), 'utf8'));
    assert.equal(files[0]!.includes(JSON.parse(files[1]!).share), false);
    assert.equal(files[1]!.includes(JSON.parse(files[2]!).share), false);
    const scalars = files.map((file) => ({ index: JSON.parse(file).index as number, share: BigInt(JSON.parse(file).share as string) }));
    let x = 0n;
    const set = [scalars[1]!.index, scalars[2]!.index];
    for (const item of [scalars[1]!, scalars[2]!]) x = mod(x + mod(item.share * lagrange0(item.index, set), N), N);
    assert.equal(pointToHex(mul(G, x)), ceremony.publicKey);
    assert.equal(transcript.includes(x.toString(10)), false);
    assert.equal(bytesToHex(boardPub), bytesToHex(ed25519.getPublicKey(boardSecret)));

    const replayBody = JSON.stringify({ a: aHex, nonce: '00'.repeat(16), signerPub: bytesToHex(coordinator.pub), sig: '11'.repeat(64) });
    const replay = await fetch(`${nodes[1]!.url}/decrypt`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: replayBody });
    assert.equal(replay.status, 401);
    await stop(nodes[1]);
    const restarted = await spawnTrustee(nodes[1]!.dir);
    nodes[1] = restarted;
    const health = await fetch(`${restarted.url}/health`).then((res) => res.json()) as { signPub: string; finalized: boolean };
    assert.equal(health.finalized, true);
    const again = await requestDecryption(restarted.url, 2, aHex, coordinator, health.signPub);
    assert.equal(again.d, shares[0]!.d.equals(pointFromHex(again.d)) ? pointToHex(shares[0]!.d) : again.d);
    const againPoint = pointFromHex(again.d);
    assert.equal(againPoint.equals(shares[0]!.d), true);
  } finally {
    await Promise.all(nodes.map((node) => stop(node)));
  }
});

await check('a remote dealer who lies in its defense is excluded', async () => {
  const coordinator = coordinatorKey();
  const nodes = await startTrio('fault', coordinator, [{ index: 2, sealCorrupt: true, defendLie: true }]);
  try {
    const ceremony = await runRemoteDkg(nodes.map((node) => node.url), 2, coordinator, path.join(root, 'fault-transcript.json'));
    assert.deepEqual(ceremony.qualified, [1, 3]);
    assert.equal(existsShare(nodes[1]!.dir), false);
    const pk = pointFromHex(ceremony.publicKey);
    const ct = encrypt(pk, 5n, 13n);
    const parts = [];
    for (const index of [1, 3]) {
      const node = nodes[index - 1]!;
      const health = await fetch(`${node.url}/health`).then((res) => res.json()) as { signPub: string };
      const opened = await requestDecryption(node.url, index, pointToHex(ct.a), coordinator, health.signPub);
      parts.push({ index, d: pointFromHex(opened.d) });
    }
    assert.equal(discreteLog(ct.b.subtract(combineShares(parts)), 8), 5);
  } finally {
    await Promise.all(nodes.map((node) => stop(node)));
  }
});

function existsShare(dir: string): boolean {
  try {
    readFileSync(path.join(dir, 'share.json'), 'utf8');
    return true;
  } catch {
    return false;
  }
}

rmSync(root, { recursive: true, force: true });
if (failed) {
  console.error(`${failed} failed`);
  process.exit(1);
}
console.log('roles qualify passed');
