import { cpSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { ed25519 } from '@noble/curves/ed25519';
import { secp256k1 } from '@noble/curves/secp256k1';
import { issueCredential } from '../../../reference/src/credentials.ts';
import { encryptSelection } from '../../../reference/src/election.ts';
import { encryptRanking, rankedSigningBytes } from '../../../reference/src/ranked.ts';
import { sign } from '../../../reference/src/credentials.ts';
import { electionContext, signingBytes } from '../../../reference/src/codec.ts';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';
import { G, mul, pointFromHex, pointToHex } from '../../../reference/src/group.ts';
import { logHead, verifyRootAnchored } from '../../../reference/src/anchorlog.ts';
import type { BitProof, SumProof } from '../../../reference/src/proofs.ts';
import { coordinatorKey } from '../../roles/src/remote-dkg.ts';
import { spawnPreparedTrustee, stopLive, writeTrusteeNode, type LiveTrustee } from './remote-trustees.ts';
import { bravoBallotPolling, makeManifest, representativeSample, toArloManifestCsv } from '../../../reference/src/rla.ts';
import { acceptedButOmitted, consistencyProof, merkleHash, verifyConsistency, verifyInclusion, inclusionProof, conflictingHistory, signWitness, verifyWitnessRecord, DurableBoard } from './board.ts';
import { assertTransition } from './lifecycle.ts';
import { ballotIdOf, ElectionHost, type CastBodyIn } from './service.ts';
import { GovernanceBook, LAB_DOMAIN, LocalSettlement, referenceEtherMail, signVote, snapshotId, verifyVote, votingPower, type Balance } from './governance-eip712.ts';
import { signerPid, signerPort, stopSigner } from './remote-signer.ts';
import { registrarPid, registrarPort, stopRegistrar } from './remote-registrar.ts';
import { castingPid, castingPort, stopCasting } from './remote-casting.ts';

let failed = 0;
const check = (name: string, fn: () => void) => {
  try { fn(); console.log('ok', name); }
  catch (err) { failed++; console.error('FAIL', name, err instanceof Error ? err.message : err); }
};

const dir = mkdtempSync(path.join(tmpdir(), 'vvp-host-'));
const host = new ElectionHost(dir);
const outside: LiveTrustee[] = [];

try {
check('illegal phase skip is rejected', () => {
  assert.throws(() => assertTransition('draft', 'casting'), /illegal transition/);
});

check('operational crypto takes caller randomness and does not read a seed', () => {
  const root = path.resolve(import.meta.dirname, '../../..');
  const rust = readFileSync(path.join(root, 'crates/vvp-crypto/src/lib.rs'), 'utf8');
  const wasm = readFileSync(path.join(root, 'crates/vvp-crypto-wasm/src/lib.rs'), 'utf8');
  const browser = readFileSync(path.join(root, 'apps/platform/src/wasm-crypto.ts'), 'utf8');
  const group = readFileSync(path.join(root, 'reference/src/group.ts'), 'utf8');
  const research = readFileSync(path.join(root, 'packages/research/src/experiments.mjs'), 'utf8');
  for (const source of [rust, wasm]) {
    assert.equal(/OsRng|thread_rng|from_seed|SeedableRng/.test(source), false);
  }
  assert.match(rust, /Callers pass the 64-byte blocks|never drawn inside the crate|caller randomness/);
  assert.match(wasm, /does not read the operating system random-number generator/);
  assert.match(browser, /crypto\.getRandomValues is missing/);
  assert.match(browser, /getRandomValues\(bytes\)/);
  assert.match(group, /randomBytes\(64\)/);
  assert.equal(/Math\.random|from_seed/.test(browser + group), false);
  assert.match(research, /usesSeedForSecrets is true/);
  assert.match(research, /must not be secret material/);
});

check('merkle inclusion round-trip and a mutated leaf fails', () => {
  const leaves = [Uint8Array.of(1, 2), Uint8Array.of(3), Uint8Array.of(9, 9, 9)];
  const root = Buffer.from(merkleHash(leaves)).toString('hex');
  const proof = inclusionProof(leaves, 1);
  assert.equal(verifyInclusion(leaves[1]!, 1, proof, root, leaves.length), true);
  assert.equal(verifyInclusion(Uint8Array.of(4), 1, proof, root, leaves.length), false);
});

check('larger irregular histories stay consistent with a witnessed prefix', () => {
  // An inclusion proof shows one leaf. It does not show that the tree is complete.
  const all = Array.from({ length: 100 }, (_, i) => Uint8Array.of(i & 255, (i >>> 8) & 255, (i * 17) & 255));
  const sizes = [1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 31, 32, 100];
  for (const n of sizes) {
    const slice = all.slice(0, n);
    const root = bytesToHex(merkleHash(slice));
    const indexes = n === 1 ? [0] : [0, 1, n - 1, Math.floor(n / 2)];
    for (const index of indexes) {
      const proof = inclusionProof(slice, index);
      assert.equal(verifyInclusion(slice[index]!, index, proof, root, n), true, `include ${n}:${index}`);
      assert.equal(verifyInclusion(Uint8Array.of(0xff), index, proof, root, n), false, `mutate ${n}:${index}`);
    }
    if (n > 1) {
      assert.equal(verifyInclusion(slice[n - 1]!, n - 1, inclusionProof(slice, n - 1), root, n - 1), false, `bound ${n}`);
      const prefixRoot = bytesToHex(merkleHash(slice.slice(0, n - 1)));
      assert.equal(verifyInclusion(slice[0]!, 0, inclusionProof(slice, 0), prefixRoot, n), false, `prefix ${n}`);
    }
  }
  const pairs: [number, number][] = [[1, 8], [3, 9], [4, 7], [7, 15], [8, 9], [15, 16], [16, 17], [31, 32], [32, 100], [9, 31], [1, 100]];
  for (const [m, n] of pairs) {
    const full = all.slice(0, n);
    const oldRoot = bytesToHex(merkleHash(full.slice(0, m)));
    const newRoot = bytesToHex(merkleHash(full));
    const proof = consistencyProof(full, m);
    assert.equal(verifyConsistency(m, n, oldRoot, newRoot, proof), true, `${m}->${n}`);
    const swapped = bytesToHex(merkleHash([...full.slice(1), full[0]!]));
    assert.equal(verifyConsistency(m, n, oldRoot, swapped, proof), false, `swap ${m}->${n}`);
  }
  const same = all.slice(0, 8);
  const sameRoot = bytesToHex(merkleHash(same));
  assert.equal(verifyConsistency(8, 8, sameRoot, sameRoot, []), true);
  assert.equal(conflictingHistory(
    { seq: 8, root: sameRoot, sigHex: 'aa', signerPubHex: 'bb' },
    { seq: 8, root: bytesToHex(merkleHash(all.slice(0, 7))), sigHex: 'aa', signerPubHex: 'bb' },
  ), true);

  const boardSecret = ed25519.utils.randomPrivateKey();
  const witnessSecret = ed25519.utils.randomPrivateKey();
  const anchoredAt = '2026-01-01T00:00:00.000Z';
  const prefix = all.slice(0, 17);
  const root = bytesToHex(merkleHash(prefix));
  const message = new TextEncoder().encode(`vvp-board-root-v1|17|${root}|${anchoredAt}`);
  const checkpoint = {
    seq: 17,
    root,
    sigHex: bytesToHex(ed25519.sign(message, boardSecret)),
    signerPubHex: bytesToHex(ed25519.getPublicKey(boardSecret)),
  };
  const record = { anchoredAt, checkpoint, witness: signWitness(checkpoint, anchoredAt, witnessSecret) };
  assert.equal(verifyWitnessRecord(prefix, record).ok, true);
  assert.equal(verifyWitnessRecord(prefix.slice(0, 16), record).reason, 'truncation against a witnessed checkpoint');
  const replaced = prefix.slice();
  replaced[3] = Uint8Array.of(9, 9, 9);
  assert.equal(verifyWitnessRecord(replaced, record).reason, 'witnessed prefix was replaced');
  assert.equal(verifyWitnessRecord(all.slice(0, 32), record).reason, 'history extends the witnessed checkpoint');
  assert.notEqual(record.witness.witnessPubHex, checkpoint.signerPubHex);
});

const election = await host.create({
  contest: 'Club chair',
  candidates: ['Ada', 'Grace'],
  trustees: 3,
  threshold: 2,
  profile: 'society',
});

check('create starts in draft and refuses a direct cast', () => {
  assert.equal(election.phase, 'draft');
  assert.equal(election.softwareIndependent, false);
  const dummy = {
    credentialPub: 'aa', enc: [{ a: 'aa', b: 'aa' }, { a: 'aa', b: 'aa' }],
    bitProofs: [], sumProof: { Tg: 'aa', Th: 'aa', c: '1', s: '1' }, sigR: 'aa', sigS: '1',
  };
  assert.throws(() => host.cast(election.id, dummy), /only during casting/);
});

host.transition(election.id, 'registration');
const creds = [issueCredential(), issueCredential(), issueCredential()];
const tokens = host.enroll(election.id, ['ada', 'grace', 'linus']);
creds.forEach((c, i) => host.claim(election.id, tokens[i]!.voterId, tokens[i]!.pickupToken, pointToHex(c.pub)));

check('registrar database does not contain credential secrets', () => {
  const electionDir = path.join(dir, election.id);
  assert.equal(existsSync(path.join(electionDir, 'registrar.sqlite')), false);
  const raw = readFileSync(path.join(electionDir, 'registrar', 'registrar.sqlite'));
  const text = raw.toString('latin1');
  for (const c of creds) assert.equal(text.includes(c.secret.toString(10)), false);
  const secret = readFileSync(path.join(electionDir, 'registrar', 'registrar.key'), 'utf8').trim();
  assert.match(secret, /^[0-9a-f]{64}$/);
  const boardText = readFileSync(path.join(electionDir, 'board.sqlite')).toString('latin1');
  const coordinator = readFileSync(path.join(electionDir, 'coordinator.key'), 'utf8');
  const signerKey = readFileSync(path.join(electionDir, 'signer', 'signer.key'), 'utf8');
  assert.equal(boardText.includes(secret), false);
  assert.equal(coordinator.includes(secret), false);
  assert.equal(signerKey.includes(secret), false);
  assert.equal(text.includes(secret), false);
  const port = registrarPort(electionDir);
  const health = spawnSync(process.execPath, ['--input-type=module', '-e', `
const res = await fetch(process.argv[1]);
process.stdout.write(await res.text());
`, `http://127.0.0.1:${port}/health`], { encoding: 'utf8' });
  const body = JSON.parse(health.stdout) as { role: string; holdsCoordinatorKey: boolean; holdsTrusteeShare: boolean; holdsBoardSigner: boolean };
  assert.equal(body.role, 'registrar');
  assert.equal(body.holdsCoordinatorKey, false);
  assert.equal(body.holdsTrusteeShare, false);
  assert.equal(body.holdsBoardSigner, false);
  const firstPid = registrarPid(electionDir);
  assert.ok(firstPid);
  stopRegistrar(electionDir);
  assert.throws(() => host.claim(election.id, tokens[0]!.voterId, tokens[0]!.pickupToken, pointToHex(creds[0]!.pub)), /already claimed/);
  const restarted = registrarPid(electionDir);
  assert.ok(restarted);
  assert.notEqual(restarted, firstPid);
});

host.transition(election.id, 'opening');
host.transition(election.id, 'casting');

function castFor(el: { id: string; contest: string; candidates: string[]; publicKey: string }, cred: ReturnType<typeof issueCredential>, choice: number, contestId?: string): CastBodyIn {
  const pk = pointFromHex(el.publicKey);
  const { selection } = encryptSelection(pk, choice, el.candidates.length);
  const ctx = electionContext(contestId ?? el.contest, pk, el.candidates);
  const sig = sign(cred.secret, signingBytes(ctx, selection));
  return {
    credentialPub: pointToHex(cred.pub),
    enc: selection.enc.map((c) => ({ a: pointToHex(c.a), b: pointToHex(c.b) })),
    bitProofs: selection.bitProofs.map((p) => ({
      T0g: pointToHex(p.T0g), T0h: pointToHex(p.T0h), T1g: pointToHex(p.T1g), T1h: pointToHex(p.T1h),
      c0: p.c0.toString(10), c1: p.c1.toString(10), s0: p.s0.toString(10), s1: p.s1.toString(10),
    })),
    sumProof: { Tg: pointToHex(selection.sumProof.Tg), Th: pointToHex(selection.sumProof.Th), c: selection.sumProof.c.toString(10), s: selection.sumProof.s.toString(10) },
    sigR: pointToHex(sig.R),
    sigS: sig.s.toString(10),
    ...(contestId ? { contestId } : {}),
  };
}

check('a rewritten roll fails the registrar signature', () => {
  const boardPath = path.join(dir, election.id, 'board.sqlite');
  const db = new DatabaseSync(boardPath);
  const row = db.prepare(`SELECT v FROM meta WHERE k = 'roll'`).get() as { v: string };
  db.prepare(`UPDATE meta SET v = ? WHERE k = 'roll'`).run('["00"]');
  db.close();
  try {
    assert.throws(() => host.cast(election.id, castFor(host.public(election.id), creds[0]!, 0)), /registrar signature/);
  } finally {
    const restore = new DatabaseSync(boardPath);
    restore.prepare(`UPDATE meta SET v = ? WHERE k = 'roll'`).run(row.v);
    restore.close();
  }
});

const spoiled = castFor(host.public(election.id), creds[0]!, 0);
const spoiledId = ballotIdOf(spoiled.enc.map((c) => ({ a: pointFromHex(c.a), b: pointFromHex(c.b) })));
host.spoil(election.id, spoiledId);

check('a challenged ballot cannot be cast', () => {
  assert.throws(() => host.cast(election.id, spoiled), /challenged/);
});

const pub = host.public(election.id);
check('malformed proof is rejected', () => {
  const body = castFor(pub, creds[2]!, 0);
  body.sumProof.s = '1';
  assert.throws(() => host.cast(election.id, body), /rejected/);
});

check('a single contest rejects a contest id', () => {
  const body = castFor(pub, creds[2]!, 0);
  body.contestId = 'chair';
  assert.throws(() => host.cast(election.id, body), /one contest/);
});

const accepted = [
  host.cast(election.id, castFor(pub, creds[0]!, 0)),
  host.cast(election.id, castFor(pub, creds[1]!, 1)),
  host.cast(election.id, castFor(pub, creds[2]!, 0)),
];
check('acceptance is signed before the public log exists', () => {
  const during = host.public(election.id);
  assert.equal(during.numBallots, 3);
  assert.equal(during.boardRoot, null);
  for (const row of accepted) {
    assert.match(row.acceptance.hash, /^[0-9a-f]{64}$/);
    assert.equal(DurableBoard.verifyAcceptance(row.acceptance.hash, row.acceptance.sigHex, row.acceptance.signerPubHex), true);
  }
});

check('the board signing secret stays out of the host records', () => {
  const electionDir = path.join(dir, election.id);
  const secret = readFileSync(path.join(electionDir, 'signer', 'signer.key'), 'utf8').trim();
  assert.match(secret, /^[0-9a-f]{64}$/);
  const derived = bytesToHex(ed25519.getPublicKey(hexToBytes(secret)));
  const db = new DatabaseSync(path.join(electionDir, 'board.sqlite'));
  const secretRow = db.prepare(`SELECT v FROM meta WHERE k = 'signer_secret'`).get();
  const pubRow = db.prepare(`SELECT v FROM meta WHERE k = 'signer_pub'`).get() as { v: string } | undefined;
  db.close();
  assert.equal(secretRow, undefined);
  assert.equal(pubRow?.v, derived);
  assert.equal(accepted[0]!.acceptance.signerPubHex, derived);
  const files = ['board.sqlite', 'registrar/registrar.sqlite', 'coordinator.key', 'trustees-public.json', 'dkg-public.json', 'signer-auth.token', 'signer/auth.token', 'registrar-auth.token', 'registrar/auth.token', 'casting/auth.token'];
  for (const name of files) {
    const text = readFileSync(path.join(electionDir, name)).toString('latin1');
    assert.equal(text.includes(secret), false, name);
  }
  const port = signerPort(electionDir);
  const token = readFileSync(path.join(electionDir, 'signer', 'auth.token'), 'utf8').trim();
  assert.notEqual(token, secret);
  const ask = (messageHex: string, bearer = token) => spawnSync(process.execPath, ['--input-type=module', '-e', `
const res = await fetch(process.argv[1], {
  method: 'POST',
  headers: { authorization: 'Bearer ' + process.argv[2], 'content-type': 'application/json' },
  body: JSON.stringify({ messageHex: process.argv[3] }),
});
process.stdout.write(String(res.status));
`, `http://127.0.0.1:${port}/sign`, bearer, messageHex], { encoding: 'utf8' });
  assert.equal(ask(Buffer.from('nope').toString('hex')).stdout, '403');
  assert.equal(ask(Buffer.from('vvp-accept-v1|ab').toString('hex'), '00'.repeat(32)).stdout, '401');
  const health = spawnSync(process.execPath, ['--input-type=module', '-e', `
const res = await fetch(process.argv[1]);
process.stdout.write(await res.text());
`, `http://127.0.0.1:${port}/health`], { encoding: 'utf8' });
  const body = JSON.parse(health.stdout) as { role: string; holdsCoordinatorKey: boolean; holdsTrusteeShare: boolean; signerPubHex: string };
  assert.equal(body.role, 'board-signer');
  assert.equal(body.holdsCoordinatorKey, false);
  assert.equal(body.holdsTrusteeShare, false);
  assert.equal(body.signerPubHex, derived);
  const firstPid = signerPid(electionDir);
  assert.ok(firstPid);
  stopSigner(electionDir);
  assert.equal(signerPid(electionDir), null);
  assert.throws(() => host.cast(election.id, castFor(pub, creds[0]!, 1)), /already voted/);
  const restarted = signerPid(electionDir);
  assert.ok(restarted);
  assert.notEqual(restarted, firstPid);
});

check('a restarted casting process still rejects a duplicate and keeps the same signer', () => {
  const electionDir = path.join(dir, election.id);
  const port = castingPort(electionDir);
  assert.ok(port);
  const health = spawnSync(process.execPath, ['--input-type=module', '-e', `
const res = await fetch(process.argv[1]);
process.stdout.write(await res.text());
`, `http://127.0.0.1:${port}/health`], { encoding: 'utf8' });
  const body = JSON.parse(health.stdout) as {
    role: string;
    holdsCoordinatorKey: boolean;
    holdsRegistrarKey: boolean;
    holdsBoardSigner: boolean;
    holdsSignerBearer: boolean;
    signerPubHex: string;
  };
  assert.equal(body.role, 'casting');
  assert.equal(body.holdsCoordinatorKey, false);
  assert.equal(body.holdsRegistrarKey, false);
  assert.equal(body.holdsBoardSigner, false);
  assert.equal(body.holdsSignerBearer, true);
  assert.equal(body.signerPubHex, accepted[0]!.acceptance.signerPubHex);
  const signerBefore = signerPid(electionDir);
  const firstCasting = castingPid(electionDir);
  assert.ok(signerBefore);
  assert.ok(firstCasting);
  assert.notEqual(firstCasting, signerBefore);
  stopCasting(electionDir);
  assert.equal(castingPid(electionDir), null);
  assert.equal(signerPid(electionDir), signerBefore);
  assert.throws(() => host.cast(election.id, castFor(pub, creds[0]!, 1)), /already voted/);
  const restartedCasting = castingPid(electionDir);
  assert.ok(restartedCasting);
  assert.notEqual(restartedCasting, firstCasting);
  assert.equal(signerPid(electionDir), signerBefore);
});

check('duplicate credential is rejected', () => {
  assert.throws(() => host.cast(election.id, castFor(pub, creds[0]!, 1)), /already voted/);
});

check('outsider credential is rejected', () => {
  assert.throws(() => host.cast(election.id, castFor(pub, issueCredential(), 0)), /not on the frozen roll/);
});

host.transition(election.id, 'closed');
const closed = host.public(election.id);
check('close publishes a merkle root', () => {
  assert.equal(closed.phase, 'closed');
  assert.equal(closed.numBallots, 3);
  assert.ok(closed.boardRoot && closed.boardRoot.length === 64);
});

check('close anchors the board root and not the ballot', () => {
  const electionDir = path.join(dir, election.id);
  const raw = readFileSync(path.join(electionDir, 'anchor', 'log.json'), 'utf8');
  const entries = JSON.parse(raw) as { commitment: { boardRoot: string; paperManifestRoot?: string } }[];
  const secret = readFileSync(path.join(electionDir, 'anchor', 'validator.key'), 'utf8').trim();
  const signerKey = readFileSync(path.join(electionDir, 'signer', 'signer.key'), 'utf8').trim();
  const validatorPub = pointToHex(mul(G, BigInt(secret)));
  const payload = host.boardView(election.id).entries[0]!.payloadHex;
  assert.equal(entries.length, 1);
  assert.equal(entries[0]!.commitment.boardRoot, closed.boardRoot);
  assert.equal(entries[0]!.commitment.paperManifestRoot, undefined);
  assert.equal(raw.includes(secret), false);
  assert.equal(raw.includes(signerKey), false);
  assert.equal(raw.includes(payload.slice(0, 80)), false);
  assert.equal(raw.includes(creds[0]!.secret.toString(10)), false);
  const pinned = verifyRootAnchored(JSON.parse(raw), closed.boardRoot!, {
    validators: [validatorPub],
    expectLength: 1,
    expectHead: logHead(JSON.parse(raw)),
  });
  assert.equal(pinned.ok, true);
  const truncated = verifyRootAnchored(JSON.parse(raw), closed.boardRoot!, { validators: [validatorPub], expectLength: 2 });
  assert.equal(truncated.ok, false);
  const mutated = JSON.parse(raw) as { commitment: { boardRoot: string } }[];
  mutated[0]!.commitment.boardRoot = '11'.repeat(32);
  assert.equal(verifyRootAnchored(mutated, closed.boardRoot!, { validators: [validatorPub] }).ok, false);
});

check('every signed acceptance is in the published log and a dropped leaf is detected', () => {
  const view = host.boardView(election.id);
  const leaves = view.entries.map((entry) => Uint8Array.from(entry.payloadHex.match(/../g)!.map((byte) => parseInt(byte, 16))));
  for (const row of accepted) {
    assert.equal(acceptedButOmitted(row.acceptance.hash, row.acceptance.sigHex, row.acceptance.signerPubHex, leaves), false);
  }
  const dropped = leaves.slice(0, -1);
  const omitted = accepted.filter((row) => acceptedButOmitted(row.acceptance.hash, row.acceptance.sigHex, row.acceptance.signerPubHex, dropped));
  assert.equal(omitted.length, 1);
});

const rootBefore = host.public(election.id).boardRoot;
const reopened = new ElectionHost(dir).public(election.id);
check('reopening the durable board keeps the root', () => {
  assert.equal(reopened.boardRoot, rootBefore);
});

host.transition(election.id, 'tallying');
await host.stopTrustees(election.id);
const restored = await host.restoreTrustees(election.id);
check('restarted trustee processes reload their own shares', () => {
  assert.equal(restored.length, 3);
  assert.equal(restored.every((row) => row.finalized && row.holdsJointSecret === false), true);
});
await host.retireTrustee(election.id, 1);
const tally = await host.tally(election.id);
check('threshold tally matches the plaintext choices and verifies', () => {
  assert.deepEqual(tally.results, [2, 1]);
  assert.equal(tally.ok, true);
  assert.equal(tally.transcriptJson.includes(creds[0]!.secret.toString(10)), false);
  const body = JSON.parse(tally.transcriptJson) as { decShares: { trusteeIndex: number }[] };
  assert.deepEqual(body.decShares.map((row) => row.trusteeIndex).sort((a, b) => a - b), [2, 3]);
});

const boardFile = readFileSync(path.join(dir, election.id, 'board.sqlite')).toString('latin1');
const ceremonyFile = readFileSync(path.join(dir, election.id, 'trustees-public.json'), 'utf8');
const dkgFile = readFileSync(path.join(dir, election.id, 'dkg-public.json'), 'utf8');
const coordinatorFile = readFileSync(path.join(dir, election.id, 'coordinator.key'), 'utf8');
check('the host records do not contain a trustee share', () => {
  const shares = readdirSync(path.join(dir, election.id, 'trustees')).map((name) => {
    const parsed = JSON.parse(readFileSync(path.join(dir, election.id, 'trustees', name, 'share.json'), 'utf8')) as { share: string };
    return parsed.share;
  });
  assert.equal(shares.length, 3);
  assert.equal(existsSync(path.join(dir, election.id, 'trustee.sqlite')), false);
  for (const share of shares) {
    assert.equal(boardFile.includes(share), false, 'board file');
    assert.equal(ceremonyFile.includes(share), false, 'public ceremony');
    assert.equal(dkgFile.includes(share), false, 'dkg transcript');
    assert.equal(tally.transcriptJson.includes(share), false, 'published transcript');
    assert.equal(coordinatorFile.includes(share), false, 'coordinator key');
  }
  const signerSecret = readFileSync(path.join(dir, election.id, 'signer', 'signer.key'), 'utf8').trim();
  assert.equal(boardFile.includes(signerSecret), false, 'signer secret in board');
  assert.equal(coordinatorFile.includes(signerSecret), false, 'signer secret in coordinator');
  assert.equal(boardFile.includes('signer_secret'), false, 'signer secret meta');
});

const outJson = path.join(dir, 'transcript.json');
const { writeFileSync } = await import('node:fs');
writeFileSync(outJson, tally.transcriptJson);
const py = path.resolve(import.meta.dirname, '../../../verifier/.venv/bin/python');
const script = path.resolve(import.meta.dirname, '../../../verifier/vvp-verify-py/vvp_verify.py');
const pyRun = spawnSync(py, [script, outJson], { encoding: 'utf8' });
check('independent Python verifier accepts the host transcript', () => {
  assert.equal(pyRun.status, 0, pyRun.stderr || pyRun.stdout);
});

const flipped = JSON.parse(tally.transcriptJson) as { results: number[] };
flipped.results = [0, 3];
const badPath = path.join(dir, 'bad.json');
writeFileSync(badPath, JSON.stringify(flipped));
const pyBad = spawnSync(py, [script, badPath], { encoding: 'utf8' });
check('Python verifier rejects a rigged total', () => {
  assert.equal(pyBad.status, 1);
});

host.transition(election.id, 'published');
check('published board is frozen', () => {
  assert.equal(host.public(election.id).frozen, true);
  assert.throws(() => host.transition(election.id, 'casting'), /illegal transition/);
});

check('paper disagrees with a flipped digital report and BRAVO does not confirm', () => {
  const reported = [30, 10];
  const audit = bravoBallotPolling(reported, representativeSample([10, 30]), 0.05);
  assert.equal(audit.confirmed, false);
  const honest = bravoBallotPolling(reported, representativeSample([30, 10]), 0.05);
  assert.equal(honest.confirmed, true);
  const csv = toArloManifestCsv(makeManifest('Club chair', [{ batchId: 'box-1', ballotCount: 3 }]));
  assert.ok(csv.startsWith('Container,Tabulator,Batch Name,Number of Ballots'));
});

check('SHANGRLA ALPHA confirms an honest plurality sample and escalates a contradiction', () => {
  const auditPy = path.resolve(import.meta.dirname, '../../../verifier/rla/shangrla_audit.py');
  const run = (body: unknown) => spawnSync(py, [auditPy], { input: JSON.stringify(body), encoding: 'utf8' });
  const parse = (result: ReturnType<typeof run>) => {
    assert.equal(result.status, 0, result.stderr || result.stdout);
    return JSON.parse(result.stdout) as { tool: string; test: string; confirmed: boolean; escalated: boolean; softwareIndependent: boolean; comparisonAudit: boolean; pValue: number };
  };
  const base = { method: 'plurality', reportedWinner: 0, reportedLoser: 1, alpha: 0.05, seed: 20261202 };
  const honest = parse(run({ ...base, paper: [...Array(30).fill(0), ...Array(10).fill(1)] }));
  assert.equal(honest.tool, 'shangrla');
  assert.equal(honest.test, 'alpha_mart');
  assert.equal(honest.confirmed, true, String(honest.pValue));
  assert.equal(honest.escalated, false);
  assert.equal(honest.softwareIndependent, false);
  assert.equal(honest.comparisonAudit, false);
  const contra = parse(run({ ...base, paper: [...Array(10).fill(0), ...Array(30).fill(1)] }));
  assert.equal(contra.confirmed, false, String(contra.pValue));
  assert.equal(contra.escalated, true);
  const under = parse(run({ ...base, paper: Array(40).fill(-1) }));
  assert.equal(under.confirmed, false, String(under.pValue));
  assert.equal(under.softwareIndependent, false);
  const borda = run({ ...base, method: 'borda', paper: [0, 1, 2] });
  assert.equal(borda.status, 2);
  assert.match(borda.stdout, /refused/);
});

check('conflicting signed roots are detected', () => {
  const a = host.signedRootsForTest(election.id, '2026-01-01T00:00:00.000Z');
  const b = { ...a, root: '11'.repeat(32) };
  assert.equal(conflictingHistory(a, b), true);
  assert.equal(conflictingHistory(a, a), false);
});

const gov = await host.create({ contest: 'Treasury', candidates: ['Spend', 'Save'], trustees: 1, threshold: 1, profile: 'governance' });
host.transition(gov.id, 'registration');
const member = issueCredential();
const [tok] = host.enroll(gov.id, ['member']);
host.claim(gov.id, tok!.voterId, tok!.pickupToken, pointToHex(member.pub));
host.transition(gov.id, 'opening');
host.transition(gov.id, 'casting');
host.castGovernance(gov.id, 'member', 1, member);
check('governance vote is public and a second vote is rejected', () => {
  assert.throws(() => host.castGovernance(gov.id, 'member', 0, member), /already voted/);
  host.transition(gov.id, 'closed');
  host.transition(gov.id, 'tallying');
  const g = host.tallyGovernance(gov.id);
  assert.deepEqual(g.results, [0, 1]);
  assert.equal(g.secretBallot, false);
});

check('EIP-712 votes bind the domain, the snapshot, and the nonce, and a signature is not settlement', () => {
  const mail = referenceEtherMail();
  assert.equal(mail.digest, 'be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2');
  const balances: Balance[] = [
    { address: '0x0000000000000000000000000000000000000000', balance: 0n },
  ];
  const memberKey = secp256k1.utils.randomSecretKey();
  const memberPub = secp256k1.getPublicKey(memberKey, false);
  const member = signVote(memberKey, {
    proposalId: '11'.repeat(32),
    choice: 0,
    voter: '0x' + '00'.repeat(20),
    power: 0n,
    snapshot: 0n,
    nonce: 0n,
  }).address;
  balances.push({ address: member, balance: 100n });
  const outsiderKey = secp256k1.utils.randomSecretKey();
  const outsider = signVote(outsiderKey, {
    proposalId: '11'.repeat(32),
    choice: 0,
    voter: '0x' + '00'.repeat(20),
    power: 0n,
    snapshot: 0n,
    nonce: 0n,
  }).address;
  const proposal = '22'.repeat(32);
  const snap = snapshotId(balances);
  const book = new GovernanceBook(balances, 'quadratic', [member]);
  const vote = { proposalId: proposal, choice: 1, voter: member, power: 10n, snapshot: snap, nonce: 1n };
  const signed = signVote(memberKey, vote);
  assert.equal(signed.address, member);
  assert.equal(verifyVote(vote, signed.signature, signed.publicKey), true);
  assert.equal(votingPower('allowlist', member, balances, [member]), 1n);
  assert.equal(votingPower('token', member, balances), 100n);
  assert.equal(votingPower('quadratic', member, balances), 10n);
  assert.equal(votingPower('quadratic', outsider, balances), 0n);
  book.cast(vote, signed.signature, signed.publicKey);
  assert.throws(() => book.cast(vote, signed.signature, signed.publicKey), /replayed nonce/);
  const otherDomain = { ...LAB_DOMAIN, chainId: 1n };
  const foreign = signVote(memberKey, { ...vote, nonce: 2n }, otherDomain);
  assert.equal(verifyVote({ ...vote, nonce: 2n }, foreign.signature, foreign.publicKey), false);
  assert.throws(() => book.cast({ ...vote, nonce: 2n }, foreign.signature, foreign.publicKey), /typed data rejected/);
  const moved = snapshotId(balances.map((row) => row.address === member ? { ...row, balance: 101n } : row));
  assert.notEqual(moved, snap);
  const stale = signVote(memberKey, { ...vote, nonce: 3n, snapshot: moved });
  assert.throws(() => book.cast({ ...vote, nonce: 3n, snapshot: moved }, stale.signature, stale.publicKey), /snapshot does not match/);
  const inflated = signVote(memberKey, { ...vote, nonce: 4n, power: 11n });
  assert.throws(() => book.cast({ ...vote, nonce: 4n, power: 11n }, inflated.signature, inflated.publicKey), /voting power does not match the snapshot/);
  const outsiderVote = { proposalId: proposal, choice: 0, voter: outsider, power: 1n, snapshot: snap, nonce: 1n };
  const outsiderSigned = signVote(outsiderKey, outsiderVote);
  assert.throws(() => book.cast(outsiderVote, outsiderSigned.signature, outsiderSigned.publicKey), /voting power does not match the snapshot/);
  const flipped = hexToBytes(signed.signature);
  flipped[0] ^= 1;
  assert.equal(verifyVote(vote, bytesToHex(flipped), signed.publicKey), false);
  for (let i = 0; i < 16; i += 1) {
    const secret = secp256k1.utils.randomSecretKey();
    const address = signVote(secret, { ...vote, voter: member, nonce: BigInt(i) }).address;
    const row = { ...vote, voter: address, nonce: 7n, power: 0n, snapshot: snapshotId([{ address, balance: 0n }]) };
    const sample = signVote(secret, row);
    assert.equal(verifyVote(row, sample.signature, sample.publicKey), true);
    const broken = hexToBytes(sample.signature);
    broken[31] ^= 0xff;
    assert.equal(verifyVote(row, bytesToHex(broken), sample.publicKey), false);
  }
  const clock = { now: 0n };
  const settlement = new LocalSettlement(clock);
  assert.throws(() => settlement.propose(proposal, { Save: 1n, Spend: 1n }, 10n), /unique winner required/);
  const proposed = settlement.propose(proposal, { Save: 2n, Spend: 1n }, 10n);
  assert.equal(proposed.winner, 'Save');
  assert.throws(() => settlement.dispute(proposal, '   '), /dispute needs a reason/);
  settlement.dispute(proposal, 'paper record disagrees');
  clock.now = 10n;
  assert.throws(() => settlement.execute(proposal, { Save: 2n, Spend: 1n }), /settlement is disputed/);
  assert.throws(() => settlement.dispute(proposal, 'late'), /dispute window has closed/);
  const second = '33'.repeat(32);
  settlement.propose(second, { Save: 2n, Spend: 1n }, 10n);
  clock.now = 9n;
  assert.throws(() => settlement.execute(second, { Save: 2n, Spend: 1n }), /settlement window is open/);
  clock.now = 10n;
  assert.throws(() => settlement.execute(second, { Save: 3n, Spend: 1n }), /tally hash does not match/);
  assert.deepEqual(settlement.execute(second, { Save: 2n, Spend: 1n }), { winner: 'Save' });
  assert.throws(() => settlement.execute(second, { Save: 2n, Spend: 1n }), /settlement already executed/);
  assert.throws(() => settlement.settleFromSignatureOnly(), /a signed vote is not settlement authorization/);
  assert.equal(memberPub.length, 65);
});

const outsideKey = coordinatorKey();
const outsideUrls: string[] = [];
for (let index = 1; index <= 3; index += 1) {
  const trusteeDir = path.join(dir, 'outside', String(index));
  writeTrusteeNode(trusteeDir, index, 3, 2, bytesToHex(outsideKey.pub));
  const running = await spawnPreparedTrustee(trusteeDir);
  outside.push(running);
  outsideUrls.push(running.url);
}
const external = await host.create({
  contest: 'Outside',
  candidates: ['Ada', 'Grace'],
  trustees: 3,
  threshold: 2,
  profile: 'society',
  trusteeUrls: outsideUrls,
  coordinatorSecretHex: bytesToHex(outsideKey.secret),
});
check('the host does not learn the directory of a trustee it did not start', () => {
  assert.equal(existsSync(path.join(dir, external.id, 'trustees')), false);
  const record = JSON.parse(readFileSync(path.join(dir, external.id, 'trustees-public.json'), 'utf8')) as {
    trustBoundary: string;
    trustees: { dir: string }[];
  };
  assert.equal(record.trustBoundary, 'shared-host');
  assert.equal(record.trustees.every((row) => row.dir === ''), true);
});
host.transition(external.id, 'registration');
const outsideVoter = issueCredential();
const [outsideToken] = host.enroll(external.id, ['ada']);
host.claim(external.id, outsideToken!.voterId, outsideToken!.pickupToken, pointToHex(outsideVoter.pub));
host.transition(external.id, 'opening');
host.transition(external.id, 'casting');
host.cast(external.id, castFor(host.public(external.id), outsideVoter, 0));
host.transition(external.id, 'closed');
host.transition(external.id, 'tallying');
const outsideTally = await host.tally(external.id);
check('a tally can use trustees the host did not spawn', () => {
  assert.deepEqual(outsideTally.results, [1, 0]);
  const shares = readdirSync(path.join(dir, 'outside')).map((name) => {
    const parsed = JSON.parse(readFileSync(path.join(dir, 'outside', name, 'share.json'), 'utf8')) as { share: string };
    return parsed.share;
  });
  const boardText = readFileSync(path.join(dir, external.id, 'board.sqlite')).toString('latin1');
  for (const share of shares) {
    assert.equal(outsideTally.transcriptJson.includes(share), false);
    assert.equal(boardText.includes(share), false);
  }
});

await assert.rejects(() => host.create({
  contest: 'Bad',
  trustees: 1,
  threshold: 1,
  profile: 'society',
  spec: { title: 'Bad', contests: [{ id: 'loop', title: 'Loop', tags: [], parent: 'loop' }] },
}), /cycle|no votable/);

const club = await host.create({
  contest: 'Club',
  trustees: 2,
  threshold: 2,
  profile: 'society',
  spec: {
    title: 'Club',
    contests: [
      { id: 'officers', title: 'Officers', tags: ['club'] },
      { id: 'chair', title: 'Chair', tags: ['officers'], parent: 'officers', candidates: ['Ada', 'Grace'] },
      { id: 'budget', title: 'Budget', tags: ['officers'], parent: 'officers', candidates: ['Spend', 'Save'] },
      { id: 'minutes', title: 'Minutes', tags: ['officers'], parent: 'officers', candidates: ['Approve', 'Amend'] },
    ],
  },
});
host.transition(club.id, 'registration');
const clubVoter = issueCredential();
const [clubToken] = host.enroll(club.id, ['ada']);
host.claim(club.id, clubToken!.voterId, clubToken!.pickupToken, pointToHex(clubVoter.pub));
host.transition(club.id, 'opening');
host.transition(club.id, 'casting');
const clubView = host.public(club.id);
const chairBody = castFor({ id: club.id, contest: 'chair', candidates: ['Ada', 'Grace'], publicKey: clubView.publicKey }, clubVoter, 0, 'chair');
const budgetBody = castFor({ id: club.id, contest: 'budget', candidates: ['Spend', 'Save'], publicKey: clubView.publicKey }, clubVoter, 1, 'budget');
check('a hierarchical election keeps each contest unpublished until close', () => {
  assert.equal(clubView.boardRoot, null);
  assert.deepEqual(clubView.leaves?.map((leaf) => leaf.id), ['chair', 'budget', 'minutes']);
  assert.equal(clubView.leaves?.every((leaf) => leaf.boardRoot === null), true);
});
host.cast(club.id, chairBody);
host.cast(club.id, budgetBody);
check('one credential votes once per contest and cannot replay a ballot into another', () => {
  assert.throws(() => host.cast(club.id, chairBody), /already voted/);
  assert.throws(() => host.cast(club.id, { ...chairBody, contestId: 'budget' }), /rejected/);
  assert.throws(() => host.cast(club.id, { ...chairBody, contestId: 'officers' }), /unknown contest/);
  assert.throws(() => host.cast(club.id, { ...chairBody, contestId: undefined }), /name the contest/);
});
const clubCasting = host.public(club.id);
check('an untouched contest stays empty while the voted contests are accepted', () => {
  assert.equal(clubCasting.boardRoot, null);
  assert.equal(clubCasting.leaves?.find((leaf) => leaf.id === 'chair')?.numBallots, 1);
  assert.equal(clubCasting.leaves?.find((leaf) => leaf.id === 'budget')?.numBallots, 1);
  assert.equal(clubCasting.leaves?.find((leaf) => leaf.id === 'minutes')?.numBallots, 0);
});
host.transition(club.id, 'closed');
const clubClosed = host.public(club.id);
check('close commits every leaf root, including a contest with no ballots', () => {
  assert.equal(clubClosed.boardRoot?.length, 64);
  assert.equal(clubClosed.leaves?.every((leaf) => leaf.boardRoot?.length === 64), true);
  const anchored = JSON.parse(readFileSync(path.join(dir, club.id, 'anchor', 'log.json'), 'utf8')) as { commitment: { boardRoot: string } }[];
  assert.equal(anchored[0]?.commitment.boardRoot, clubClosed.boardRoot);
  const minutes = host.boardView(club.id, 'minutes');
  assert.equal(minutes.size, 0);
  assert.equal(minutes.root, clubClosed.leaves?.find((leaf) => leaf.id === 'minutes')?.boardRoot);
});
host.transition(club.id, 'tallying');
const clubTally = await host.tally(club.id);
check('each leaf tallies on its own board and the empty contest stays zero', () => {
  assert.equal(clubTally.ok, true);
  assert.deepEqual(clubTally.contests?.map((leaf) => leaf.results), [[1, 0], [0, 1], [0, 0]]);
  assert.equal(host.verify(club.id).ok, true);
  const shares = readdirSync(path.join(dir, club.id, 'trustees')).map((name) => {
    const parsed = JSON.parse(readFileSync(path.join(dir, club.id, 'trustees', name, 'share.json'), 'utf8')) as { share: string };
    return parsed.share;
  });
  const leafText = ['chair', 'budget', 'minutes'].map((leaf) => readFileSync(path.join(dir, club.id, 'leaves', `${leaf}.sqlite`)).toString('latin1')).join('\n');
  const signerSecret = readFileSync(path.join(dir, club.id, 'signer', 'signer.key'), 'utf8').trim();
  assert.equal(leafText.includes(signerSecret), false);
  assert.equal(leafText.includes('signer_secret'), false);
  for (const share of shares) {
    assert.equal(clubTally.transcriptJson.includes(share), false);
    assert.equal(leafText.includes(share), false);
  }
});

await assert.rejects(() => host.create({
  contest: 'Public ranking',
  candidates: ['Ada', 'Grace', 'Lin'],
  trustees: 1,
  threshold: 1,
  profile: 'governance',
  method: 'borda',
}), /Borda/);
await assert.rejects(() => host.create({
  contest: 'Ranked club',
  trustees: 1,
  threshold: 1,
  profile: 'society',
  method: 'borda',
  spec: {
    title: 'Ranked club',
    contests: [
      { id: 'chair', title: 'Chair', tags: [], candidates: ['Ada', 'Grace'] },
    ],
  },
}), /Borda/);

const ranked = await host.create({
  contest: 'Board chair',
  candidates: ['Ada', 'Grace', 'Lin'],
  trustees: 2,
  threshold: 2,
  profile: 'society',
  method: 'borda',
});
check('a Borda election is one secret ranking and not a selection limit', () => {
  assert.equal(ranked.method, 'borda');
  assert.equal(ranked.profile, 'society');
  assert.equal(ranked.leaves, undefined);
});
host.transition(ranked.id, 'registration');
const rankedCreds = [issueCredential(), issueCredential()];
const rankedTokens = host.enroll(ranked.id, ['ada', 'grace']);
rankedCreds.forEach((cred, index) => host.claim(ranked.id, rankedTokens[index]!.voterId, rankedTokens[index]!.pickupToken, pointToHex(cred.pub)));
host.transition(ranked.id, 'opening');
host.transition(ranked.id, 'casting');
const rankedView = host.public(ranked.id);

function bitWire(proof: BitProof) {
  return {
    T0g: pointToHex(proof.T0g), T0h: pointToHex(proof.T0h), T1g: pointToHex(proof.T1g), T1h: pointToHex(proof.T1h),
    c0: proof.c0.toString(10), c1: proof.c1.toString(10), s0: proof.s0.toString(10), s1: proof.s1.toString(10),
  };
}
function sumWire(proof: SumProof) {
  return { Tg: pointToHex(proof.Tg), Th: pointToHex(proof.Th), c: proof.c.toString(10), s: proof.s.toString(10) };
}
function castRanking(cred: ReturnType<typeof issueCredential>, ranking: number[]) {
  const pk = pointFromHex(rankedView.publicKey);
  const { ballot } = encryptRanking(pk, ranking);
  const sig = sign(cred.secret, rankedSigningBytes(electionContext(rankedView.contest, pk, rankedView.candidates), ballot));
  return {
    method: 'borda' as const,
    credentialPub: pointToHex(cred.pub),
    matrix: ballot.matrix.map((row) => row.map((cell) => ({ a: pointToHex(cell.a), b: pointToHex(cell.b) }))),
    bitProofs: ballot.bitProofs.map((row) => row.map(bitWire)),
    rowSums: ballot.rowSums.map(sumWire),
    colSums: ballot.colSums.map(sumWire),
    sigR: pointToHex(sig.R),
    sigS: sig.s.toString(10),
    ranking,
  };
}
const challenged = castRanking(rankedCreds[0]!, [0, 1, 2]);
const challengedId = ballotIdOf(challenged.matrix.flat().map((cell) => ({ a: pointFromHex(cell.a), b: pointFromHex(cell.b) })));
host.spoil(ranked.id, challengedId);
check('a challenged ranking cannot be cast and a selection is not a ranking', () => {
  assert.throws(() => host.cast(ranked.id, challenged), /challenged/);
  assert.throws(() => host.cast(ranked.id, castFor(rankedView, rankedCreds[0]!, 0)), /strict ranking/);
  const bad = castRanking(rankedCreds[0]!, [0, 1, 2]);
  bad.rowSums[0]!.c = '1';
  assert.throws(() => host.cast(ranked.id, bad), /ranking proof rejected/);
});
const first = castRanking(rankedCreds[0]!, [0, 1, 2]);
const second = castRanking(rankedCreds[1]!, [2, 0, 1]);
host.cast(ranked.id, first);
host.cast(ranked.id, second);
check('a ranked cast does not keep the plaintext order', () => {
  assert.throws(() => host.cast(ranked.id, first), /already voted/);
  const text = readFileSync(path.join(dir, ranked.id, 'board.sqlite')).toString('latin1');
  assert.equal(text.includes('"ranking"'), false);
  for (const cred of rankedCreds) assert.equal(text.includes(cred.secret.toString(10)), false);
});
host.transition(ranked.id, 'closed');
host.transition(ranked.id, 'tallying');
const rankedTally = await host.tally(ranked.id);
check('homomorphic Borda totals come from trustee processes', () => {
  assert.deepEqual(rankedTally.results, [2, 3, 1]);
  assert.equal(rankedTally.ok, true);
  const parsed = JSON.parse(rankedTally.transcriptJson) as { kind: string };
  assert.equal(parsed.kind, 'ranked');
  assert.equal(host.verify(ranked.id).ok, true);
  assert.throws(() => host.paperAudit(ranked.id, [2, 3, 1]), /Borda score/);
  const shares = readdirSync(path.join(dir, ranked.id, 'trustees')).map((name) => {
    const parsedShare = JSON.parse(readFileSync(path.join(dir, ranked.id, 'trustees', name, 'share.json'), 'utf8')) as { share: string };
    return parsedShare.share;
  });
  for (const share of shares) assert.equal(rankedTally.transcriptJson.includes(share), false);
});
const rankedJson = path.join(dir, 'ranked.json');
writeFileSync(rankedJson, rankedTally.transcriptJson);
const rankedPy = spawnSync(py, [script, rankedJson], { encoding: 'utf8' });
check('independent Python verifier accepts the ranked host transcript', () => {
  assert.equal(rankedPy.status, 0, rankedPy.stderr || rankedPy.stdout);
});
const rankedFlipped = JSON.parse(rankedTally.transcriptJson) as { results: number[] };
rankedFlipped.results = [0, 0, 6];
const rankedBad = path.join(dir, 'ranked-bad.json');
writeFileSync(rankedBad, JSON.stringify(rankedFlipped));
const rankedPyBad = spawnSync(py, [script, rankedBad], { encoding: 'utf8' });
check('Python verifier rejects a rigged Borda total', () => {
  assert.notEqual(rankedPyBad.status, 0);
});

const backupElection = await host.create({
  contest: 'Backup',
  candidates: ['Ada', 'Grace'],
  trustees: 1,
  threshold: 1,
  profile: 'society',
});
host.transition(backupElection.id, 'registration');
const backupVoter = issueCredential();
const [backupToken] = host.enroll(backupElection.id, ['ada']);
host.claim(backupElection.id, backupToken!.voterId, backupToken!.pickupToken, pointToHex(backupVoter.pub));
host.transition(backupElection.id, 'opening');
host.transition(backupElection.id, 'casting');
host.cast(backupElection.id, castFor(host.public(backupElection.id), backupVoter, 0));
host.transition(backupElection.id, 'closed');
host.transition(backupElection.id, 'tallying');
await host.stopTrustees(backupElection.id);
stopSigner(path.join(dir, backupElection.id));
stopRegistrar(path.join(dir, backupElection.id));
stopCasting(path.join(dir, backupElection.id));
const storedRecord = JSON.parse(readFileSync(path.join(dir, backupElection.id, 'trustees-public.json'), 'utf8')) as { trustees: { dir: string }[] };
const backupParent = mkdtempSync(path.join(tmpdir(), 'vvp-backup-'));
cpSync(path.join(dir, backupElection.id), path.join(backupParent, backupElection.id), { recursive: true });
rmSync(path.join(dir, backupElection.id), { recursive: true, force: true });
const recovered = new ElectionHost(backupParent);
try {
  const recoveredTally = await recovered.tally(backupElection.id);
  check('a copied election directory tallies after the original is removed', () => {
    assert.equal(storedRecord.trustees[0]?.dir, path.join('trustees', '1'));
    assert.equal(existsSync(path.join(dir, backupElection.id)), false);
    assert.deepEqual(recoveredTally.results, [1, 0]);
    assert.equal(recoveredTally.ok, true);
    const share = JSON.parse(readFileSync(path.join(backupParent, backupElection.id, 'trustees', '1', 'share.json'), 'utf8')) as { share: string };
    assert.equal(recoveredTally.transcriptJson.includes(share.share), false);
    assert.equal(recoveredTally.transcriptJson.includes(backupVoter.secret.toString(10)), false);
  });
} finally {
  await recovered.closeTrustees();
  rmSync(backupParent, { recursive: true, force: true });
}

} finally {
  await stopLive(outside);
  await host.closeTrustees();
  rmSync(dir, { recursive: true, force: true });
}
if (failed) {
  console.error(`${failed} qualification check(s) failed`);
  process.exit(1);
}
console.log('host qualification passed');
