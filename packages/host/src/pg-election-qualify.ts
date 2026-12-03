// Integrated Postgres election. The board service holds the database URL and
// does not hold the signing secret. Trust authentication on this disposable
// server does not check the password. Loopback processes under one user are a
// shared host, not separate machines and not a pilot.

import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, readdirSync, readlinkSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { ed25519 } from '@noble/curves/ed25519';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils';
import pg from 'pg';
import { issueCredential, sign } from '../../../reference/src/credentials.ts';
import { encryptSelection } from '../../../reference/src/election.ts';
import { encryptRanking, rankedSigningBytes } from '../../../reference/src/ranked.ts';
import { electionContext, signingBytes } from '../../../reference/src/codec.ts';
import { pointFromHex, pointToHex } from '../../../reference/src/group.ts';
import type { BitProof, SumProof } from '../../../reference/src/proofs.ts';
import {
  acceptedButOmitted,
  conflictingHistory,
  consistencyProof,
  inclusionProof,
  merkleHash,
  verifyConsistency,
  verifyInclusion,
  verifyWitnessRecord,
  type ExternalSigner,
} from './board.ts';
import { verifyOffline, type OfflineBoard } from './pg-board.ts';
import { ballotIdOf, ElectionHost, type CastBodyIn } from './service.ts';
import { boardPort, boardRpc, boardSchema, ensureBoard, openRemoteBoard, stopBoard } from './remote-board.ts';
import { castingPid } from './remote-casting.ts';
import { signerPid } from './remote-signer.ts';
import { ensureWitness, stopWitness, witnessCheckpoint, witnessLog } from './remote-witness.ts';

const docker = '/mnt/c/Program Files/Docker/Docker/resources/bin/docker.exe';
const writerPassword = randomBytes(18).toString('hex');
const readerPassword = randomBytes(18).toString('hex');
const writerUrl = `postgres://vvp_writer:${writerPassword}@127.0.0.1:5433/vvp_ops`;
const dir = mkdtempSync(path.join(tmpdir(), 'vvp-pg-election-'));
let failed = 0;

function check(name: string, fn: () => void): void {
  try {
    fn();
    console.log('ok', name);
  } catch (err) {
    failed += 1;
    console.error('FAIL', name, err instanceof Error ? err.stack ?? err.message : err);
  }
}

function localSigner(): { secret: Uint8Array; signer: ExternalSigner } {
  const secret = ed25519.utils.randomPrivateKey();
  return {
    secret,
    signer: {
      signerPubHex: bytesToHex(ed25519.getPublicKey(secret)),
      sign(message: Uint8Array) { return ed25519.sign(message, secret); },
    },
  };
}

async function adminQuery(sql: string): Promise<void> {
  const client = new pg.Client({ host: '127.0.0.1', port: 5433, user: 'postgres', database: 'postgres' });
  await client.connect();
  await client.query(sql);
  await client.end();
}

async function writer(): Promise<pg.Client> {
  const client = new pg.Client({ connectionString: writerUrl });
  await client.connect();
  return client;
}

function environ(pid: number): string[] {
  return readFileSync(`/proc/${pid}/environ`).toString('latin1').split('\0').filter((item) => item.length > 0);
}

function commandOf(pid: number): string {
  return readFileSync(`/proc/${pid}/cmdline`).toString('latin1');
}

function openTargets(pid: number): string[] {
  const folder = `/proc/${pid}/fd`;
  return readdirSync(folder).map((fd) => {
    try { return readlinkSync(path.join(folder, fd)); } catch { return ''; }
  });
}

function pidsMatching(needle: string): number[] {
  const found: number[] = [];
  for (const name of readdirSync('/proc')) {
    if (!/^\d+$/.test(name)) continue;
    try {
      if (commandOf(Number(name)).includes(needle)) found.push(Number(name));
    } catch { /* exited */ }
  }
  return found;
}

const admin = new pg.Client({ host: '127.0.0.1', port: 5433, user: 'postgres', database: 'postgres' });
await admin.connect();
for (const role of ['vvp_writer', 'vvp_reader']) {
  const existing = await admin.query('SELECT 1 FROM pg_roles WHERE rolname = $1', [role]);
  if (existing.rowCount === 0) {
    const rolePassword = role === 'vvp_writer' ? writerPassword : readerPassword;
    const formatted = await admin.query<{ role: string }>("SELECT format('CREATE ROLE %I LOGIN PASSWORD %L', $1::text, $2::text) AS role", [role, rolePassword]);
    await admin.query(formatted.rows[0].role);
  }
}
await admin.query(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'vvp_ops' AND pid <> pg_backend_pid()`);
await admin.query('DROP DATABASE IF EXISTS vvp_ops');
await admin.query('DROP DATABASE IF EXISTS vvp_restore');
await admin.query('CREATE DATABASE vvp_ops OWNER vvp_writer');
await admin.end();

const fresh = await writer();
const schemas = await fresh.query(`SELECT schema_name FROM information_schema.schemata WHERE schema_name NOT IN ('pg_catalog', 'information_schema', 'public')`);
check('a fresh database has no application schema', () => {
  assert.deepEqual(schemas.rows, []);
});

await fresh.query(`
  CREATE SCHEMA legacy;
  CREATE TABLE legacy.entries (seq INTEGER PRIMARY KEY, payload BYTEA NOT NULL);
  CREATE TABLE legacy.nullifiers (id TEXT PRIMARY KEY);
  CREATE TABLE legacy.staged (
    hash TEXT PRIMARY KEY,
    sort_key TEXT NOT NULL,
    payload BYTEA NOT NULL,
    sig_hex TEXT NOT NULL,
    signer_pub TEXT NOT NULL
  );
  INSERT INTO legacy.nullifiers (id) VALUES ('ab');
  INSERT INTO legacy.staged (hash, sort_key, payload, sig_hex, signer_pub) VALUES ('cd', 'k', '\\x01', 'ee', 'ff');
`);
await fresh.query('BEGIN');
await fresh.query(`INSERT INTO legacy.nullifiers (id) VALUES ('rolled-back')`);
await fresh.query('ROLLBACK');
const rolled = await fresh.query(`SELECT COUNT(*)::int AS n FROM legacy.nullifiers WHERE id = 'rolled-back'`);
check('an explicit rollback leaves no nullifier', () => {
  assert.equal(Number(rolled.rows[0].n), 0);
});
await fresh.end();

process.env.VVP_DATABASE_URL = writerUrl;
process.env.VVP_BOARD_FAULT = '1';
const host = new ElectionHost(dir);
const sweepKey = localSigner();
const sweep = openRemoteBoard(dir, 'ledger_sweep', 'orchestrator', sweepKey.signer);
sweep.setMeta('signer_pub', sweepKey.signer.signerPubHex);
const migrated = await writer();
const legacyCols = await migrated.query(`SELECT column_name FROM information_schema.columns WHERE table_schema = 'legacy' AND table_name = 'staged' AND column_name = 'nullifier'`);
const legacyRows = await migrated.query('SELECT COUNT(*)::int AS n FROM legacy.staged');
check('opening an old schema adds columns and keeps the existing row', () => {
  openRemoteBoard(dir, 'legacy', 'orchestrator').setMeta('profile', 'migrated');
  assert.equal(legacyCols.rows.length, 0);
});
const legacyAfter = await migrated.query(`SELECT column_name FROM information_schema.columns WHERE table_schema = 'legacy' AND table_name = 'staged' AND column_name = 'nullifier'`);
const legacyCount = await migrated.query('SELECT COUNT(*)::int AS n FROM legacy.staged');
const legacyMeta = await migrated.query(`SELECT v FROM legacy.meta WHERE k = 'profile'`);
check('the migrated row and the new meta key are both present', () => {
  assert.equal(legacyAfter.rows.length, 1);
  assert.equal(Number(legacyRows.rows[0].n), 1);
  assert.equal(Number(legacyCount.rows[0].n), 1);
  assert.equal(legacyMeta.rows[0].v, 'migrated');
});
await migrated.end();

const roots: string[] = [];
for (let i = 1; i <= 7; i += 1) {
  sweep.append(utf8ToBytes(`leaf-${i}`));
  roots.push(sweep.root());
  if (i === 1 || i === 3 || i === 4 || i === 7) {
    const anchoredAt = `2026-12-02T00:00:0${i}.000Z`;
    const signed = sweep.signRoot(anchoredAt);
    witnessCheckpoint(dir, 'ledger_sweep', anchoredAt, signed);
  }
}
const leaves = sweep.payloads();
const log = witnessLog(dir);
check('trees of size 1 through 7 have consistency proofs across the structural boundaries', () => {
  assert.equal(leaves.length, 7);
  const pairs: Array<[number, number]> = [[1, 7], [3, 7], [4, 7], [2, 6], [5, 7], [6, 7], [7, 7]];
  for (const [older, newer] of pairs) {
    const proof = consistencyProof(leaves.slice(0, newer), older);
    assert.equal(verifyConsistency(older, newer, roots[older - 1]!, roots[newer - 1]!, proof), true, `${older}->${newer}`);
    if (older === newer) assert.equal(proof.length, 0);
    else assert.ok(proof.length > 0, `${older}->${newer} should not be an empty same-size proof`);
  }
  for (let i = 0; i < leaves.length; i += 1) {
    const proof = inclusionProof(leaves, i);
    assert.equal(verifyInclusion(leaves[i]!, i, proof, roots[6]!, leaves.length), true);
  }
});

const witnessedAt = (size: number) => log.find((entry) => entry.schema === 'ledger_sweep' && entry.checkpoint.seq === size);
check('a later tree extends earlier witnessed checkpoints, and a shorter export is truncation', () => {
  const at1 = witnessedAt(1);
  const at3 = witnessedAt(3);
  const at7 = witnessedAt(7);
  assert.ok(at1 && at3 && at7);
  assert.equal(verifyWitnessRecord(leaves, at1).ok, true);
  assert.equal(verifyWitnessRecord(leaves, at3).ok, true);
  assert.equal(verifyWitnessRecord(leaves, at7).reason, 'witnessed checkpoint matches this history');
  assert.equal(consistencyProof(leaves, 7).length, 0);
  const truncated = verifyWitnessRecord(leaves.slice(0, 3), at7!);
  assert.equal(truncated.ok, false);
  assert.match(truncated.reason, /truncation/);
  const replaced = leaves.slice();
  replaced[0] = utf8ToBytes('replaced');
  assert.equal(verifyWitnessRecord(replaced.slice(0, 4), witnessedAt(4)!).ok, false);
  const membership = verifyInclusion(leaves[0]!, 0, inclusionProof(leaves, 0), roots[6]!, leaves.length);
  assert.equal(membership, true);
  assert.equal(truncated.ok, false);
});

const otherKey = localSigner();
const other = openRemoteBoard(dir, 'ledger_other', 'orchestrator', otherKey.signer);
other.setMeta('signer_pub', otherKey.signer.signerPubHex);
for (let i = 1; i <= 7; i += 1) other.append(utf8ToBytes(`other-${i}`));
const otherAnchored = '2026-12-02T00:00:07.000Z';
const sweepAnchored = '2026-12-02T00:00:07.000Z';
const sweepSigned = sweep.signRoot(sweepAnchored);
const otherSigned = other.signRoot(otherAnchored);
check('two histories of equal length conflict, and one checkpoint does not verify the other leaves', () => {
  assert.equal(sweepSigned.seq, otherSigned.seq);
  assert.equal(conflictingHistory(sweepSigned, otherSigned), true);
  assert.equal(verifyWitnessRecord(other.payloads(), witnessedAt(7)!).ok, false);
  assert.notEqual(sweepSigned.signerPubHex, otherSigned.signerPubHex);
});

sweep.append(utf8ToBytes('after-checkpoint'));
check('a second checkpoint at the same anchor time cannot replace the witnessed root', () => {
  assert.throws(() => sweep.signRoot(sweepAnchored), /conflicting checkpoint|checkpoint signature rejected|board changed/);
  const still = witnessedAt(7)!;
  assert.equal(verifyWitnessRecord(leaves, still).ok, true);
});

const replayKey = localSigner();
const replay = openRemoteBoard(dir, 'ledger_replay', 'orchestrator', replayKey.signer);
replay.setMeta('signer_pub', replayKey.signer.signerPubHex);
const replayPayload = utf8ToBytes('same-ballot');
const replayId = '12'.repeat(32);
const firstAccept = replay.accept(replayId, 'a', replayPayload);
const secondAccept = replay.accept(replayId, 'a', replayPayload);
check('the same nullifier and payload is an idempotent retry and a different payload is rejected', () => {
  assert.equal(secondAccept.hash, firstAccept.hash);
  assert.equal(secondAccept.sigHex, firstAccept.sigHex);
  assert.equal(replay.stagedCount(), 1);
  assert.throws(() => replay.accept(replayId, 'b', utf8ToBytes('different-ballot')), /duplicate nullifier/);
  assert.equal(replay.stagedCount(), 1);
});
const foreign = replayKey.signer.sign(new TextEncoder().encode(`vvp-accept-v1|${firstAccept.hash}`));
check('an acceptance signed by another election signer is rejected', () => {
  assert.throws(() => boardRpc(dir, 'admin', {
    op: 'accept',
    schema: 'ledger_other',
    nullifier: '34'.repeat(32),
    sortKey: 'z',
    payloadHex: bytesToHex(replayPayload),
    sigHex: bytesToHex(foreign),
    signerPubHex: replayKey.signer.signerPubHex,
  }), /not from the board signer|acceptance signature rejected/);
});
assert.equal(replay.publishStaged(), 1);
const replayAnchored = '2026-12-02T00:00:08.000Z';
const replaySigned = replay.signRoot(replayAnchored);
const replayWitness = witnessCheckpoint(dir, 'ledger_replay', replayAnchored, replaySigned);
const replayLeaves = replay.payloads();
check('a published acceptance is in the log, and dropping it is omission, not an inclusion proof of completeness', () => {
  assert.equal(acceptedButOmitted(firstAccept.hash, firstAccept.sigHex, firstAccept.signerPubHex, replayLeaves), false);
  assert.equal(acceptedButOmitted(firstAccept.hash, firstAccept.sigHex, firstAccept.signerPubHex, []), true);
  const offline: OfflineBoard = {
    payloadsHex: replayLeaves.map((item) => bytesToHex(item)),
    anchoredAt: replayAnchored,
    checkpoint: replaySigned,
    witness: replayWitness.witness,
    prefixSize: 1,
    prefixRoot: bytesToHex(merkleHash(replayLeaves)),
    consistency: [],
  };
  assert.equal(verifyOffline(offline).ok, true);
  const missing = { ...offline, payloadsHex: [] as string[] };
  assert.equal(verifyOffline(missing).ok, false);
});

check('a reader credential cannot accept and a cast credential cannot change the phase', () => {
  assert.throws(() => boardRpc(dir, 'reader', {
    op: 'accept', schema: 'ledger_replay', nullifier: '56'.repeat(32), sortKey: 'a', payloadHex: '00', sigHex: 'ab', signerPubHex: 'cd',
  }), /cannot accept/);
  assert.throws(() => boardRpc(dir, 'cast', { op: 'meta-set', schema: 'ledger_replay', k: 'phase', v: 'closed' }), /cannot meta-set/);
  assert.throws(() => boardRpc(dir, 'coordinator', {
    op: 'store-root', schema: 'ledger_replay', anchoredAt: replayAnchored, sigHex: replaySigned.sigHex, signerPubHex: replaySigned.signerPubHex,
  }), /cannot store-root/);
});

const port = boardPort(dir);
const adminToken = readFileSync(path.join(dir, 'board-service', 'admin.token'), 'utf8').trim();
const witnessToken = readFileSync(path.join(dir, 'witness-service', 'auth.token'), 'utf8').trim();
const denied = spawnSync(process.execPath, ['--input-type=module', '-e', `
const res = await fetch(process.argv[1], { method: 'POST', headers: { authorization: 'Bearer ' + process.argv[2], 'content-type': 'application/json' }, body: process.argv[3] });
process.stdout.write(String(res.status));
`, `http://127.0.0.1:${port}/rpc`, '00'.repeat(32), '{"op":"size","schema":"ledger_replay"}'], { encoding: 'utf8' });
const witnessDenied = spawnSync(process.execPath, ['--input-type=module', '-e', `
const res = await fetch(process.argv[1], { method: 'POST', headers: { authorization: 'Bearer ' + process.argv[2], 'content-type': 'application/json' }, body: '{"schema":"ledger_replay","anchoredAt":"t","checkpoint":{"seq":1,"root":"aa","sigHex":"bb","signerPubHex":"cc"}}' });
process.stdout.write(String(res.status));
`, `http://127.0.0.1:${ensureWitness(dir).port}/witness`, adminToken], { encoding: 'utf8' });
const boardDenied = spawnSync(process.execPath, ['--input-type=module', '-e', `
const res = await fetch(process.argv[1], { method: 'POST', headers: { authorization: 'Bearer ' + process.argv[2], 'content-type': 'application/json' }, body: '{"op":"size","schema":"ledger_replay"}' });
process.stdout.write(String(res.status));
`, `http://127.0.0.1:${port}/rpc`, witnessToken], { encoding: 'utf8' });
check('a bad bearer is rejected, and the board credential is not a witness credential', () => {
  assert.equal(denied.stdout, '401');
  assert.equal(witnessDenied.stdout, '401');
  assert.equal(boardDenied.stdout, '401');
});

const killKey = localSigner();
const killBoard = openRemoteBoard(dir, 'ledger_kill', 'orchestrator', killKey.signer);
killBoard.setMeta('signer_pub', killKey.signer.signerPubHex);
const killPayload = utf8ToBytes('die-during-commit');
const killHash = bytesToHex(sha256(killPayload));
const killSig = killKey.signer.sign(new TextEncoder().encode(`vvp-accept-v1|${killHash}`));
const killBody = JSON.stringify({
  op: 'accept',
  schema: 'ledger_kill',
  nullifier: '78'.repeat(32),
  sortKey: 'k',
  payloadHex: bytesToHex(killPayload),
  sigHex: bytesToHex(killSig),
  signerPubHex: killKey.signer.signerPubHex,
  fault: 'pause-before-commit',
});
const killer = spawn(process.execPath, ['--input-type=module', '-e', `
const res = await fetch(process.env.URL, { method: 'POST', headers: { authorization: 'Bearer ' + process.env.TOKEN, 'content-type': 'application/json' }, body: process.env.BODY });
await res.text();
`], {
  env: { URL: `http://127.0.0.1:${port}/rpc`, TOKEN: adminToken, BODY: killBody },
  stdio: 'ignore',
});
const paused = path.join(dir, 'board-service', 'paused');
const pauseSeen = await new Promise<boolean>((resolve) => {
  const start = Date.now();
  const timer = setInterval(() => {
    try {
      if (readFileSync(paused, 'utf8').includes(String(ensureBoard(dir).pid)) || readFileSync(paused, 'utf8').length > 0) {
        clearInterval(timer);
        resolve(true);
      }
    } catch { /* not yet */ }
    if (Date.now() - start > 10000) {
      clearInterval(timer);
      resolve(false);
    }
  }, 40);
});
const boardPid = Number(readFileSync(path.join(dir, 'board-service', 'pid'), 'utf8').trim());
try { process.kill(-boardPid, 'SIGKILL'); } catch { process.kill(boardPid, 'SIGKILL'); }
if (killer.pid) {
  try { process.kill(-killer.pid, 'SIGKILL'); } catch { process.kill(killer.pid, 'SIGKILL'); }
}
await new Promise((resolve) => setTimeout(resolve, 300));
rmSync(path.join(dir, 'board-service', 'ready'), { force: true });
rmSync(path.join(dir, 'board-service', 'pid'), { force: true });
const afterKill = await writer();
let absent = 0;
for (let i = 0; i < 20; i += 1) {
  const row = await afterKill.query(`SELECT COUNT(*)::int AS n FROM ledger_kill.nullifiers WHERE id = $1`, ['78'.repeat(32)]);
  absent = Number(row.rows[0].n);
  if (absent === 0) break;
  await new Promise((resolve) => setTimeout(resolve, 100));
}
check('killing the board process during the commit leaves the nullifier uncommitted', () => {
  assert.equal(pauseSeen, true);
  assert.equal(absent, 0);
});
stopBoard(dir);
const resumed = openRemoteBoard(dir, 'ledger_kill', 'orchestrator');
check('the board service can restart and the killed write is still absent', () => {
  assert.equal(resumed.getMeta('signer_pub'), killKey.signer.signerPubHex);
  assert.equal(resumed.stagedCount(), 0);
});
await afterKill.end();

function castFor(el: { contest: string; candidates: string[]; publicKey: string }, cred: ReturnType<typeof issueCredential>, choice: number, contestId?: string): CastBodyIn {
  const pk = pointFromHex(el.publicKey);
  const { selection } = encryptSelection(pk, choice, el.candidates.length);
  const ctx = electionContext(contestId ?? el.contest, pk, el.candidates);
  const sig = sign(cred.secret, signingBytes(ctx, selection));
  return {
    credentialPub: pointToHex(cred.pub),
    enc: selection.enc.map((cell) => ({ a: pointToHex(cell.a), b: pointToHex(cell.b) })),
    bitProofs: selection.bitProofs.map((proof) => ({
      T0g: pointToHex(proof.T0g), T0h: pointToHex(proof.T0h), T1g: pointToHex(proof.T1g), T1h: pointToHex(proof.T1h),
      c0: proof.c0.toString(10), c1: proof.c1.toString(10), s0: proof.s0.toString(10), s1: proof.s1.toString(10),
    })),
    sumProof: { Tg: pointToHex(selection.sumProof.Tg), Th: pointToHex(selection.sumProof.Th), c: selection.sumProof.c.toString(10), s: selection.sumProof.s.toString(10) },
    sigR: pointToHex(sig.R),
    sigS: sig.s.toString(10),
    ...(contestId ? { contestId } : {}),
  };
}

const names = ['ada', 'grace', 'linus', 'edsger', 'barbara', 'radia', 'frances'];
const choices = [0, 1, 0, 1, 0, 1, 0];
const election = await host.create({ contest: 'Postgres chair', candidates: ['Ada', 'Grace'], trustees: 3, threshold: 2, profile: 'society' });
host.transition(election.id, 'registration');
const creds = names.map(() => issueCredential());
const tokens = host.enroll(election.id, names);
creds.forEach((cred, index) => host.claim(election.id, tokens[index]!.voterId, tokens[index]!.pickupToken, pointToHex(cred.pub)));
host.transition(election.id, 'opening');
host.transition(election.id, 'casting');
const view = host.public(election.id);
const spoiled = castFor(view, creds[0]!, 1);
host.spoil(election.id, ballotIdOf(spoiled.enc.map((cell) => ({ a: pointFromHex(cell.a), b: pointFromHex(cell.b) }))));
const bodies = creds.map((cred, index) => castFor(view, cred, choices[index]!));
const accepted = bodies.map((body) => host.cast(election.id, body));
const again = host.cast(election.id, bodies[1]!);
check('seven ballots are accepted, a repeat of the same ballot is idempotent, and a second choice is not', () => {
  assert.equal(view.phase, 'casting');
  assert.equal(accepted.length, 7);
  assert.equal(again.acceptance.hash, accepted[1]!.acceptance.hash);
  assert.throws(() => host.cast(election.id, castFor(view, creds[1]!, 0)), /already voted/);
  assert.throws(() => host.cast(election.id, spoiled), /challenged/);
  assert.equal(host.public(election.id).numBallots, 7);
  const during = host.inclusion(election.id, accepted[0]!.acceptance.hash);
  assert.equal(during?.accepted, true);
  assert.equal(during?.published, false);
  assert.equal(during?.included, false);
});

const schema = boardSchema(election.id);
const signerSecret = readFileSync(path.join(dir, election.id, 'signer', 'signer.key'), 'utf8').trim();
const beforeClose = await writer();
const secretScan = await beforeClose.query(`SELECT column_name FROM information_schema.columns WHERE table_schema = $1 AND column_name ILIKE '%secret%'`, [schema]);
const stagedTexts = await beforeClose.query(`SELECT encode(payload, 'hex') AS payload FROM ${schema}.staged`);
check('the election schema has no signing-secret column and no sqlite board file', () => {
  assert.equal(secretScan.rows.length, 0);
  assert.equal(stagedTexts.rows.some((row) => String(row.payload).includes(signerSecret)), false);
  assert.equal(readdirSync(path.join(dir, election.id)).includes('board.sqlite'), false);
});
await beforeClose.end();

host.transition(election.id, 'closed');
const published = host.signPublished(election.id);
const anchoredAt = openRemoteBoard(dir, schema, 'orchestrator').getMeta('anchoredAt');
if (!anchoredAt) throw new Error('close did not record an anchor time');
const electionWitness = witnessCheckpoint(dir, schema, anchoredAt, published.signed);
check('close publishes a non-power-of-two tree and an independent witness pins that checkpoint', () => {
  assert.equal(host.public(election.id).numBallots, 7);
  assert.equal(published.signed.seq, 7);
  assert.equal(electionWitness.witness.witnessPubHex === published.signed.signerPubHex, false);
  assert.equal(verifyWitnessRecord(openRemoteBoard(dir, schema, 'orchestrator').payloads(), electionWitness).ok, true);
  for (const row of accepted) {
    const inclusion = host.inclusion(election.id, row.acceptance.hash);
    assert.equal(inclusion?.included, true);
    assert.equal(inclusion?.published, true);
    assert.ok(inclusion && inclusion.proof.length >= 0);
  }
  const oneProof = host.inclusion(election.id, accepted[0]!.acceptance.hash);
  const shortened = openRemoteBoard(dir, schema, 'orchestrator').payloads().slice(0, 4);
  assert.equal(oneProof?.included, true);
  assert.equal(verifyWitnessRecord(shortened, electionWitness).ok, false);
});

host.transition(election.id, 'tallying');
const tally = await host.tally(election.id);
const verified = host.verify(election.id);
const transcriptPath = path.join(dir, 'plurality.json');
writeFileSync(transcriptPath, tally.transcriptJson);
const py = path.resolve(import.meta.dirname, '../../../verifier/.venv/bin/python');
const script = path.resolve(import.meta.dirname, '../../../verifier/vvp-verify-py/vvp_verify.py');
const pyRun = spawnSync(py, [script, transcriptPath], { encoding: 'utf8' });
check('the Postgres election tallies and the Python verifier accepts the transcript', () => {
  assert.deepEqual(tally.results, [4, 3]);
  assert.equal(tally.ok, true);
  assert.equal(verified.ok, true);
  assert.equal(pyRun.status, 0, pyRun.stderr || pyRun.stdout);
});

const shareText = readdirSync(path.join(dir, election.id, 'trustees')).map((name) => readFileSync(path.join(dir, election.id, 'trustees', name, 'share.json'), 'utf8')).join('\n');
const dumpClient = await writer();
const dumpRows = await dumpClient.query(`SELECT encode(payload, 'hex') AS payload FROM ${schema}.entries`);
const dumpMeta = await dumpClient.query(`SELECT k, v FROM ${schema}.meta`);
const dumpCheck = await dumpClient.query(`SELECT seq, root, sig_hex, signer_pub FROM ${schema}.checkpoints`);
const dumped = JSON.stringify({ dumpRows: dumpRows.rows, dumpMeta: dumpMeta.rows, dumpCheck: dumpCheck.rows });
check('database rows do not contain the signing secret or a trustee share', () => {
  assert.equal(JSON.stringify(dumpRows.rows).includes(signerSecret), false);
  assert.equal(JSON.stringify(dumpMeta.rows).includes(signerSecret), false);
  assert.equal(JSON.stringify(dumpCheck.rows).includes(signerSecret), false);
  for (const line of shareText.split('\n').filter((item) => item.length > 0)) {
    const share = JSON.parse(line) as { share: string };
    assert.equal(dumped.includes(share.share), false);
    assert.equal(tally.transcriptJson.includes(share.share), false);
  }
  assert.equal(dumpCheck.rows[0].root, published.signed.root);
  assert.equal(Number(dumpCheck.rows[0].seq), 7);
});
await dumpClient.end();

const boardProc = pidsMatching('board-main.ts').find((pid) => environ(pid).some((item) => item.startsWith('VVP_BOARD_DIR=')));
const castProc = castingPid(path.join(dir, election.id));
const signProc = signerPid(path.join(dir, election.id));
const witnessProc = pidsMatching('witness-main.ts')[0];
check('ordinary service processes do not hold the database URL, and the board process does not hold the signing key', () => {
  assert.ok(boardProc);
  assert.ok(castProc);
  assert.ok(signProc);
  assert.ok(witnessProc);
  assert.equal(environ(boardProc!).some((item) => item.startsWith('VVP_DATABASE_URL=')), true);
  assert.equal(environ(castProc!).some((item) => item.startsWith('VVP_DATABASE_URL=')), false);
  assert.equal(environ(signProc!).some((item) => item.startsWith('VVP_DATABASE_URL=')), false);
  assert.equal(environ(witnessProc!).some((item) => item.startsWith('VVP_DATABASE_URL=')), false);
  assert.equal(environ(boardProc!).some((item) => item.includes(signerSecret)), false);
  assert.equal(openTargets(boardProc!).some((target) => target.includes('signer.key') || target.includes('witness.key') || target.includes('share.json')), false);
  assert.equal(openTargets(signProc!).some((target) => target.includes('share.json')), false);
  const sameUserRead = readFileSync(path.join(dir, election.id, 'signer', 'signer.key'), 'utf8').trim();
  assert.equal(sameUserRead, signerSecret);
});

const dumpedSql = spawnSync(docker, ['exec', 'vvp-pg-test', 'pg_dump', '-U', 'postgres', '-d', 'vvp_ops', '--schema', schema, '--no-owner', '--no-privileges'], { encoding: 'utf8', maxBuffer: 20_000_000 });
check('a database dump restores the checkpoint and does not contain the signing secret', () => {
  assert.equal(dumpedSql.status, 0, dumpedSql.stderr);
  assert.equal(dumpedSql.stdout.includes(signerSecret), false);
  assert.equal(dumpedSql.stdout.includes(published.signed.root), true);
});
spawnSync(docker, ['exec', 'vvp-pg-test', 'psql', '-U', 'postgres', '-d', 'postgres', '-c', 'CREATE DATABASE vvp_restore OWNER vvp_writer'], { encoding: 'utf8' });
const restored = spawnSync(docker, ['exec', '-i', 'vvp-pg-test', 'psql', '-U', 'postgres', '-d', 'vvp_restore', '-v', 'ON_ERROR_STOP=1'], { encoding: 'utf8', input: dumpedSql.stdout, maxBuffer: 20_000_000 });
const restoreClient = new pg.Client({ host: '127.0.0.1', port: 5433, user: 'postgres', database: 'vvp_restore' });
await restoreClient.connect();
const restoredRows = await restoreClient.query(`SELECT root, seq FROM ${schema}.checkpoints`);
check('the restored database has the same checkpoint', () => {
  assert.equal(restored.status, 0, restored.stderr);
  assert.equal(restoredRows.rows[0].root, published.signed.root);
  assert.equal(Number(restoredRows.rows[0].seq), 7);
});
await restoreClient.end();

const restarted = spawnSync(docker, ['restart', 'vvp-pg-test'], { encoding: 'utf8' });
async function waitReady(): Promise<void> {
  for (let i = 0; i < 40; i += 1) {
    try {
      const client = await writer();
      await client.query('SELECT 1');
      await client.end();
      return;
    } catch {
      await new Promise((resolve) => setTimeout(resolve, 500));
    }
  }
  throw new Error('postgres did not accept a connection after restart');
}
await waitReady();
stopBoard(dir);
const recovered = host.public(election.id);
const recoveredCheckpoint = await writer();
const recoveredRow = await recoveredCheckpoint.query(`SELECT root FROM ${schema}.checkpoints`);
const witnessAfter = witnessLog(dir).find((entry) => entry.schema === schema && entry.checkpoint.root === published.signed.root);
check('the election survives a database restart and the witness file still pins the checkpoint', () => {
  assert.equal(restarted.status, 0, restarted.stderr);
  assert.equal(recovered.phase, 'tallying');
  assert.equal(recovered.numBallots, 7);
  assert.equal(recoveredRow.rows[0].root, published.signed.root);
  assert.ok(witnessAfter);
  assert.equal(verifyWitnessRecord(openRemoteBoard(dir, schema, 'orchestrator').payloads(), witnessAfter!).ok, true);
});
await recoveredCheckpoint.end();

const grant = new pg.Client({ host: '127.0.0.1', port: 5433, user: 'postgres', database: 'vvp_ops' });
await grant.connect();
await grant.query('GRANT CONNECT ON DATABASE vvp_ops TO vvp_reader');
await grant.query(`GRANT USAGE ON SCHEMA ${schema} TO vvp_reader`);
await grant.query(`GRANT SELECT ON ALL TABLES IN SCHEMA ${schema} TO vvp_reader`);
await grant.end();
const reader = new pg.Client({ host: '127.0.0.1', port: 5433, user: 'vvp_reader', database: 'vvp_ops' });
await reader.connect();
const readable = await reader.query(`SELECT COUNT(*)::int AS n FROM ${schema}.entries`);
let readerWriteFailed = false;
try {
  await reader.query(`INSERT INTO ${schema}.meta (k, v) VALUES ('forged', '1')`);
} catch {
  readerWriteFailed = true;
}
check('a database reader can see the log and cannot write it or sign', () => {
  assert.equal(Number(readable.rows[0].n), 7);
  assert.equal(readerWriteFailed, true);
});
await reader.end();

const club = await host.create({
  contest: 'Postgres club',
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
const clubCred = issueCredential();
const [clubToken] = host.enroll(club.id, ['ada']);
host.claim(club.id, clubToken!.voterId, clubToken!.pickupToken, pointToHex(clubCred.pub));
host.transition(club.id, 'opening');
host.transition(club.id, 'casting');
const clubView = host.public(club.id);
host.cast(club.id, castFor({ contest: 'chair', candidates: ['Ada', 'Grace'], publicKey: clubView.publicKey }, clubCred, 0, 'chair'));
host.cast(club.id, castFor({ contest: 'budget', candidates: ['Spend', 'Save'], publicKey: clubView.publicKey }, clubCred, 1, 'budget'));
host.transition(club.id, 'closed');
host.transition(club.id, 'tallying');
const clubTally = await host.tally(club.id);
check('a hierarchical election uses a Postgres leaf schema per contest', () => {
  assert.equal(clubTally.ok, true);
  assert.deepEqual(clubTally.contests?.map((leaf) => leaf.results), [[1, 0], [0, 1], [0, 0]]);
  assert.equal(host.verify(club.id).ok, true);
  assert.equal(readdirSync(path.join(dir, club.id, 'leaves'), { withFileTypes: true }).some((entry) => entry.name.endsWith('.sqlite')), false);
  const chair = boardSchema(club.id, 'chair');
  const counted = spawnSync(docker, ['exec', 'vvp-pg-test', 'psql', '-U', 'vvp_writer', '-d', 'vvp_ops', '-tAc', `SELECT COUNT(*) FROM ${chair}.entries`], { encoding: 'utf8' });
  assert.equal(counted.stdout.trim(), '1');
});

const ranked = await host.create({
  contest: 'Postgres board',
  candidates: ['Ada', 'Grace', 'Lin'],
  trustees: 2,
  threshold: 2,
  profile: 'society',
  method: 'borda',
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
  };
}
host.cast(ranked.id, castRanking(rankedCreds[0]!, [0, 1, 2]));
host.cast(ranked.id, castRanking(rankedCreds[1]!, [2, 0, 1]));
host.transition(ranked.id, 'closed');
host.transition(ranked.id, 'tallying');
const rankedTally = await host.tally(ranked.id);
const rankedSchema = boardSchema(ranked.id);
const rankedAnchored = openRemoteBoard(dir, rankedSchema, 'orchestrator').getMeta('anchoredAt');
if (!rankedAnchored) throw new Error('ranked close did not record an anchor time');
const rankedWitness = witnessCheckpoint(dir, rankedSchema, rankedAnchored, host.signPublished(ranked.id).signed);
check('a ranked election on Postgres tallies and does not verify under the plurality checkpoint', () => {
  assert.deepEqual(rankedTally.results, [2, 3, 1]);
  assert.equal(rankedTally.ok, true);
  assert.equal(host.verify(ranked.id).ok, true);
  assert.equal(verifyWitnessRecord(openRemoteBoard(dir, boardSchema(ranked.id), 'orchestrator').payloads(), electionWitness).ok, false);
  assert.equal(verifyWitnessRecord(openRemoteBoard(dir, boardSchema(election.id), 'orchestrator').payloads(), rankedWitness).ok, false);
  const rankedJson = path.join(dir, 'ranked.json');
  writeFileSync(rankedJson, rankedTally.transcriptJson);
  const rankedPy = spawnSync(py, [script, rankedJson], { encoding: 'utf8' });
  assert.equal(rankedPy.status, 0, rankedPy.stderr || rankedPy.stdout);
});

await host.closeTrustees();
stopWitness(dir);
stopBoard(dir);
rmSync(dir, { recursive: true, force: true });
await adminQuery(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname IN ('vvp_ops', 'vvp_restore') AND pid <> pg_backend_pid()`);
await adminQuery('DROP DATABASE IF EXISTS vvp_restore');

if (failed) {
  console.error(`${failed} failed`);
  process.exit(1);
}
console.log('postgres election qualification passed');
process.exit(0);
