// Disposable Postgres qualification. Trust auth, no password, localhost only.
// This is not a production deployment and not a pilot.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { ed25519 } from '@noble/curves/ed25519';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils';
import pg from 'pg';
import { conflictingHistory, merkleHash } from './board.ts';
import { acceptedButOmitted, consistencyProof, PgBoard, signWitness, verifyOffline, type OfflineBoard } from './pg-board.ts';

const docker = '/mnt/c/Program Files/Docker/Docker/resources/bin/docker.exe';
const config = { host: '127.0.0.1', port: 5433, user: 'postgres', database: 'vvp' };
let failed = 0;

function check(name: string, fn: () => Promise<void> | void): Promise<void> {
  return Promise.resolve()
    .then(fn)
    .then(() => console.log('ok', name))
    .catch((err) => {
      failed += 1;
      console.error('FAIL', name, err instanceof Error ? err.stack ?? err.message : err);
    });
}

async function connect(): Promise<pg.Client> {
  const client = new pg.Client(config);
  await client.connect();
  return client;
}

async function waitReady(): Promise<void> {
  for (let i = 0; i < 30; i += 1) {
    try {
      const client = await connect();
      await client.query('SELECT 1');
      await client.end();
      return;
    } catch {
      await new Promise((resolve) => setTimeout(resolve, 500));
    }
  }
  throw new Error('postgres did not accept a connection after restart');
}

const signer = ed25519.utils.randomPrivateKey();
const witness = ed25519.utils.randomPrivateKey();
const secretHex = bytesToHex(signer);
const signing = {
  signerPubHex: bytesToHex(ed25519.getPublicKey(signer)),
  sign(message: Uint8Array) { return ed25519.sign(message, signer); },
};

const admin = await connect();
await admin.query('DROP SCHEMA IF EXISTS board_a CASCADE');
await admin.query('DROP SCHEMA IF EXISTS board_b CASCADE');
const board = new PgBoard(admin, 'board_a', signing);
await board.open();

await check('duplicate nullifier rolls back the staged payload', async () => {
  const first = await board.accept('aa'.repeat(32), 'm', utf8ToBytes('one'));
  assert.equal(first.signerPubHex, bytesToHex(board.signerPub));
  await assert.rejects(() => board.accept('aa'.repeat(32), 'z', utf8ToBytes('two')), /duplicate nullifier/);
  const staged = await admin.query('SELECT COUNT(*)::int AS n FROM board_a.staged');
  assert.equal(Number(staged.rows[0].n), 1);
});

await check('two concurrent accepts of one nullifier keep a single row', async () => {
  const left = await connect();
  const right = await connect();
  const a = new PgBoard(left, 'board_a', signing);
  const b = new PgBoard(right, 'board_a', signing);
  await a.open();
  await b.open();
  const results = await Promise.allSettled([
    a.accept('bb'.repeat(32), 'a', utf8ToBytes('left')),
    b.accept('bb'.repeat(32), 'b', utf8ToBytes('right')),
  ]);
  const ok = results.filter((item) => item.status === 'fulfilled');
  const rejected = results.filter((item) => item.status === 'rejected');
  assert.equal(ok.length, 1);
  assert.equal(rejected.length, 1);
  assert.match(String((rejected[0] as PromiseRejectedResult).reason), /duplicate nullifier/);
  const count = await admin.query('SELECT COUNT(*)::int AS n FROM board_a.nullifiers WHERE id = $1', ['bb'.repeat(32)]);
  assert.equal(Number(count.rows[0].n), 1);
  await left.end();
  await right.end();
});

await check('an aborted transaction is not visible', async () => {
  const writer = await connect();
  const id = 'cc'.repeat(32);
  await writer.query('BEGIN');
  await writer.query('INSERT INTO board_a.nullifiers (id) VALUES ($1)', [id]);
  const inside = await writer.query('SELECT COUNT(*)::int AS n FROM board_a.nullifiers WHERE id = $1', [id]);
  assert.equal(Number(inside.rows[0].n), 1);
  writer.on('error', () => undefined);
  (writer as unknown as { connection: { stream: { destroy(): void } } }).connection.stream.destroy();
  await new Promise((resolve) => setTimeout(resolve, 200));
  const outside = await admin.query('SELECT COUNT(*)::int AS n FROM board_a.nullifiers WHERE id = $1', [id]);
  assert.equal(Number(outside.rows[0].n), 0);
});

await check('publication order, omission evidence, and offline consistency', async () => {
  const late = await board.accept('dd'.repeat(32), 'm-late', utf8ToBytes('late'));
  const early = await board.accept('ee'.repeat(32), 'a-early', utf8ToBytes('early'));
  assert.equal(await board.publishStaged(), 4);
  const payloads = await board.payloads();
  const text = payloads.map((item) => new TextDecoder().decode(item));
  assert.equal(text.length, 4);
  assert.ok(text.includes('early'));
  assert.ok(text.includes('late'));
  assert.ok(text.includes('one'));
  assert.ok(text.includes('left') || text.includes('right'));
  assert.ok(text.indexOf('early') < text.indexOf('late'));
  const anchoredAt = '2026-12-02T00:00:00.000Z';
  const signed = await board.signRoot(anchoredAt);
  const witnessed = signWitness(signed, anchoredAt, witness);
  const dumped = await board.dump();
  assert.equal(dumped.includes(secretHex), false);
  assert.equal(dumped.includes(bytesToHex(witness)), false);
  const mid = payloads.length - 1;
  const offline: OfflineBoard = {
    payloadsHex: payloads.map((item) => bytesToHex(item)),
    anchoredAt,
    checkpoint: signed,
    witness: witnessed,
    prefixSize: mid,
    prefixRoot: bytesToHex(merkleHash(payloads.slice(0, mid))),
    consistency: consistencyProof(payloads, mid),
  };
  assert.deepEqual(verifyOffline(offline), { ok: true, reason: 'export matches the checkpoint, the witness, and the prefix' });
  const tampered: OfflineBoard = {
    ...offline,
    payloadsHex: offline.payloadsHex.slice(0, -1),
    checkpoint: { ...offline.checkpoint, seq: offline.checkpoint.seq - 1 },
  };
  assert.equal(verifyOffline(tampered).ok, false);
  assert.equal(acceptedButOmitted(early.hash, early.sigHex, early.signerPubHex, payloads), false);
  assert.equal(acceptedButOmitted(late.hash, late.sigHex, late.signerPubHex, payloads.slice(0, -1)), true);
});

await check('a second history at the same size conflicts', async () => {
  const otherClient = await connect();
  const otherSecret = ed25519.utils.randomPrivateKey();
  const other = new PgBoard(otherClient, 'board_b', {
    signerPubHex: bytesToHex(ed25519.getPublicKey(otherSecret)),
    sign(message: Uint8Array) { return ed25519.sign(message, otherSecret); },
  });
  await other.open();
  for (const byte of [1, 2, 3, 4]) await other.append(utf8ToBytes(`different-history-${byte}`));
  const anchoredAt = '2026-12-02T00:00:00.000Z';
  const a = await board.signRoot(anchoredAt);
  const b = await other.signRoot(anchoredAt);
  assert.equal(a.seq, b.seq);
  assert.equal(conflictingHistory(a, b), true);
  await otherClient.end();
});

await check('a committed row survives a container restart', async () => {
  await admin.query('CREATE TABLE IF NOT EXISTS board_a.durable_marker (id TEXT PRIMARY KEY)');
  await admin.query('INSERT INTO board_a.durable_marker (id) VALUES ($1) ON CONFLICT DO NOTHING', ['kept']);
  await admin.end();
  const restarted = spawnSync(docker, ['restart', 'vvp-pg-test'], { encoding: 'utf8' });
  if (restarted.status !== 0) throw new Error(restarted.stderr || 'docker restart failed');
  await waitReady();
  const again = await connect();
  const row = await again.query('SELECT id FROM board_a.durable_marker');
  assert.deepEqual(row.rows.map((item) => item.id), ['kept']);
  const leaves = await again.query('SELECT COUNT(*)::int AS n FROM board_a.entries');
  assert.equal(Number(leaves.rows[0].n), 4);
  await again.end();
});

if (failed) {
  console.error(`${failed} failed`);
  process.exit(1);
}
console.log('postgres board qualification passed');
