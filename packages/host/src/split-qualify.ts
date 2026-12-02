/**
 * Four processes on one host. The public process and the coordinator do not
 * read the registrar bearer or the casting bearer. The registrar process does
 * not read the casting bearer. The cast process does not read the registrar
 * bearer. None of them holds a trustee share. They still share this kernel
 * and this user, so this is not an independent trust boundary.
 *
 * An inclusion proof shows membership in the committed record. It does not
 * show that the record is complete.
 */
import { mkdtempSync, openSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { spawn, type ChildProcess } from 'node:child_process';
import assert from 'node:assert/strict';
import { issueCredential, sign } from '../../../reference/src/credentials.ts';
import { encryptSelection } from '../../../reference/src/election.ts';
import { electionContext, signingBytes } from '../../../reference/src/codec.ts';
import { pointFromHex, pointToHex } from '../../../reference/src/group.ts';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';
import {
  DurableBoard,
  acceptedButOmitted,
  conflictingHistory,
  consistencyProof,
  verifyConsistency,
  verifyInclusion,
  type SignedRoot,
} from './board.ts';
import type { CastBodyIn } from './service.ts';

const dir = mkdtempSync(path.join(tmpdir(), 'vvp-split-'));
const logPath = path.join(dir, 'supervisor.log');
const logFd = openSync(logPath, 'a');
const tsx = path.join(import.meta.dirname, '../node_modules/.bin/tsx');
const ports = { public: 18787, registrar: 18788, cast: 18789, coordinator: 18790 };
let failed = 0;
let supervisor: ChildProcess | null = null;
let restart: ChildProcess | null = null;

function check(name: string, fn: () => void): void {
  try {
    fn();
    console.log('ok', name);
  } catch (err) {
    failed += 1;
    console.error('FAIL', name, err instanceof Error ? err.message : err);
  }
}

async function call(port: number, method: string, urlPath: string, body?: unknown): Promise<{ status: number; json: Record<string, unknown> }> {
  const res = await fetch(`http://127.0.0.1:${port}${urlPath}`, {
    method,
    headers: body === undefined ? { accept: 'application/json' } : { accept: 'application/json', 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  const json = text ? JSON.parse(text) as Record<string, unknown> : {};
  return { status: res.status, json };
}

async function waitHealth(port: number): Promise<Record<string, unknown>> {
  const start = Date.now();
  let last = '';
  while (Date.now() - start < 25000) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/api/health`);
      if (res.ok) return await res.json() as Record<string, unknown>;
      last = await res.text();
    } catch (err) {
      last = err instanceof Error ? err.message : String(err);
    }
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  const logged = readFileSync(logPath, 'utf8').slice(-2500);
  throw new Error(`port ${port} did not come up: ${last}\n${logged}`);
}

function castBody(el: { contest: string; candidates: string[]; publicKey: string }, cred: ReturnType<typeof issueCredential>, choice: number): CastBodyIn {
  const pk = pointFromHex(el.publicKey);
  const { selection } = encryptSelection(pk, choice, el.candidates.length);
  const ctx = electionContext(el.contest, pk, el.candidates);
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
  };
}

function flags(health: Record<string, unknown>): { registrar: number; casting: number; coordinator: number; registrarCache: number; castingCache: number } {
  return {
    registrar: Number(health.registrarTokenReads),
    casting: Number(health.castingTokenReads),
    coordinator: Number(health.coordinatorKeyReads),
    registrarCache: Number(health.registrarBearerCache),
    castingCache: Number(health.castingBearerCache),
  };
}

async function killGroup(child: ChildProcess | null): Promise<void> {
  const pid = child?.pid;
  if (!pid) return;
  try { process.kill(-pid, 'SIGTERM'); } catch { try { process.kill(pid, 'SIGTERM'); } catch { /* already gone */ } }
  await new Promise((resolve) => setTimeout(resolve, 400));
  try { process.kill(-pid, 'SIGKILL'); } catch { /* already gone */ }
}

try {
  supervisor = spawn(tsx, [path.join(import.meta.dirname, 'main.ts')], {
    cwd: path.join(import.meta.dirname, '..'),
    env: {
      ...process.env,
      VVP_ROLE: 'supervisor',
      VVP_DATA: dir,
      VVP_BIND: '127.0.0.1',
      VVP_PORT: String(ports.public),
      VVP_REGISTRAR_PORT: String(ports.registrar),
      VVP_CAST_PORT: String(ports.cast),
      VVP_COORDINATOR_PORT: String(ports.coordinator),
    },
    detached: true,
    stdio: ['ignore', logFd, logFd],
  });
  const healths = {
    public: await waitHealth(ports.public),
    registrar: await waitHealth(ports.registrar),
    cast: await waitHealth(ports.cast),
    coordinator: await waitHealth(ports.coordinator),
  };
  check('each process reports its own role on this shared host', () => {
    assert.equal(healths.public.role, 'public');
    assert.equal(healths.registrar.role, 'registrar');
    assert.equal(healths.cast.role, 'cast');
    assert.equal(healths.coordinator.role, 'coordinator');
    for (const row of Object.values(healths)) {
      assert.equal(row.trustBoundary, 'shared-host');
      assert.equal(row.sameUserCanReadFiles, true);
      assert.equal(row.opensTrusteeShare, false);
      assert.equal(row.opensBoardSigner, false);
      assert.equal(row.opensRegistrarToken, false);
      assert.equal(row.opensCastingToken, false);
      assert.equal(row.opensCoordinatorKey, false);
    }
  });
  const status = await call(ports.public, 'GET', '/api/status');
  check('the public process states the shared-kernel limit', () => {
    assert.equal(status.json.softwareIndependent, false);
    assert.equal(status.json.electionGuardProfile, 'not-implemented');
    assert.equal(status.json.docker, 'sqlite-board');
    assert.equal(status.json.holdsDatabaseUrl, false);
    assert.match(String(status.json.trustBoundaryNote), /does not hold trustee shares/);
    assert.match(String(status.json.trustBoundaryNote), /not independent trust boundaries/);
    assert.match(String(status.json.trustBoundaryNote), /does not open the registrar token/);
  });

  const refusedCreate = await call(ports.public, 'POST', '/api/elections', { contest: 'no', candidates: ['A', 'B'], trustees: 1, threshold: 1, profile: 'society' });
  check('the public process refuses to create an election', () => {
    assert.equal(refusedCreate.status, 403);
    assert.match(String(refusedCreate.json.error), /cannot create/);
  });

  const created = await call(ports.coordinator, 'POST', '/api/elections', {
    contest: 'Split chair', candidates: ['Ada', 'Grace'], trustees: 1, threshold: 1, profile: 'society',
  });
  const id = String(created.json.id);
  check('the coordinator creates the election', () => {
    assert.equal(created.status, 201, JSON.stringify(created.json));
    assert.equal(created.json.phase, 'draft');
  });
  const afterCreate = {
    public: flags(await waitHealth(ports.public)),
    registrar: flags(await waitHealth(ports.registrar)),
    cast: flags(await waitHealth(ports.cast)),
    coordinator: flags(await waitHealth(ports.coordinator)),
  };
  check('create does not put a bearer in the coordinator or the public process', () => {
    assert.equal(afterCreate.public.registrar, 0);
    assert.equal(afterCreate.public.casting, 0);
    assert.equal(afterCreate.public.registrarCache, 0);
    assert.equal(afterCreate.public.castingCache, 0);
    assert.equal(afterCreate.coordinator.registrar, 0);
    assert.equal(afterCreate.coordinator.casting, 0);
    assert.equal(afterCreate.coordinator.coordinator, 0);
    assert.equal(afterCreate.coordinator.registrarCache, 0);
    assert.equal(afterCreate.coordinator.castingCache, 0);
    assert.equal(afterCreate.registrar.registrar, 0);
    assert.equal(afterCreate.cast.casting, 0);
  });

  const refusedRoster = await call(ports.coordinator, 'POST', `/api/elections/${id}/roster`, { voterIds: ['ada'] });
  check('the coordinator refuses enrollment', () => {
    assert.equal(refusedRoster.status, 403);
    assert.match(String(refusedRoster.json.error), /cannot enroll/);
  });
  await call(ports.coordinator, 'POST', `/api/elections/${id}/transition`, { to: 'registration' });
  const cred = issueCredential();
  const roster = await call(ports.registrar, 'POST', `/api/elections/${id}/roster`, { voterIds: ['ada'] });
  const token = (roster.json as unknown as { voterId: string; pickupToken: string }[])[0]!;
  const claimed = await call(ports.registrar, 'POST', `/api/elections/${id}/claim`, {
    voterId: token.voterId, pickupToken: token.pickupToken, credentialPub: pointToHex(cred.pub),
  });
  check('the registrar enrolls and the response has no voter secret', () => {
    assert.equal(roster.status, 200, JSON.stringify(roster.json));
    assert.equal(claimed.status, 200, JSON.stringify(claimed.json));
    assert.equal(JSON.stringify(claimed.json).includes(cred.secret.toString(10)), false);
  });
  const frozen = await call(ports.registrar, 'POST', `/api/elections/${id}/freeze`, {});
  const rollText = readFileSync(path.join(dir, id, 'roll-public.json'), 'utf8');
  check('the published roll has a signature and no pickup token', () => {
    assert.equal(frozen.status, 200, JSON.stringify(frozen.json));
    assert.equal(typeof frozen.json.sigHex, 'string');
    assert.equal(rollText.includes(token.pickupToken), false);
    assert.equal(rollText.includes(cred.secret.toString(10)), false);
  });
  const afterEnroll = {
    registrar: flags(await waitHealth(ports.registrar)),
    cast: flags(await waitHealth(ports.cast)),
    coordinator: flags(await waitHealth(ports.coordinator)),
    public: flags(await waitHealth(ports.public)),
  };
  check('only the registrar process has read the registrar bearer', () => {
    assert.ok(afterEnroll.registrar.registrar > 0);
    assert.equal(afterEnroll.registrar.casting, 0);
    assert.equal(afterEnroll.registrar.coordinator, 0);
    assert.equal(afterEnroll.cast.casting, 0);
    assert.equal(afterEnroll.cast.registrar, 0);
    assert.equal(afterEnroll.coordinator.registrar, 0);
    assert.equal(afterEnroll.coordinator.casting, 0);
    assert.equal(afterEnroll.public.registrar, 0);
    assert.equal(afterEnroll.public.casting, 0);
  });

  const opened = await call(ports.coordinator, 'POST', `/api/elections/${id}/transition`, { to: 'opening' });
  await call(ports.coordinator, 'POST', `/api/elections/${id}/transition`, { to: 'casting' });
  check('the coordinator opens from the published roll', () => {
    assert.equal(opened.status, 200, JSON.stringify(opened.json));
    assert.equal(opened.json.phase, 'opening');
  });
  const pub = (await call(ports.public, 'GET', `/api/elections/${id}`)).json as { contest: string; candidates: string[]; publicKey: string };
  const refusedCast = await call(ports.public, 'POST', `/api/elections/${id}/cast`, castBody(pub, cred, 0));
  check('the public process refuses a ballot', () => {
    assert.equal(refusedCast.status, 403);
    assert.match(String(refusedCast.json.error), /cannot cast/);
  });
  const cast = await call(ports.cast, 'POST', `/api/elections/${id}/cast`, castBody(pub, cred, 0));
  const acceptance = cast.json.acceptance as { hash: string; sigHex: string; signerPubHex: string };
  check('the cast process accepts a ballot and returns no secret', () => {
    assert.equal(cast.status, 200, JSON.stringify(cast.json));
    assert.match(acceptance.hash, /^[0-9a-f]{64}$/);
    assert.equal(JSON.stringify(cast.json).includes(cred.secret.toString(10)), false);
  });
  const replay = await call(ports.cast, 'POST', `/api/elections/${id}/cast`, castBody(pub, cred, 1));
  check('a replayed credential is rejected', () => {
    assert.equal(replay.status, 400);
    assert.match(String(replay.json.error), /already voted/);
  });
  const pending = await call(ports.public, 'GET', `/api/elections/${id}/inclusion/${acceptance.hash}`);
  check('acceptance is recorded before the ballot is published', () => {
    assert.equal(pending.status, 200);
    assert.equal(pending.json.accepted, true);
    assert.equal(pending.json.published, false);
    assert.equal(pending.json.included, false);
    assert.equal(pending.json.payloadHex, null);
  });
  const unknown = await call(ports.public, 'GET', `/api/elections/${id}/inclusion/${'ab'.repeat(32)}`);
  check('an unknown acceptance hash is not found', () => assert.equal(unknown.status, 404));

  const closed = await call(ports.coordinator, 'POST', `/api/elections/${id}/transition`, { to: 'closed' });
  const beforeSign = await call(ports.public, 'GET', `/api/elections/${id}/board`);
  check('close does not make the public process request a signature', () => {
    assert.equal(closed.status, 200, JSON.stringify(closed.json));
    assert.equal(beforeSign.json.signed, null);
  });
  const checkpoint = await call(ports.cast, 'POST', `/api/elections/${id}/checkpoint`, {});
  const board = await call(ports.public, 'GET', `/api/elections/${id}/board`);
  const listed = await call(ports.public, 'GET', `/api/elections/${id}/inclusion/${acceptance.hash}`);
  check('the published ballot is included and the stored checkpoint verifies', () => {
    assert.equal(checkpoint.status, 200, JSON.stringify(checkpoint.json));
    assert.equal(listed.status, 200);
    assert.equal(listed.json.published, true);
    assert.equal(listed.json.included, true);
    const payloadHex = String(listed.json.payloadHex);
    assert.equal(bytesToHex(sha256(hexToBytes(payloadHex))), acceptance.hash);
    const proof = listed.json.proof as { side: 'L' | 'R'; hash: string }[];
    assert.equal(verifyInclusion(hexToBytes(payloadHex), listed.json.index as number, proof, String(listed.json.root), listed.json.size as number), true);
    assert.equal(JSON.stringify(listed.json).includes(cred.secret.toString(10)), false);
    const signed = board.json.signed as SignedRoot;
    const stored = JSON.parse(readFileSync(path.join(dir, id, 'checkpoint.json'), 'utf8')) as SignedRoot & { anchoredAt: string };
    assert.equal(DurableBoard.verifySignedRoot(signed, stored.anchoredAt), true);
    const forged = { ...signed, root: '11'.repeat(32) };
    assert.equal(conflictingHistory(signed, forged), true);
    assert.equal(DurableBoard.verifySignedRoot(forged, stored.anchoredAt), false);
    const leaves = (board.json.entries as { payloadHex: string }[]).map((row) => hexToBytes(row.payloadHex));
    assert.equal(acceptedButOmitted(acceptance.hash, String(listed.json.sigHex), String(listed.json.signerPubHex), leaves), false);
    assert.equal(acceptedButOmitted(acceptance.hash, String(listed.json.sigHex), String(listed.json.signerPubHex), []), true);
    const same = consistencyProof(leaves, leaves.length);
    assert.equal(verifyConsistency(leaves.length, leaves.length, String(board.json.root), String(board.json.root), same), true);
    assert.equal(verifyConsistency(leaves.length, leaves.length, String(board.json.root), '11'.repeat(32), []), false);
  });

  const afterCast = {
    public: flags(await waitHealth(ports.public)),
    cast: flags(await waitHealth(ports.cast)),
    coordinator: flags(await waitHealth(ports.coordinator)),
  };
  check('the public process and the coordinator still have no service bearer', () => {
    assert.equal(afterCast.public.registrar, 0);
    assert.equal(afterCast.public.casting, 0);
    assert.equal(afterCast.public.castingCache, 0);
    assert.equal(afterCast.coordinator.registrar, 0);
    assert.equal(afterCast.coordinator.casting, 0);
    assert.equal(afterCast.coordinator.castingCache, 0);
    assert.equal(afterCast.coordinator.coordinator, 0);
    assert.ok(afterCast.cast.casting > 0);
    assert.equal(afterCast.cast.registrar, 0);
    assert.equal(afterCast.cast.coordinator, 0);
  });

  const second = await call(ports.coordinator, 'POST', '/api/elections', {
    contest: 'Other chair', candidates: ['Ada', 'Grace'], trustees: 1, threshold: 1, profile: 'society',
  });
  const other = await call(ports.public, 'GET', `/api/elections/${String(second.json.id)}/inclusion/${acceptance.hash}`);
  check('an acceptance from one election is not a member of another', () => {
    assert.equal(second.status, 201, JSON.stringify(second.json));
    assert.equal(other.status, 404);
  });

  restart = spawn(tsx, [path.join(import.meta.dirname, 'main.ts')], {
    cwd: path.join(import.meta.dirname, '..'),
    env: {
      ...process.env,
      VVP_ROLE: 'public',
      VVP_DATA: dir,
      VVP_BIND: '127.0.0.1',
      VVP_PORT: '18791',
    },
    detached: true,
    stdio: ['ignore', logFd, logFd],
  });
  await waitHealth(18791);
  const again = await call(18791, 'GET', `/api/elections/${id}/inclusion/${acceptance.hash}`);
  check('a fresh public process still finds the acceptance', () => {
    assert.equal(again.status, 200);
    assert.equal(again.json.accepted, true);
    assert.equal(again.json.included, true);
  });
  await killGroup(restart);
  restart = null;

  const refusedTally = await call(ports.cast, 'POST', `/api/elections/${id}/tally`, {});
  await call(ports.coordinator, 'POST', `/api/elections/${id}/transition`, { to: 'tallying' });
  const tally = await call(ports.coordinator, 'POST', `/api/elections/${id}/tally`, {});
  const afterTally = flags(await waitHealth(ports.coordinator));
  check('only the tally reads the coordinator key, and the tally is [1, 0]', () => {
    assert.equal(refusedTally.status, 403);
    assert.equal(tally.status, 200, JSON.stringify(tally.json));
    assert.deepEqual(tally.json.results, [1, 0]);
    assert.ok(afterTally.coordinator > 0);
    assert.equal(afterTally.registrar, 0);
    assert.equal(afterTally.casting, 0);
  });
  const transcript = await call(ports.public, 'GET', `/api/elections/${id}/transcript`);
  check('the public transcript read does not tally again', () => {
    assert.equal(transcript.status, 200);
    assert.equal((transcript.json as { results?: number[] }).results?.[0], 1);
  });
} catch (err) {
  failed += 1;
  console.error('FAIL split rehearsal', err instanceof Error ? err.message : err);
} finally {
  await killGroup(restart);
  await killGroup(supervisor);
  rmSync(dir, { recursive: true, force: true });
}

if (failed) {
  console.error(`${failed} split check(s) failed`);
  process.exit(1);
}
console.log('split rehearsal passed');
