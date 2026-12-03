/**
 * HTTP rehearsal of one secret-ballot election and one public governance vote.
 * The casting body is ciphertexts and proofs. It does not contain the choice.
 */
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
import { issueCredential, sign } from '../../../reference/src/credentials.ts';
import { encryptSelection } from '../../../reference/src/election.ts';
import { electionContext, signingBytes } from '../../../reference/src/codec.ts';
import { FS_DST, H, N, PEDERSEN_H_LABEL, pointFromHex, pointToHex } from '../../../reference/src/group.ts';
import { MERKLE_LEAF_PREFIX, MERKLE_NODE_PREFIX, verifyInclusion } from './board.ts';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils';
import { ElectionHost, ballotIdOf, type CastBodyIn } from './service.ts';
import { startServer } from './http.ts';

const dir = mkdtempSync(path.join(tmpdir(), 'vvp-http-'));
const host = new ElectionHost(dir);
const server = await startServer(host, 0);
const base = `http://127.0.0.1:${server.port}`;
let failed = 0;

async function call(method: string, urlPath: string, body?: unknown): Promise<{ status: number; json: Record<string, unknown> }> {
  const res = await fetch(base + urlPath, {
    method,
    headers: body === undefined ? { accept: 'application/json' } : { accept: 'application/json', 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const json = await res.json() as Record<string, unknown>;
  return { status: res.status, json };
}

function check(name: string, fn: () => void): void {
  try { fn(); console.log('ok', name); }
  catch (err) { failed++; console.error('FAIL', name, err instanceof Error ? err.message : err); }
}

const blankContest = await call('POST', '/api/elections', { contest: '   ', candidates: ['Ada', 'Grace'], trustees: 1, threshold: 1, profile: 'society' });
check('a blank contest name is rejected', () => {
  assert.equal(blankContest.status, 400);
  assert.equal(blankContest.json.error, 'contest name cannot be blank');
});
const highThreshold = await call('POST', '/api/elections', { contest: 'Limits', candidates: ['Ada', 'Grace'], trustees: 1, threshold: 3, profile: 'society' });
check('a threshold above the trustee count is a sentence', () => {
  assert.equal(highThreshold.status, 400);
  assert.equal(highThreshold.json.error, 'threshold cannot exceed trustees');
});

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

try {
  const health = await call('GET', '/api/health');
  check('health', () => assert.equal(health.json.ok, true));
  const status = await call('GET', '/api/status');
  check('single-process host discloses its shared trust boundary', () => {
    assert.equal(status.json.trustBoundary, 'shared-host');
    assert.equal(status.json.holdsDatabaseUrl, false);
    assert.match(String(status.json.trustBoundaryNote), /does not hold trustee shares/);
    assert.match(String(status.json.trustBoundaryNote), /not independent trust boundaries/);
    assert.equal(status.json.softwareIndependent, false);
    assert.equal(status.json.electionGuardProfile, 'not-implemented');
  });

  const before = await call('GET', '/api/elections');
  const atlas = await call('GET', '/api/research/atlas');
  check('research atlas is isolated and not a formal proof', () => {
    assert.equal(atlas.status, 200);
    assert.equal(atlas.json.isolatedFromElections, true);
    assert.equal(atlas.json.formallyVerified, false);
    const entries = atlas.json.entries as { id: string; disposition: string; formallyVerified: boolean }[];
    assert.equal(entries.find((entry) => entry.id === 'no-novel-cipher')?.disposition, 'rejected');
    assert.equal(entries.find((entry) => entry.id === 'rh-not-proved-here')?.disposition, 'cited');
    assert.equal(entries.every((entry) => entry.formallyVerified === false), true);
  });
  const idleZeros = await call('GET', '/api/research/zeros');
  check('cited zeta ordinates are not labeled as a fresh computation', () => {
    assert.equal(idleZeros.status, 200);
    assert.equal(idleZeros.json.computed, false);
    assert.equal(idleZeros.json.provesRh, false);
  });
  const zeros = await call('GET', '/api/research/zeros?recompute=1&terms=40');
  check('a requested zeta sample is computed in the research handler', () => {
    assert.equal(zeros.status, 200);
    assert.equal(zeros.json.computed, true);
    assert.equal(zeros.json.terms, 40);
    assert.equal(zeros.json.provesRh, false);
    const rows = zeros.json.rows as { magnitude: number }[];
    assert.equal(rows.length, 10);
    assert.equal(rows.every((row) => Number.isFinite(row.magnitude)), true);
  });
  const refusedLab = await call('POST', '/api/research/experiments', { experiment: 'miller-bach', accessesLiveElection: true });
  check('research refuses a live election', () => {
    assert.equal(refusedLab.status, 400);
    assert.match(String(refusedLab.json.error), /live election/);
  });
  const miller = await call('POST', '/api/research/experiments', { experiment: 'miller-bach' });
  check('the Miller–Bach sample runs without opening an election', () => {
    assert.equal(miller.status, 200);
    assert.equal(miller.json.formallyVerified, false);
    const record = miller.json.record as { status: string; result: { provesGrh: boolean; disagreements: number; votingProfileUnchanged: boolean } };
    assert.equal(record.status, 'pass');
    assert.equal(record.result.disagreements, 0);
    assert.equal(record.result.provesGrh, false);
    assert.equal(record.result.votingProfileUnchanged, true);
  });
  const squeezed = await call('POST', '/api/research/experiments', { experiment: 'compression' });
  check('the compression sample restores a synthetic transcript', () => {
    assert.equal(squeezed.status, 200);
    const result = (squeezed.json.record as { status: string; result: { pass: boolean; assuranceUnchanged: boolean; notAdaptivePcm: boolean } }).result;
    assert.equal(result.pass, true);
    assert.equal(result.assuranceUnchanged, true);
    assert.equal(result.notAdaptivePcm, true);
  });
  const checkpoint = await call('POST', '/api/research/experiments', { experiment: 'checkpoint' });
  check('the hybrid checkpoint sample stays out of voting', () => {
    assert.equal(checkpoint.status, 200);
    const result = (checkpoint.json.record as { status: string; result: { pass: boolean; quantumResistantBallots: boolean; activatedInVoting: boolean } }).result;
    assert.equal(result.pass, true);
    assert.equal(result.quantumResistantBallots, false);
    assert.equal(result.activatedInVoting, false);
  });
  const formal = await call('GET', '/api/research/formal');
  check('the formal catalog is a source read and not a refinement', () => {
    assert.equal(formal.status, 200);
    assert.equal(formal.json.isolatedFromElections, true);
    assert.equal(formal.json.formallyVerified, false);
    assert.equal(formal.json.checked, false);
    assert.equal(formal.json.lakeRan, false);
    assert.equal(formal.json.refinesImplementation, false);
    assert.equal(formal.json.sorryCount, 0);
    assert.match(String(formal.json.note), /do not prove that the TypeScript, Rust, or PostgreSQL code refines the model/);
    assert.equal(formal.json.proofClass, 'abstract-model');
    assert.equal(formal.json.implementationProof, false);
    assert.equal(formal.json.empiricalTest, false);
    assert.equal(formal.json.computationalAssumption, false);
    assert.equal(formal.json.vacuousCount, 0);
    const theorems = formal.json.theorems as {
      name: string; module: string; bindsTo: string; statement: string; assumptions: string;
      vacuous: boolean; kind: string; conformance: string; sourceProofMentions: string[];
    }[];
    const names = theorems.map((theorem) => theorem.name).sort();
    assert.deepEqual(names, [
      'different_lists_differ',
      'draft_only_registration',
      'duplicate_rejected',
      'fresh_inserted',
      'g_is_left_pair',
      'homomorphic',
      'insert_preserves_uniqueness',
      'inserted_contains',
      'lambda_values',
      'legal_iff',
      'length_prefix_injective',
      'mutated_proof_fails',
      'no_direct_draft_to_casting',
      'one_share_is_not_the_secret',
      'prefix_bound_is_two_to_32',
      'proof_3',
      'proof_4',
      'proof_6',
      'published_has_no_successor',
      'reconstruct_points_1_and_2',
      'registration_follows_draft',
      'rfc_example_verifies',
      'same_size_accepts',
      'same_size_rejects_a_different_root',
      'smaller_new_size_is_rejected',
      'successor_is_unique',
    ]);
    assert.equal(theorems.every((theorem) => theorem.bindsTo.length > 0 && !theorem.bindsTo.startsWith('no implementation')), true);
    assert.equal(theorems.every((theorem) => theorem.kind === 'abstract-model' && theorem.conformance === 'not-checked' && theorem.vacuous === false), true);
    assert.equal(theorems.every((theorem) => theorem.statement.startsWith('theorem ') && !theorem.assumptions.startsWith('no assumption')), true);
    const byName = new Map(theorems.map((theorem) => [theorem.name, theorem]));
    assert.deepEqual(byName.get('draft_only_registration')?.sourceProofMentions, ['legal_iff']);
    assert.deepEqual(byName.get('successor_is_unique')?.sourceProofMentions, ['legal_iff']);
    assert.deepEqual(byName.get('different_lists_differ')?.sourceProofMentions, ['length_prefix_injective']);
  });
  const parameters = await call('GET', '/api/research/parameters');
  check('profile parameters come from the reference group module', () => {
    assert.equal(parameters.status, 200);
    assert.equal(parameters.json.isolatedFromElections, true);
    assert.equal(parameters.json.formallyVerified, false);
    assert.equal(parameters.json.electionGuardCompatible, false);
    assert.equal(parameters.json.novelCipher, false);
    assert.equal(parameters.json.quantumResistantBallots, false);
    assert.equal(parameters.json.profile, 'vvp-ristretto-1');
    assert.equal(parameters.json.pedersenHLabel, PEDERSEN_H_LABEL);
    assert.equal(parameters.json.pedersenHHex, pointToHex(H));
    assert.equal(parameters.json.scalarFieldOrderDecimal, N.toString());
    assert.equal((parameters.json.fiatShamir as { domainTag: string }).domainTag, FS_DST);
    const merkle = parameters.json.merkle as { leafPrefix: number; nodePrefix: number; hash: string };
    assert.equal(merkle.hash, 'SHA-256');
    assert.equal(merkle.leafPrefix, MERKLE_LEAF_PREFIX);
    assert.equal(merkle.nodePrefix, MERKLE_NODE_PREFIX);
    assert.match(String(parameters.json.note), /not ElectionGuard transcripts/);
  });
  const lean = await call('POST', '/api/research/experiments', { experiment: 'lean-foundations' });
  check('lake build checks the abstract model and does not refine the code', () => {
    assert.equal(lean.status, 200);
    assert.equal(lean.json.formallyVerified, false);
    assert.equal(lean.json.refinesImplementation, false);
    assert.equal(lean.json.activatedInVoting, false);
    const record = lean.json.record as { status: string; result: { pass: boolean; exitCode: number; sorryCount: number; theoremCount: number; refinesImplementation: boolean; lakeRan: boolean; stdoutTail: string; stderrTail: string } };
    assert.equal(record.status, 'pass');
    assert.equal(record.result.pass, true);
    assert.equal(record.result.exitCode, 0);
    assert.equal(record.result.sorryCount, 0);
    assert.equal(record.result.theoremCount, 26);
    assert.equal(record.result.refinesImplementation, false);
    assert.equal(record.result.lakeRan, true);
    assert.match(`${record.result.stdoutTail}\n${record.result.stderrTail}`, /Build completed successfully/);
  });
  const invalid = await call('POST', '/api/research/experiments', {
    experiment: 'lean-invalid',
    file: '$(id)',
    command: 'rm -rf /',
  });
  check('invalid Lean fixtures are rejected and the body cannot choose a command', () => {
    assert.equal(invalid.status, 200);
    assert.equal(invalid.json.formallyVerified, false);
    assert.equal(invalid.json.refinesImplementation, false);
    assert.equal(invalid.json.activatedInVoting, false);
    const record = invalid.json.record as {
      status: string;
      result: {
        pass: boolean;
        refinesImplementation: boolean;
        userCommandAccepted: boolean;
        fixtures: { file: string; rejectedBy: string | null; leanAccepted: boolean; sorryInSource: boolean; theoremOfTrue: boolean }[];
      };
    };
    assert.equal(record.status, 'pass');
    assert.equal(record.result.pass, true);
    assert.equal(record.result.refinesImplementation, false);
    assert.equal(record.result.userCommandAccepted, false);
    const files = record.result.fixtures.map((row) => row.file);
    assert.deepEqual(files, ['OneEqTwo.lean', 'SorryHole.lean', 'TrueHole.lean']);
    const byFile = new Map(record.result.fixtures.map((row) => [row.file, row]));
    assert.equal(byFile.get('OneEqTwo.lean')?.leanAccepted, false);
    assert.equal(byFile.get('OneEqTwo.lean')?.rejectedBy, 'lean-error');
    const sorry = byFile.get('SorryHole.lean');
    const hole = byFile.get('TrueHole.lean');
    assert.equal(sorry?.sorryInSource, true);
    assert.equal(sorry?.rejectedBy, sorry?.leanAccepted ? 'sorry-in-source' : 'lean-error');
    assert.equal(hole?.theoremOfTrue, true);
    assert.equal(hole?.rejectedBy, hole?.leanAccepted ? 'theorem-of-true' : 'lean-error');
  });
  const primality = await call('POST', '/api/research/experiments', { experiment: 'primality' });
  check('the primality sample does not certify the field prime or change voting', () => {
    assert.equal(primality.status, 200);
    assert.equal(primality.json.formallyVerified, false);
    assert.equal(primality.json.activatedInVoting, false);
    const record = primality.json.record as { status: string; result: { pass: boolean; compared: number; disagreed: number; boundary: string; fieldPrimeDeterministic: boolean; fieldPrimeProbable: boolean; votingProfileUnchanged: boolean; note: string } };
    assert.equal(record.status, 'pass');
    assert.equal(record.result.pass, true);
    assert.equal(record.result.compared, 9999);
    assert.equal(record.result.disagreed, 0);
    assert.equal(record.result.boundary, 'range-error');
    assert.equal(record.result.fieldPrimeDeterministic, false);
    assert.equal(record.result.votingProfileUnchanged, true);
    assert.equal(typeof record.result.fieldPrimeProbable, 'boolean');
    assert.match(record.result.note, /not a certificate/);
  });
  const scenarios = await call('GET', '/api/adversary/scenarios');
  check('adversary scenarios stay off a live election', () => {
    assert.equal(scenarios.status, 200);
    assert.equal(scenarios.json.isolatedFromElections, true);
    assert.equal(scenarios.json.formallyVerified, false);
    assert.equal(scenarios.json.coercionResistant, false);
    const rows = scenarios.json.scenarios as { id: string }[];
    assert.equal(rows.some((row) => row.id === 'suite'), true);
  });
  const refusedAttack = await call('POST', '/api/adversary/run', { scenario: 'suite', accessesLiveElection: true });
  check('adversary lab refuses a live election', () => {
    assert.equal(refusedAttack.status, 400);
    assert.match(String(refusedAttack.json.error), /live election/);
  });
  const suite = await call('POST', '/api/adversary/run', { scenario: 'suite' });
  check('synthetic attacks are detected and the tally is [2, 1]', () => {
    assert.equal(suite.status, 200);
    assert.equal(suite.json.passed, true);
    assert.deepEqual(suite.json.tally, [2, 1]);
    assert.equal(suite.json.coercionResistant, false);
    const checks = suite.json.checks as { id: string; passed: boolean }[];
    for (const id of ['honest', 'inflated-total', 'duplicated-ballot', 'malformed-bit-proof', 'lone-trustee']) {
      assert.equal(checks.find((check) => check.id === id)?.passed, true, id);
    }
    assert.equal(JSON.stringify(suite.json).includes('share'), false);
  });
  const after = await call('GET', '/api/elections');
  check('research and adversary calls do not create an election', () => {
    assert.equal(JSON.stringify(after.json), JSON.stringify(before.json));
  });

  const created = await call('POST', '/api/elections', {
    contest: 'HTTP chair', candidates: ['Ada', 'Grace'], trustees: 3, threshold: 2, profile: 'society',
  });
  const id = created.json.id as string;
  check('create is draft and not software-independent', () => {
    assert.equal(created.status, 201);
    assert.equal(created.json.phase, 'draft');
    assert.equal(created.json.softwareIndependent, false);
  });

  const creds = [issueCredential(), issueCredential(), issueCredential()];
  const early = castBody(created.json as { contest: string; candidates: string[]; publicKey: string }, creds[0]!, 0);
  const refused = await call('POST', `/api/elections/${id}/cast`, early);
  check('cast during draft is refused', () => {
    assert.equal(refused.status, 400);
    assert.match(String(refused.json.error), /only during casting/);
    assert.equal('choice' in early, false);
  });

  await call('POST', `/api/elections/${id}/transition`, { to: 'registration' });
  const roster = await call('POST', `/api/elections/${id}/roster`, { voterIds: ['ada', 'grace', 'linus'] });
  const tokens = roster.json as unknown as { voterId: string; pickupToken: string }[];
  for (let i = 0; i < creds.length; i++) {
    const claimed = await call('POST', `/api/elections/${id}/claim`, {
      voterId: tokens[i]!.voterId,
      pickupToken: tokens[i]!.pickupToken,
      credentialPub: pointToHex(creds[i]!.pub),
    });
    check(`claim ${tokens[i]!.voterId} returns no secret`, () => {
      assert.equal(claimed.status, 200);
      assert.equal(JSON.stringify(claimed.json).includes(creds[i]!.secret.toString(10)), false);
    });
  }

  const registrar = readFileSync(path.join(dir, id, 'registrar', 'registrar.sqlite')).toString('latin1');
  check('registrar file has no credential secret', () => {
    for (const c of creds) assert.equal(registrar.includes(c.secret.toString(10)), false);
  });

  await call('POST', `/api/elections/${id}/transition`, { to: 'opening' });
  await call('POST', `/api/elections/${id}/transition`, { to: 'casting' });
  const pub = (await call('GET', `/api/elections/${id}`)).json as { contest: string; candidates: string[]; publicKey: string };
  const choices = [0, 1, 0];
  const acceptedHashes: string[] = [];
  for (let i = 0; i < creds.length; i++) {
    const body = castBody(pub, creds[i]!, choices[i]!);
    const cast = await call('POST', `/api/elections/${id}/cast`, body);
    check(`cast ${i} accepted without a choice field`, () => {
      assert.equal(cast.status, 200, JSON.stringify(cast.json));
      assert.equal('choice' in body, false);
      assert.equal('choice' in (cast.json as object), false);
      const acceptance = (cast.json as { acceptance?: { hash?: string } }).acceptance;
      assert.match(acceptance?.hash ?? '', /^[0-9a-f]{64}$/);
      acceptedHashes.push(acceptance!.hash!);
    });
  }
  const dup = await call('POST', `/api/elections/${id}/cast`, castBody(pub, creds[0]!, 1));
  check('duplicate cast refused', () => assert.match(String(dup.json.error), /already voted/));
  const pending = await call('GET', `/api/elections/${id}/inclusion/${acceptedHashes[0]}`);
  check('an accepted ballot is not on the public log before close', () => {
    assert.equal(pending.status, 200);
    assert.equal(pending.json.accepted, true);
    assert.equal(pending.json.published, false);
    assert.equal(pending.json.included, false);
    assert.equal(pending.json.payloadHex, null);
    assert.match(String(pending.json.note), /published at close/);
  });
  const unknown = await call('GET', `/api/elections/${id}/inclusion/${'ab'.repeat(32)}`);
  check('an unknown acceptance hash is not found', () => assert.equal(unknown.status, 404));

  await call('POST', `/api/elections/${id}/transition`, { to: 'closed' });
  const listed = await call('GET', `/api/elections/${id}/inclusion/${acceptedHashes[0]}`);
  check('the accepted ballot is included after close', () => {
    assert.equal(listed.status, 200);
    assert.equal(listed.json.published, true);
    assert.equal(listed.json.included, true);
    const payloadHex = String(listed.json.payloadHex);
    assert.equal(bytesToHex(sha256(hexToBytes(payloadHex))), acceptedHashes[0]);
    const proof = listed.json.proof as { side: 'L' | 'R'; hash: string }[];
    assert.equal(verifyInclusion(hexToBytes(payloadHex), listed.json.index as number, proof, String(listed.json.root), listed.json.size as number), true);
    assert.equal(JSON.stringify(listed.json).includes(creds[0]!.secret.toString(10)), false);
  });
  await call('POST', `/api/elections/${id}/transition`, { to: 'tallying' });
  const tally = await call('POST', `/api/elections/${id}/tally`, {});
  check('threshold tally is [2, 1]', () => {
    assert.deepEqual(tally.json.results, [2, 1]);
    assert.equal(tally.json.ok, true);
  });
  const verify = await call('GET', `/api/elections/${id}/verify`);
  check('host verify passes', () => assert.equal(verify.json.ok, true));

  const transcript = await call('GET', `/api/elections/${id}/transcript`);
  const outJson = path.join(dir, 'transcript.json');
  writeFileSync(outJson, JSON.stringify(transcript.json));
  const py = path.resolve(import.meta.dirname, '../../../verifier/.venv/bin/python');
  const script = path.resolve(import.meta.dirname, '../../../verifier/vvp-verify-py/vvp_verify.py');
  const pyRun = spawnSync(py, [script, outJson], { encoding: 'utf8' });
  check('python verifier accepts the HTTP transcript', () => assert.equal(pyRun.status, 0, pyRun.stderr || pyRun.stdout));

  await call('POST', `/api/elections/${id}/transition`, { to: 'published' });
  const paper = await call('POST', `/api/elections/${id}/paper`, { paperCounts: [1, 2] });
  check('flipped paper sample is not confirmed', () => {
    assert.equal(paper.json.softwareIndependent, false);
    assert.equal(paper.json.confirmed, false);
  });

  const gov = await call('POST', '/api/elections', {
    contest: 'Treasury', candidates: ['Spend', 'Save'], trustees: 1, threshold: 1, profile: 'governance',
  });
  const gid = gov.json.id as string;
  await call('POST', `/api/elections/${gid}/transition`, { to: 'registration' });
  const member = issueCredential();
  const grow = await call('POST', `/api/elections/${gid}/roster`, { voterIds: ['member'] });
  const gtok = (grow.json as unknown as { voterId: string; pickupToken: string }[])[0]!;
  await call('POST', `/api/elections/${gid}/claim`, {
    voterId: gtok.voterId, pickupToken: gtok.pickupToken, credentialPub: pointToHex(member.pub),
  });
  await call('POST', `/api/elections/${gid}/transition`, { to: 'opening' });
  await call('POST', `/api/elections/${gid}/transition`, { to: 'casting' });
  const sig1 = sign(member.secret, utf8ToBytes(`vvp-gov-v1|${gid}|Treasury|1`));
  const gcast = await call('POST', `/api/elections/${gid}/governance-cast`, {
    voterId: 'member', choice: 1, credentialPub: pointToHex(member.pub), sigR: pointToHex(sig1.R), sigS: sig1.s.toString(10),
  });
  check('governance cast is accepted', () => assert.equal(gcast.status, 200, JSON.stringify(gcast.json)));
  const sig0 = sign(member.secret, utf8ToBytes(`vvp-gov-v1|${gid}|Treasury|0`));
  const again = await call('POST', `/api/elections/${gid}/governance-cast`, {
    voterId: 'member', choice: 0, credentialPub: pointToHex(member.pub), sigR: pointToHex(sig0.R), sigS: sig0.s.toString(10),
  });
  check('second governance vote is refused', () => assert.match(String(again.json.error), /already voted/));
} finally {
  await server.close();
  await host.closeTrustees();
  rmSync(dir, { recursive: true, force: true });
}

if (failed) {
  console.error(`${failed} http check(s) failed`);
  process.exit(1);
}
console.log('http rehearsal passed');
