import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';

import { atlas, atlasById } from '../src/atlas.mjs';
import { compareHeldOut, freezeSpec, runExperiment } from '../src/experiments.mjs';
import { runMillerBachExperiment } from '../src/miller-bach.mjs';
import { measureCheckpoint } from '../src/checkpoint-pq.mjs';
import { measureCompression } from '../src/compression.mjs';
import {
  compareTrial,
  DETERMINISTIC_BASES,
  DETERMINISTIC_BELOW,
  isPrime,
  qualifyRistrettoPrime,
} from '../src/primality.mjs';
import {
  addNullifier,
  checkLifecycle,
  checkMerkleConsistency,
  checkNullifierUniqueness,
  inclusionProof,
  mthHex,
  PHASES,
  transit,
  verifyInclusion,
} from '../src/properties.mjs';
import {
  checkFirstZeros,
  DEFAULT_TERMS,
  FIRST_ZERO_ORDINATES,
  magnitude,
  NON_ZERO_HEIGHT,
  zetaOnCriticalLine,
} from '../src/zeta.mjs';

const CITED_ORDINATES = [
  14.134725141734693,
  21.022039638771555,
  25.010857580145689,
  30.424876125859513,
  32.935061587739190,
  37.586178158825671,
  40.918719012147495,
  43.327073280914999,
  48.005150881167160,
  49.773832477672302,
];

test('deterministic Miller–Rabin matches trial division below 1e6', () => {
  assert.equal(DETERMINISTIC_BELOW, 1n << 64n);
  assert.deepEqual(
    DETERMINISTIC_BASES,
    [2n, 325n, 9375n, 28178n, 450775n, 9780504n, 1795265022n],
  );

  for (let n = 0; n < 20_000; n += 1) {
    const row = compareTrial(n);
    assert.equal(row.agree, true, `compareTrial disagreed at ${n}`);
    assert.equal(row.millerRabin, isPrime(n));
  }

  const limit = 1_000_000;
  const composite = new Uint8Array(limit);
  composite[0] = 1;
  composite[1] = 1;
  for (let i = 2; i * i < limit; i += 1) {
    if (composite[i] === 0) {
      for (let j = i * i; j < limit; j += i) composite[j] = 1;
    }
  }
  for (let n = 0; n < limit; n += 1) {
    assert.equal(isPrime(n), composite[n] === 0, `sieve mismatch at ${n}`);
  }

  assert.throws(() => compareTrial(1_000_000), RangeError);
  assert.throws(() => isPrime(1n << 64n), RangeError);
  assert.throws(() => isPrime(Number.MAX_SAFE_INTEGER + 1), TypeError);
});

test('known primes and composites, including strong pseudoprimes', () => {
  const primes = [
    2n,
    3n,
    5n,
    17n,
    97n,
    2147483647n,
    2305843009213693951n,
    (1n << 64n) - 59n,
  ];
  for (const n of primes) assert.equal(isPrime(n), true, n.toString());

  const composites = [
    0n,
    1n,
    4n,
    9n,
    15n,
    21n,
    25n,
    91n,
    341n,
    561n,
    1105n,
    1729n,
    2047n,
    3277n,
    4033n,
    4681n,
    8321n,
    1373653n,
    25326001n,
    3215031751n,
    4294967297n,
    (1n << 64n) - 1n,
    2147483647n * 2147483647n,
  ];
  for (const n of composites) assert.equal(isPrime(n), false, n.toString());
  assert.equal(isPrime(-1), false);
});

test('ristretto255 field prime check is probabilistic and does not retune the group', () => {
  const report = qualifyRistrettoPrime();
  assert.equal(report.p, ((1n << 255n) - 19n).toString());
  assert.equal(report.probablePrime, true);
  assert.equal(report.deterministic, false);
  assert.equal(report.method, 'probabilistic-miller-rabin');
  assert.equal(report.votingProfileUnchanged, true);
  assert.match(report.note, /probabilistic/i);
  assert.match(report.note, /does not change the voting profile/i);
  assert.match(report.scalarField, /2\^252 \+ 27742317777372353535851937790883648493/);
  assert.notEqual(report.p, report.scalarField);
});

test('cited zero ordinates are small on the critical line and t=10 is not', () => {
  assert.deepEqual([...FIRST_ZERO_ORDINATES], CITED_ORDINATES);
  assert.equal(DEFAULT_TERMS, 800);
  assert.equal(NON_ZERO_HEIGHT, 10);

  const rows = checkFirstZeros();
  assert.equal(rows.length, 10);
  for (const row of rows) {
    assert.ok(row.magnitude > 0, `flat zero at t=${row.t}`);
    assert.ok(row.magnitude < 0.05, `|zeta(1/2+${row.t}i)| = ${row.magnitude}`);
  }
  const distinct = new Set(rows.map((row) => row.magnitude.toFixed(6)));
  assert.ok(distinct.size > 1, 'zero magnitudes are identical');

  const off = zetaOnCriticalLine(NON_ZERO_HEIGHT);
  const offMag = magnitude(off);
  const maxZero = Math.max(...rows.map((row) => row.magnitude));
  assert.ok(offMag > 0.5, `expected a clearly non-zero height, got ${offMag}`);
  assert.ok(offMag > maxZero * 10);
});

test('experiment specs freeze, refuse live elections and secret seeds, and stay immutable', () => {
  const left = freezeSpec({ b: 1, a: { d: true, c: [2, { z: 1, y: 'q' }] } });
  const right = freezeSpec({ a: { c: [2, { y: 'q', z: 1 }], d: true }, b: 1 });
  assert.equal(left.sha256, right.sha256);
  assert.equal(left.sha256.length, 64);
  assert.notEqual(freezeSpec({ a: 1 }).sha256, freezeSpec({ a: 2 }).sha256);
  assert.throws(() => { left.sha256 = 'nope'; });

  let calls = 0;
  const live = runExperiment(
    { hypothesis: 'do not touch a ballot box', accessesLiveElection: true, seed: 'fixture-live' },
    () => {
      calls += 1;
      return { pass: true };
    },
  );
  assert.equal(calls, 0);
  assert.equal(live.status, 'fail');
  assert.equal(live.seed, null);
  assert.match(live.negativeResult, /accessesLiveElection/);
  assert.equal(Date.parse(live.startedAt) > 0, true);
  assert.throws(() => { live.status = 'pass'; });

  const secret = runExperiment(
    {
      hypothesis: 'seeds are fixtures',
      usesSeedForSecrets: true,
      seed: 'fixture-secret-do-not-copy',
    },
    () => {
      calls += 1;
      return { pass: true };
    },
  );
  assert.equal(calls, 0);
  assert.equal(secret.status, 'fail');
  assert.equal(secret.seed, null);
  assert.equal(JSON.stringify(secret).includes('fixture-secret-do-not-copy'), false);
  assert.match(secret.negativeResult, /usesSeedForSecrets/);

  const passed = runExperiment(
    { hypothesis: 'fixture sum', seed: 'fixture-7', accessesLiveElection: false, usesSeedForSecrets: false },
    (spec) => ({ pass: spec.seed === 'fixture-7', value: 3 }),
  );
  assert.equal(passed.status, 'pass');
  assert.equal(passed.seed, 'fixture-7');
  assert.equal(passed.result.value, 3);
  assert.equal(passed.negativeResult, '');
  assert.equal(Object.isFrozen(passed), true);
  assert.equal(Object.isFrozen(passed.result), true);
  assert.throws(() => { passed.result.value = 9; });

  const failed = runExperiment(
    { hypothesis: 'record the miss' },
    () => ({ pass: false, negativeResult: 'candidate missed the fixture' }),
  );
  assert.equal(failed.status, 'fail');
  assert.equal(failed.negativeResult, 'candidate missed the fixture');

  const thrown = runExperiment({ hypothesis: 'surface the error' }, () => {
    throw new Error('boom');
  });
  assert.equal(thrown.status, 'fail');
  assert.equal(thrown.negativeResult, 'boom');

  const worse = compareHeldOut({
    hypothesis: 'candidate compresses the held-out fixture',
    metric: 'bytes',
    baseline: 100,
    candidate: 140,
    lowerIsBetter: true,
  });
  assert.equal(worse.relation, 'candidate-worse');
  assert.match(worse.negativeResult, /negative result/);
  assert.throws(() => compareHeldOut({ metric: 'bytes', baseline: 1, candidate: 2 }));

  const better = compareHeldOut({
    hypothesis: 'candidate raises held-out accuracy',
    metric: 'accuracy',
    baseline: 0.5,
    candidate: 0.75,
    lowerIsBetter: false,
  });
  assert.equal(better.relation, 'candidate-better');
  assert.equal(better.negativeResult, '');
  assert.throws(() => { better.relation = 'tie'; });
});

test('Miller–Bach sample agrees with trial division and does not retune the profile', () => {
  const run = runMillerBachExperiment();
  assert.equal(run.status, 'pass', run.negativeResult);
  assert.equal(run.result.disagreements, 0);
  assert.equal(run.result.count, 200);
  assert.equal(run.result.votingProfileUnchanged, true);
  assert.equal(run.result.provesGrh, false);
  assert.equal(run.result.paperReread, false);
  assert.equal(run.result.performance.relation, 'candidate-worse');
  assert.ok(run.result.candidateMs > run.result.baselineMs * 2);
  assert.ok(run.specSha256.length === 64);
});

test('hybrid ML-DSA checkpoint rejects a stripped signature', () => {
  const report = measureCheckpoint();
  assert.equal(report.pass, true);
  assert.equal(report.publicKeyBytes, 1952);
  assert.equal(report.signatureBytes, 3309);
  assert.equal(report.ed25519SignatureBytes, 64);
  assert.equal(report.downgradeRejected, true);
  assert.equal(report.activatedInVoting, false);
  assert.equal(report.quantumResistantBallots, false);
  assert.equal(report.ballotEncryptionUnchanged, true);
});

function sourceFiles(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name === 'dist' || name === 'out') continue;
    const abs = path.join(dir, name);
    const st = statSync(abs);
    if (st.isDirectory()) out.push(...sourceFiles(abs));
    else if (/\.(mjs|cjs|js|ts|tsx)$/.test(name)) out.push(abs);
  }
  return out;
}

test('the election host and the reference engine do not import the checkpoint adapter', () => {
  const repo = path.resolve(import.meta.dirname, '../../..');
  const roots = [path.join(repo, 'packages/host'), path.join(repo, 'reference')];
  const researchHandler = path.join(repo, 'packages/host/src/research-http.ts');
  const hits = [];
  for (const root of roots) {
    for (const file of sourceFiles(root)) {
      if (file === researchHandler) continue;
      const text = readFileSync(file, 'utf8');
      if (text.includes('checkpoint-pq') || text.includes('@noble/post-quantum')) hits.push(file);
    }
  }
  assert.deepEqual(hits, []);
  const handler = readFileSync(researchHandler, 'utf8');
  assert.match(handler, /measureCheckpoint/);
  assert.match(handler, /do not open an election directory/);
  assert.doesNotMatch(readFileSync(path.join(repo, 'packages/host/src/service.ts'), 'utf8'), /checkpoint-pq|@noble\/post-quantum/);
});

test('gzip and brotli restore the synthetic transcript', () => {
  const report = measureCompression(32);
  assert.equal(report.pass, true);
  assert.equal(report.gzipExact, true);
  assert.equal(report.brotliExact, true);
  assert.ok(report.gzipBytes < report.rawBytes);
  assert.ok(report.brotliBytes < report.rawBytes);
  assert.equal(report.notAdaptivePcm, true);
  assert.equal(report.assuranceUnchanged, true);
});

test('lifecycle allows only the six forward edges', () => {
  const phases = ['draft', 'registration', 'opening', 'casting', 'closed', 'tallying', 'published'];
  const legal = [
    ['draft', 'registration'],
    ['registration', 'opening'],
    ['opening', 'casting'],
    ['casting', 'closed'],
    ['closed', 'tallying'],
    ['tallying', 'published'],
  ];
  assert.deepEqual([...PHASES], phases);
  for (const from of phases) {
    for (const to of phases) {
      const expectOk = legal.some(([a, b]) => a === from && b === to);
      assert.equal(transit(from, to).ok, expectOk, `${from}->${to}`);
    }
  }
  assert.equal(transit('draft', 'opening').ok, false);
  assert.equal(transit('published', 'tallying').ok, false);
  assert.equal(transit('casting', 'opening').ok, false);
  const report = checkLifecycle();
  assert.deepEqual(report.failures, []);
  assert.equal(report.pass, true);
});

test('duplicate nullifiers are detected and distinct ones are not', () => {
  const seen = new Set();
  assert.deepEqual(addNullifier(seen, 'a'), { detected: false });
  assert.deepEqual(addNullifier(seen, 'a'), { detected: true });
  assert.equal(seen.size, 1);
  assert.equal(addNullifier(seen, 'b').detected, false);
  assert.equal(seen.size, 2);
  const report = checkNullifierUniqueness();
  assert.deepEqual(report.failures, []);
  assert.equal(report.pass, true);
});

test('RFC 6962 vectors, inclusion, and a mutated leaf', () => {
  const empty = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
  const one = '022a6979e6dab7aa5ae4c3e5e45f7e977112a7e63593820dbec1ec738a24f93c';
  const two = 'b137985ff484fb600db93107c77b0365c80d78f5b429ded0fd97361d077999eb';
  assert.equal(mthHex([]), empty);
  assert.equal(mthHex([Buffer.from('a')]), one);
  const leaves = [Buffer.from('a'), Buffer.from('b')];
  assert.equal(mthHex(leaves), two);

  assert.equal(verifyInclusion(0, 1, Buffer.from('a'), inclusionProof(0, [Buffer.from('a')]), one), true);
  for (let i = 0; i < leaves.length; i += 1) {
    const proof = inclusionProof(i, leaves);
    assert.equal(verifyInclusion(i, leaves.length, leaves[i], proof, two), true);
    const mutated = Buffer.from(leaves[i]);
    mutated[0] ^= 0x01;
    assert.equal(verifyInclusion(i, leaves.length, mutated, proof, two), false);
  }

  const five = ['a', 'b', 'c', 'd', 'e'].map((ch) => Buffer.from(ch));
  const root = mthHex(five);
  for (let i = 0; i < five.length; i += 1) {
    const proof = inclusionProof(i, five);
    assert.equal(verifyInclusion(i, five.length, five[i], proof, root), true);
    const mutated = Buffer.from([five[i][0] ^ 0xff]);
    assert.equal(verifyInclusion(i, five.length, mutated, proof, root), false);
  }

  const report = checkMerkleConsistency();
  assert.deepEqual(report.failures, []);
  assert.equal(report.pass, true);
  assert.equal(report.mutatedRejected, true);
  assert.equal(report.one, one);
  assert.equal(report.two, two);
});

test('atlas entries are labeled and do not claim a proof or a cipher', () => {
  const allowed = new Set(['cited', 'computed-here', 'not-reverified']);
  const ids = new Set();
  for (const entry of atlas) {
    assert.equal(typeof entry.id, 'string');
    assert.equal(typeof entry.statement, 'string');
    assert.equal(typeof entry.limitation, 'string');
    assert.ok(allowed.has(entry.status), entry.status);
    assert.ok(entry.statement.length > 0);
    assert.ok(entry.limitation.length > 0);
    ids.add(entry.id);
  }
  for (const id of [
    'rh-statement',
    'rh-not-proved-here',
    'grh-vs-unconditional-primality',
    'schoenfeld-bound',
    'no-novel-cipher',
  ]) {
    assert.ok(ids.has(id), id);
  }
  assert.match(atlasById('rh-not-proved-here').statement, /has not proved the Riemann hypothesis/);
  assert.equal(atlasById('schoenfeld-bound').status, 'not-reverified');
  assert.match(atlasById('schoenfeld-bound').limitation, /1e9/);
  assert.match(atlasById('no-novel-cipher').statement, /2026-12-01/);
  assert.match(atlasById('no-novel-cipher').statement, /no novel cipher/i);
  assert.match(atlasById('no-novel-cipher').statement, /not secret entropy/);
  assert.match(atlasById('grh-vs-unconditional-primality').statement, /not a speedup/);
  assert.equal(atlasById('critical-line-samples').status, 'computed-here');
  assert.equal(atlasById('hybrid-mldsa-checkpoint').status, 'computed-here');
  assert.match(atlasById('hybrid-mldsa-checkpoint').statement, /1952/);
  assert.match(atlasById('hybrid-mldsa-checkpoint').statement, /3309/);
  assert.match(atlasById('hybrid-mldsa-checkpoint').limitation, /does not make exponential ElGamal/);
  assert.match(atlasById('hybrid-mldsa-checkpoint').limitation, /not activated in voting/);
  assert.equal(atlasById('synthetic-transcript-compression').status, 'computed-here');
  assert.match(atlasById('synthetic-transcript-compression').statement, /5987/);
  assert.match(atlasById('synthetic-transcript-compression').statement, /366/);
  assert.match(atlasById('synthetic-transcript-compression').statement, /272/);
  assert.match(atlasById('synthetic-transcript-compression').limitation, /not a general election-transcript codec/);
  assert.match(atlasById('synthetic-transcript-compression').limitation, /adaptive-pcm was not used/);
  assert.equal(atlas.some((entry) => /novel cipher is (specified|offered|proved)/i.test(entry.statement)), false);
});
