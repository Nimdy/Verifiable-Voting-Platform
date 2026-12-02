// Synthetic attacks against an in-memory transcript. This module does not open
// an election directory and does not read a voter secret back out. The checks
// are demonstrations. They are not formal proofs and they are not a claim of
// coercion resistance.

import { issueCredential } from '../../../reference/src/credentials.ts';
import { runElection, setupKeys, singleTrusteeAttempt } from '../../../reference/src/election.ts';
import { verifyTranscript } from '../../../reference/src/verify.ts';

const SCENARIOS = [
  { id: 'suite', property: 'counted-as-recorded, tally binding, one credential, proof soundness, and a lone trustee' },
  { id: 'inflated-total', property: 'tally binding' },
  { id: 'duplicated-ballot', property: 'one vote per credential' },
  { id: 'malformed-bit-proof', property: 'proof soundness' },
  { id: 'lone-trustee', property: 'threshold' },
] as const;

type ScenarioId = (typeof SCENARIOS)[number]['id'];

function isScenario(value: string): value is ScenarioId {
  return SCENARIOS.some((row) => row.id === value);
}

function syntheticSuite(): { tally: number[]; checks: { id: string; property: string; expected: string; passed: boolean; detail: string }[] } {
  const keys = setupKeys(3, 2);
  const voters = [0, 1, 0].map((choice) => ({ choice, credential: issueCredential() }));
  const honest = runElection('synthetic', ['A', 'B'], voters, keys, voters.map((voter) => voter.credential.pub));
  const honestVerdict = verifyTranscript(honest);
  const inflated = verifyTranscript({ ...honest, results: [0, 99] });
  const duplicated = verifyTranscript({
    ...honest,
    ballots: [...honest.ballots, honest.ballots[0]!],
    numVoters: honest.numVoters + 1,
  });
  const broken = {
    ...honest,
    ballots: honest.ballots.map((ballot, index) => index > 0 ? ballot : {
      ...ballot,
      selection: {
        ...ballot.selection,
        bitProofs: ballot.selection.bitProofs.map((proof, proofIndex) => proofIndex > 0 ? proof : { ...proof, s0: 1n }),
      },
    }),
  };
  const malformed = verifyTranscript(broken);
  const alone = singleTrusteeAttempt(honest.ballots[0]!.selection.enc[0]!, keys.trustees[0]!, honest.numVoters);
  const checks = [
    {
      id: 'honest',
      property: 'counted-as-recorded',
      expected: 'verify',
      passed: honestVerdict.ok === true,
      detail: honestVerdict.ok ? 'honest transcript verified' : 'honest transcript failed',
    },
    {
      id: 'inflated-total',
      property: 'tally binding',
      expected: 'reject',
      passed: inflated.ok === false,
      detail: inflated.ok ? 'inflated total was accepted' : 'inflated total was rejected',
    },
    {
      id: 'duplicated-ballot',
      property: 'one vote per credential',
      expected: 'reject',
      passed: duplicated.ok === false,
      detail: duplicated.ok ? 'duplicated ballot was accepted' : 'duplicated ballot was rejected',
    },
    {
      id: 'malformed-bit-proof',
      property: 'proof soundness',
      expected: 'reject',
      passed: malformed.ok === false,
      detail: malformed.ok ? 'replaced proof response was accepted' : 'replaced proof response was rejected',
    },
    {
      id: 'lone-trustee',
      property: 'threshold',
      expected: 'no plaintext',
      passed: alone === null,
      detail: alone === null ? 'one trustee recovered no plaintext' : `one trustee recovered ${alone}`,
    },
  ];
  return { tally: honest.results, checks };
}

export function handleAdversary(method: string, url: URL, bodyText: string | null): { status: number; body: unknown } {
  const envelope = {
    isolatedFromElections: true,
    formallyVerified: false,
    coercionResistant: false,
    softwareIndependent: false,
  };
  if (method === 'GET' && url.pathname === '/api/adversary/scenarios') {
    return {
      status: 200,
      body: {
        ...envelope,
        note: 'Each run builds a synthetic transcript in memory. A lying voter device is outside these checks. Coercion resistance is unresolved.',
        scenarios: SCENARIOS,
      },
    };
  }
  if (method === 'POST' && url.pathname === '/api/adversary/run') {
    if (bodyText !== null && bodyText.length > 4096) return { status: 400, body: { error: 'body too large' } };
    let parsed: { scenario?: unknown; accessesLiveElection?: unknown };
    try {
      parsed = JSON.parse(bodyText && bodyText.length > 0 ? bodyText : '{}') as typeof parsed;
    } catch {
      return { status: 400, body: { error: 'bad json' } };
    }
    if (parsed.accessesLiveElection === true) return { status: 400, body: { error: 'refused: this lab cannot touch a live election' } };
    if (typeof parsed.scenario !== 'string' || !isScenario(parsed.scenario)) return { status: 400, body: { error: 'unknown scenario' } };
    const report = syntheticSuite();
    const checks = parsed.scenario === 'suite' ? report.checks : report.checks.filter((check) => check.id === parsed.scenario);
    return {
      status: 200,
      body: {
        ...envelope,
        scenario: parsed.scenario,
        tally: report.tally,
        passed: checks.every((check) => check.passed),
        checks,
      },
    };
  }
  return { status: 404, body: { error: 'not found' } };
}
