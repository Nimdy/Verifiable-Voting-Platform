// Research HTTP surface. These handlers do not receive an election host and
// do not open an election directory. A displayed row is either a cited atlas
// entry or the return value of a research module. None of these results is a
// formal proof, and none of them changes the voting profile.

import { atlas as citedAtlas } from '../../../packages/research/src/atlas.mjs';
import { FIRST_ZERO_ORDINATES, checkFirstZeros } from '../../../packages/research/src/zeta.mjs';
import { runMillerBachExperiment } from '../../../packages/research/src/miller-bach.mjs';
import { runPrimalitySample } from '../../../packages/research/src/primality.mjs';
import { measureCheckpoint } from '../../../packages/research/src/checkpoint-pq.mjs';
import { measureCompression } from '../../../packages/research/src/compression.mjs';
import { runExperiment } from '../../../packages/research/src/experiments.mjs';
import { readFormalCatalog, runInvalidLeanFixtures, runLeanFoundations } from './formal-catalog.ts';
import { profileParameters } from './profile-inspector.ts';

interface AtlasEntry {
  id: string;
  statement: string;
  status: string;
  limitation: string;
}

interface ExperimentRecord {
  status: string;
  hypothesis: string;
  result: unknown;
  negativeResult: string;
  specSha256: string | null;
}

const EXPERIMENTS: Record<string, () => ExperimentRecord> = {
  'miller-bach': () => runMillerBachExperiment() as ExperimentRecord,
  primality: () => runExperiment({
    hypothesis: 'Deterministic Miller–Rabin agrees with trial division on every odd integer from 3 through 19999. isPrime(2^64) throws. The 12-base check of 2^255-19 is not a deterministic certificate and does not change the voting profile.',
    accessesLiveElection: false,
    usesSeedForSecrets: false,
    seed: 'primality-odds-3-through-19999',
  }, () => runPrimalitySample()) as ExperimentRecord,
  checkpoint: () => runExperiment({
    hypothesis: 'A hybrid ed25519 and ML-DSA-65 checkpoint over a random 32-byte root verifies, and a stripped or damaged bundle does not. The checkpoint does not make ballot encryption quantum-resistant.',
    accessesLiveElection: false,
    usesSeedForSecrets: false,
    seed: 'ephemeral-random-root',
  }, () => measureCheckpoint()) as ExperimentRecord,
  compression: () => runExperiment({
    hypothesis: 'gzip and brotli restore one synthetic transcript exactly. The byte counts are not an assurance improvement.',
    accessesLiveElection: false,
    usesSeedForSecrets: false,
    seed: 'synthetic-transcript-32',
  }, () => measureCompression()) as ExperimentRecord,
  'lean-foundations': () => runExperiment({
    hypothesis: 'lake build of formal/VvpFoundations exits 0 and the Lean sources contain no sorry. The build checks the abstract model only.',
    accessesLiveElection: false,
    usesSeedForSecrets: false,
    seed: 'lean-toolchain-v4.16.0',
  }, () => runLeanFoundations()) as ExperimentRecord,
  'lean-invalid': () => runExperiment({
    hypothesis: 'Three fixed Lean files are rejected: 1 = 2 by decide, a sorry, and a theorem of True. The request body cannot choose the file or the command.',
    accessesLiveElection: false,
    usesSeedForSecrets: false,
    seed: 'lean-invalid-fixtures-v1',
  }, () => runInvalidLeanFixtures()) as ExperimentRecord,
};

function disposition(entry: AtlasEntry): 'cited' | 'demonstrated' | 'unresolved' | 'rejected' {
  if (entry.id === 'no-novel-cipher') return 'rejected';
  if (entry.status === 'computed-here') return 'demonstrated';
  if (entry.status === 'not-reverified') return 'unresolved';
  return 'cited';
}

export function handleResearch(method: string, url: URL, bodyText: string | null): { status: number; body: unknown } {
  if (method === 'GET' && url.pathname === '/api/research/atlas') {
    const entries = (citedAtlas as readonly AtlasEntry[]).map((entry) => ({
      id: entry.id,
      statement: entry.statement,
      sourceStatus: entry.status,
      disposition: disposition(entry),
      formallyVerified: false,
      limitation: entry.limitation,
    }));
    return {
      status: 200,
      body: {
        isolatedFromElections: true,
        formallyVerified: false,
        entries,
      },
    };
  }

  if (method === 'GET' && url.pathname === '/api/research/formal') {
    return { status: 200, body: readFormalCatalog() };
  }

  if (method === 'GET' && url.pathname === '/api/research/parameters') {
    return { status: 200, body: profileParameters() };
  }

  if (method === 'GET' && url.pathname === '/api/research/zeros') {
    if (url.searchParams.get('recompute') !== '1') {
      return {
        status: 200,
        body: {
          computed: false,
          provesRh: false,
          isolatedFromElections: true,
          ordinates: FIRST_ZERO_ORDINATES,
          note: 'These are the cited ordinates. This response did not evaluate the series.',
        },
      };
    }
    const requested = url.searchParams.get('terms');
    const terms = requested === null ? 80 : Number(requested);
    if (!Number.isInteger(terms) || terms < 20 || terms > 200) {
      return { status: 400, body: { error: 'terms must be an integer from 20 to 200' } };
    }
    const rows = checkFirstZeros(terms) as { t: number; re: number; im: number; magnitude: number }[];
    return {
      status: 200,
      body: {
        computed: true,
        terms,
        provesRh: false,
        isolatedFromElections: true,
        formallyVerified: false,
        rows,
        note: 'Each magnitude is |eta-series zeta(1/2+it)| at a cited ordinate. A small value is not a proof that t is a zero.',
      },
    };
  }

  if (method === 'POST' && url.pathname === '/api/research/experiments') {
    if (bodyText !== null && bodyText.length > 4096) return { status: 400, body: { error: 'body too large' } };
    let parsed: { experiment?: unknown; accessesLiveElection?: unknown; usesSeedForSecrets?: unknown };
    try {
      parsed = JSON.parse(bodyText && bodyText.length > 0 ? bodyText : '{}') as typeof parsed;
    } catch {
      return { status: 400, body: { error: 'bad json' } };
    }
    if (parsed.accessesLiveElection === true) return { status: 400, body: { error: 'refused: this lab cannot touch a live election' } };
    if (parsed.usesSeedForSecrets === true) return { status: 400, body: { error: 'refused: a seed must not be secret material' } };
    if (typeof parsed.experiment !== 'string' || !Object.prototype.hasOwnProperty.call(EXPERIMENTS, parsed.experiment)) {
      return { status: 400, body: { error: 'unknown experiment' } };
    }
    const record = EXPERIMENTS[parsed.experiment]!();
    return {
      status: 200,
      body: {
        experiment: parsed.experiment,
        isolatedFromElections: true,
        formallyVerified: false,
        refinesImplementation: false,
        activatedInVoting: false,
        record,
      },
    };
  }

  return { status: 404, body: { error: 'not found' } };
}
