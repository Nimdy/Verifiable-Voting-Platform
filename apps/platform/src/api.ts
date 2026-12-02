function eid(id: string): string {
  return `/api/elections/${encodeURIComponent(id)}`;
}

/** A mutation is proxied to that role's process. The public process does not see the body. */
export function authorityPath(role: 'registrar' | 'cast' | 'coordinator', apiPath: string): string {
  if (!apiPath.startsWith('/')) throw new Error('authority path must start with /');
  return `/authority/${role}${apiPath}`;
}

/** Paths the platform calls. Ids are encoded; plain ids are unchanged. */
export const paths = {
  elections: () => '/api/elections',
  election: (id: string) => eid(id),
  transition: (id: string) => `${eid(id)}/transition`,
  roster: (id: string) => `${eid(id)}/roster`,
  trustees: (id: string) => `${eid(id)}/trustees`,
  tally: (id: string) => `${eid(id)}/tally`,
  claim: (id: string) => `${eid(id)}/claim`,
  cast: (id: string) => `${eid(id)}/cast`,
  challenge: (id: string) => `${eid(id)}/challenge`,
  spoil: (id: string) => `${eid(id)}/spoil`,
  transcript: (id: string, download = false) =>
    `${eid(id)}/transcript${download ? '?download=1' : ''}`,
  verify: (id: string) => `${eid(id)}/verify`,
  board: (id: string) => `${eid(id)}/board`,
  inclusion: (id: string, hash: string) => `${eid(id)}/inclusion/${encodeURIComponent(hash)}`,
  adversaryScenarios: () => '/api/adversary/scenarios',
  adversaryRun: () => '/api/adversary/run',
  researchAtlas: () => '/api/research/atlas',
  researchZeros: (recompute = false) =>
    `/api/research/zeros${recompute ? '?recompute=1' : ''}`,
  researchExperiments: () => '/api/research/experiments',
  health: () => '/api/health',
  status: () => '/api/status',
};

export class ApiError extends Error {
  readonly status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

export async function requestJson(path: string, init?: RequestInit): Promise<unknown> {
  const headers = new Headers(init?.headers);
  headers.set('Accept', 'application/json');
  if (init?.body != null && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json');
  const res = await fetch(path, { ...init, headers });
  const text = await res.text();
  let parsed: unknown;
  if (text.length > 0) {
    try {
      parsed = JSON.parse(text) as unknown;
    } catch {
      parsed = { error: text };
    }
  }
  if (!res.ok) {
    let message = `HTTP ${res.status}`;
    if (parsed && typeof parsed === 'object' && 'error' in parsed && typeof (parsed as { error: unknown }).error === 'string') {
      message = (parsed as { error: string }).error;
    }
    throw new ApiError(message, res.status);
  }
  return parsed;
}

export interface CreateElectionBody {
  contest: string;
  candidates?: string[];
  trustees: number | null;
  threshold: number | null;
  profile: 'society' | 'governance' | 'polling-place';
  spec?: {
    title: string;
    contests: {
      id: string;
      title: string;
      tags?: string[];
      parent?: string;
      candidates?: string[];
      selectionLimit?: number;
    }[];
  };
}

export interface ClaimBody {
  voterId: string;
  pickupToken: string;
  credentialPub: string;
}

export interface ChallengeBody {
  voterId: string;
  choice: number;
  claimedChoice: number;
  ballotId: string;
  credentialPub: string;
}

export interface ExperimentBody {
  hypothesis: string;
  accessesLiveElection: boolean;
  usesSeedForSecrets: boolean;
}

export const api = {
  listElections: () => requestJson(paths.elections()),
  createElection: (body: CreateElectionBody) =>
    requestJson(authorityPath('coordinator', paths.elections()), { method: 'POST', body: JSON.stringify(body) }),
  getElection: (id: string) => requestJson(paths.election(id)),
  transition: (id: string, to: string) =>
    requestJson(authorityPath('coordinator', paths.transition(id)), { method: 'POST', body: JSON.stringify({ to }) }),
  roster: (id: string, voterIds: string[]) =>
    requestJson(authorityPath('registrar', paths.roster(id)), { method: 'POST', body: JSON.stringify({ voterIds }) }),
  trustees: (id: string) => requestJson(paths.trustees(id)),
  tally: (id: string) => requestJson(authorityPath('coordinator', paths.tally(id)), { method: 'POST' }),
  claim: (id: string, body: ClaimBody) =>
    requestJson(authorityPath('registrar', paths.claim(id)), { method: 'POST', body: JSON.stringify(body) }),
  cast: (id: string, body: unknown) =>
    requestJson(authorityPath('cast', paths.cast(id)), { method: 'POST', body: JSON.stringify(body) }),
  challenge: (id: string, body: ChallengeBody) =>
    requestJson(paths.challenge(id), { method: 'POST', body: JSON.stringify(body) }),
  spoil: (id: string, ballotId: string) =>
    requestJson(authorityPath('cast', paths.spoil(id)), { method: 'POST', body: JSON.stringify({ ballotId }) }),
  transcript: (id: string) => requestJson(paths.transcript(id)),
  verify: (id: string) => requestJson(paths.verify(id)),
  board: (id: string) => requestJson(paths.board(id)),
  scenarios: () => requestJson(paths.adversaryScenarios()),
  runScenario: (scenario: string) =>
    requestJson(paths.adversaryRun(), { method: 'POST', body: JSON.stringify({ scenario }) }),
  atlas: () => requestJson(paths.researchAtlas()),
  zeros: (recompute = false) => requestJson(paths.researchZeros(recompute)),
  experiment: (body: ExperimentBody) =>
    requestJson(paths.researchExperiments(), { method: 'POST', body: JSON.stringify(body) }),
  health: () => requestJson(paths.health()),
  status: () => requestJson(paths.status()),
};

export function errorText(err: unknown): string {
  if (err instanceof Error) return err.message;
  return String(err);
}

/** Public election view returned by the host. `softwareIndependent` is always false. */
export interface Election {
  id: string;
  contest: string;
  candidates: string[];
  profile: 'society' | 'governance' | 'polling-place';
  /** Absent on an election created before ranked ballots. Treat that as plurality. */
  method?: 'plurality' | 'borda';
  selectionLimit: number;
  trustees: number;
  threshold: number;
  phase: string;
  nextPhase: string | null;
  boardRoot: string | null;
  frozen: boolean;
  numBallots: number;
  publicKey: string;
  softwareIndependent: false;
  disclaimer: string;
  leaves?: ElectionLeaf[];
}

export interface ElectionLeaf {
  id: string;
  title: string;
  candidates: string[];
  selectionLimit: number;
  numBallots: number;
  boardRoot: string | null;
}

/** Typed JSON fetch used by the voting workspace. The secret never travels through this helper. */
export async function fetchJson<T>(path: string, init?: RequestInit): Promise<T> {
  return (await requestJson(path, init)) as T;
}
