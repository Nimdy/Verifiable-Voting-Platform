// Reads the Lean sources and, on request, runs the pinned lake build.
// A source read is not a proof check. A successful build checks the abstract
// model in formal/VvpFoundations. It does not show that the voting code
// refines that model.
//
// Fixture and audit commands use a fixed argument list. They do not read a
// path or a shell command from an HTTP body.

import { spawnSync, type SpawnSyncReturns } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';

const FOUNDATIONS = path.resolve(import.meta.dirname, '../../../formal/VvpFoundations');
const LEAN_SRC = path.join(FOUNDATIONS, 'VvpFoundations');
const INVALID_DIR = path.join(FOUNDATIONS, 'fixtures', 'invalid');
const AUDIT_FILE = path.join(FOUNDATIONS, 'audit', 'PrintAxioms.lean');

/** Hardcoded names. The HTTP body cannot add a file. */
const INVALID_FIXTURES = ['OneEqTwo.lean', 'SorryHole.lean', 'TrueHole.lean'] as const;

/** What each module is about, copied from formal/VvpFoundations/PROOFS.md. */
const BINDS_TO: Record<string, string> = {
  'Phase.lean': 'phase successor in packages/host/src/lifecycle.ts',
  'Encoding.lean': 'length prefix discussed for reference/src/group.ts and crates/vvp-crypto; the proved prefix is a natural number and does not wrap at 2^32',
  'Merkle.lean': 'consistencyProof and verifyConsistency in packages/host/src/board.ts; the model hash cannot alias two different pairs',
  'Nullifier.lean': 'nullifier primary keys in the SQLite and PostgreSQL boards',
  'Threshold.lean': 'lagrange0 in reference/src/threshold.ts for the set {1, 2}; not every subset and not modulo the ristretto order',
  'Homomorphic.lean': 'exponent addition in reference/src/elgamal.ts; not ristretto point multiplication',
};

const NOT_A_REFINEMENT = 'These theorems do not prove that the TypeScript, Rust, or PostgreSQL code refines the model.';
const NO_NOTE = 'no assumption note recorded';

type Coverage = 'full-table' | 'general-under-hypothesis' | 'narrow-example' | 'constant' | 'unreviewed';

interface TheoremReview {
  assumptions: string;
  coverage: Coverage;
  /** True when the statement is one example, one constant, or one fixed index set. */
  narrow: boolean;
}

const REVIEW: Record<string, TheoremReview> = {
  legal_iff: {
    assumptions: 'No extra hypothesis. The proof cases the seven-by-seven table of the model function next. It does not mention lifecycle.ts.',
    coverage: 'full-table',
    narrow: false,
  },
  draft_only_registration: {
    assumptions: 'Assumes legal draft q is true. The proof text uses legal_iff. The conclusion is the one successor.',
    coverage: 'general-under-hypothesis',
    narrow: false,
  },
  published_has_no_successor: {
    assumptions: 'No extra hypothesis. For every model phase q, legal published q is false.',
    coverage: 'general-under-hypothesis',
    narrow: false,
  },
  no_direct_draft_to_casting: {
    assumptions: 'No quantified phase. One pair: draft to casting is illegal in the model.',
    coverage: 'narrow-example',
    narrow: true,
  },
  registration_follows_draft: {
    assumptions: 'No quantified phase. One pair: draft to registration is legal in the model.',
    coverage: 'narrow-example',
    narrow: true,
  },
  successor_is_unique: {
    assumptions: 'Assumes legal p q and legal p r. The proof text uses legal_iff. Uniqueness is of the model successor.',
    coverage: 'general-under-hypothesis',
    narrow: false,
  },
  length_prefix_injective: {
    assumptions: 'Lists of natural numbers, and the hypothesis that the prefixed lists are equal. The length is a Nat, so it does not wrap at 2^32.',
    coverage: 'general-under-hypothesis',
    narrow: false,
  },
  different_lists_differ: {
    assumptions: 'Assumes the two lists differ. The proof text uses length_prefix_injective. The length is still a Nat.',
    coverage: 'general-under-hypothesis',
    narrow: false,
  },
  prefix_bound_is_two_to_32: {
    assumptions: 'No hypothesis. It checks that the constant 4294967296 equals 2^32. It does not prove that the byte encoder rejects that bound.',
    coverage: 'constant',
    narrow: true,
  },
  g_is_left_pair: {
    assumptions: 'Closed term. native_decide on one node built from leaves 0 and 1. The hash is an inductive constructor, not SHA-256.',
    coverage: 'narrow-example',
    narrow: true,
  },
  proof_3: {
    assumptions: 'Closed term. native_decide on the model proof for index 3 in the one list [0, 1, 2, 3, 4, 5, 6].',
    coverage: 'narrow-example',
    narrow: true,
  },
  proof_4: {
    assumptions: 'Closed term. native_decide on the model proof for index 4 in that same list.',
    coverage: 'narrow-example',
    narrow: true,
  },
  proof_6: {
    assumptions: 'Closed term. native_decide on the model proof for index 6 in that same list.',
    coverage: 'narrow-example',
    narrow: true,
  },
  same_size_accepts: {
    assumptions: 'Assumes n ≠ 0. Any model root. The consistency proof is empty. The empty tree is excluded.',
    coverage: 'general-under-hypothesis',
    narrow: false,
  },
  same_size_rejects_a_different_root: {
    assumptions: 'Assumes n ≠ 0 and the two model roots differ. The consistency proof is empty.',
    coverage: 'general-under-hypothesis',
    narrow: false,
  },
  smaller_new_size_is_rejected: {
    assumptions: 'Assumes the new size is strictly smaller. Any model roots and any proof list.',
    coverage: 'general-under-hypothesis',
    narrow: false,
  },
  rfc_example_verifies: {
    assumptions: 'Closed term. One 7-leaf tree and the three sizes 3, 4, and 6. native_decide. Not every tree.',
    coverage: 'narrow-example',
    narrow: true,
  },
  mutated_proof_fails: {
    assumptions: 'Closed term. One mutated proof on that same 7-leaf tree. native_decide.',
    coverage: 'narrow-example',
    narrow: true,
  },
  duplicate_rejected: {
    assumptions: 'Assumes n is a member of the list. Membership is List.Mem, not a database unique constraint.',
    coverage: 'general-under-hypothesis',
    narrow: false,
  },
  fresh_inserted: {
    assumptions: 'Assumes n is not a member of the list.',
    coverage: 'general-under-hypothesis',
    narrow: false,
  },
  inserted_contains: {
    assumptions: 'Assumes insert returned some r. The conclusion is that n is in r and every previous member remains.',
    coverage: 'general-under-hypothesis',
    narrow: false,
  },
  insert_preserves_uniqueness: {
    assumptions: 'Assumes the old list has List.Nodup and insert returned some r.',
    coverage: 'general-under-hypothesis',
    narrow: false,
  },
  lambda_values: {
    assumptions: 'No hypothesis. Integer division gives (0-2)/(1-2) = 2 and (0-1)/(2-1) = -1. The values are not reduced modulo the ristretto order.',
    coverage: 'constant',
    narrow: true,
  },
  reconstruct_points_1_and_2: {
    assumptions: 'Any integers secret and coeff. Only the evaluation points 1 and 2. Integer arithmetic, not modulo the ristretto order.',
    coverage: 'general-under-hypothesis',
    narrow: true,
  },
  one_share_is_not_the_secret: {
    assumptions: 'Assumes coeff ≠ 0. Compares the share at index 1 with the secret. It does not claim that a share reveals nothing.',
    coverage: 'general-under-hypothesis',
    narrow: true,
  },
  homomorphic: {
    assumptions: 'Any four integers. enc is the pair (r, m + r) and combine adds pairs. This is not ristretto point multiplication.',
    coverage: 'general-under-hypothesis',
    narrow: false,
  },
};

export interface FormalTheorem {
  name: string;
  module: string;
  bindsTo: string;
  statement: string;
  assumptions: string;
  coverage: Coverage;
  narrow: boolean;
  /** True only when the conclusion of the statement is Lean's True. */
  vacuous: boolean;
  /** Names of other theorems that appear in this theorem's proof text. Not kernel axioms. */
  sourceProofMentions: string[];
  kind: 'abstract-model';
  conformance: 'not-checked';
}

export interface FormalCatalog {
  isolatedFromElections: true;
  formallyVerified: false;
  checked: false;
  lakeRan: false;
  refinesImplementation: false;
  proofClass: 'abstract-model';
  implementationProof: false;
  empiricalTest: false;
  computationalAssumption: false;
  sorryCount: number;
  vacuousCount: number;
  theorems: FormalTheorem[];
  note: string;
}

export interface LeanBuildResult {
  pass: boolean;
  exitCode: number | null;
  timedOut: boolean;
  lakeRan: boolean;
  checked: boolean;
  sorryCount: number;
  theoremCount: number;
  refinesImplementation: false;
  elapsedMs: number;
  stdoutTail: string;
  stderrTail: string;
  negativeResult: string;
  note: string;
}

export interface InvalidFixtureRow {
  file: string;
  exitCode: number | null;
  timedOut: boolean;
  /** Why the checker rejected the file. Null when the file was accepted. */
  rejectedBy: 'lean-error' | 'sorry-in-source' | 'theorem-of-true' | null;
  /** Lean's own exit, separate from the source policy. */
  leanAccepted: boolean;
  sorryInSource: boolean;
  theoremOfTrue: boolean;
}

export interface InvalidFixtureResult {
  pass: boolean;
  refinesImplementation: false;
  userCommandAccepted: false;
  fixtures: InvalidFixtureRow[];
  negativeResult: string;
  note: string;
}

export interface AxiomAuditResult {
  pass: boolean;
  exitCode: number | null;
  timedOut: boolean;
  sorryAx: boolean;
  userCommandAccepted: false;
  refinesImplementation: false;
  /** Lines Lean printed. Empty when the process did not run. */
  lines: string[];
  negativeResult: string;
  note: string;
}

interface RawTheorem {
  name: string;
  module: string;
  statement: string;
  proofText: string;
}

function conclusionIsTrue(statement: string): boolean {
  const idx = statement.lastIndexOf(':');
  if (idx < 0) return false;
  return /^\s*True\b/.test(statement.slice(idx + 1));
}

function parseFile(file: string, text: string): RawTheorem[] {
  const starts: { name: string; index: number }[] = [];
  const re = /^theorem\s+([A-Za-z_][A-Za-z0-9_']*)/gm;
  let match: RegExpExecArray | null;
  while ((match = re.exec(text)) !== null) starts.push({ name: match[1]!, index: match.index });
  return starts.map((start, index) => {
    const end = index + 1 < starts.length ? starts[index + 1]!.index : text.length;
    const chunk = text.slice(start.index, end);
    const assign = chunk.indexOf(':=');
    const statement = (assign < 0 ? chunk : chunk.slice(0, assign)).replace(/\s+/g, ' ').trim();
    const proofText = assign < 0 ? '' : chunk.slice(assign + 2);
    return { name: start.name, module: file, statement, proofText };
  });
}

function mentions(proofText: string, self: string, names: readonly string[]): string[] {
  return names.filter((name) => name !== self && new RegExp(`\\b${name}\\b`).test(proofText)).sort();
}

export function readFormalCatalog(): FormalCatalog {
  const files = readdirSync(LEAN_SRC).filter((name) => name.endsWith('.lean')).sort();
  const raw: RawTheorem[] = [];
  let sorryCount = 0;
  for (const file of files) {
    const text = readFileSync(path.join(LEAN_SRC, file), 'utf8');
    sorryCount += text.match(/\bsorry\b/g)?.length ?? 0;
    raw.push(...parseFile(file, text));
  }
  const names = raw.map((theorem) => theorem.name);
  const theorems: FormalTheorem[] = raw.map((theorem) => {
    const review = REVIEW[theorem.name];
    return {
      name: theorem.name,
      module: theorem.module,
      bindsTo: BINDS_TO[theorem.module] ?? 'no implementation binding recorded for this module',
      statement: theorem.statement,
      assumptions: review?.assumptions ?? NO_NOTE,
      coverage: review?.coverage ?? 'unreviewed',
      narrow: review?.narrow ?? true,
      vacuous: conclusionIsTrue(theorem.statement),
      sourceProofMentions: mentions(theorem.proofText, theorem.name, names),
      kind: 'abstract-model',
      conformance: 'not-checked',
    };
  });
  return {
    isolatedFromElections: true,
    formallyVerified: false,
    checked: false,
    lakeRan: false,
    refinesImplementation: false,
    proofClass: 'abstract-model',
    implementationProof: false,
    empiricalTest: false,
    computationalAssumption: false,
    sorryCount,
    vacuousCount: theorems.filter((theorem) => theorem.vacuous).length,
    theorems,
    note: `Theorem names were read from the Lean sources. lake build was not run. Each row is an abstract-model statement. It is not an implementation proof, an empirical test, or a computational assumption. ${NOT_A_REFINEMENT}`,
  };
}

function homeDir(): string | null {
  return process.env.HOME ?? null;
}

function leanEnv(home: string): NodeJS.ProcessEnv {
  return {
    ...process.env,
    PATH: `${path.join(home, '.elan', 'bin')}${path.delimiter}${process.env.PATH ?? ''}`,
  };
}

function tail(value: string | Buffer | null | undefined): string {
  return String(value ?? '').slice(-1500);
}

function failedBuild(message: string, sorryCount: number, theoremCount: number): LeanBuildResult {
  return {
    pass: false,
    exitCode: null,
    timedOut: false,
    lakeRan: false,
    checked: false,
    sorryCount,
    theoremCount,
    refinesImplementation: false,
    elapsedMs: 0,
    stdoutTail: '',
    stderrTail: '',
    negativeResult: message,
    note: NOT_A_REFINEMENT,
  };
}

function runLake(home: string, args: readonly string[], timeout: number): SpawnSyncReturns<string> {
  const lake = path.join(home, '.elan', 'bin', 'lake');
  return spawnSync(lake, [...args], {
    cwd: FOUNDATIONS,
    env: leanEnv(home),
    timeout,
    encoding: 'utf8',
    maxBuffer: 1_000_000,
    shell: false,
  });
}

export function runLeanFoundations(): LeanBuildResult {
  const catalog = readFormalCatalog();
  const home = homeDir();
  if (!home) return failedBuild('HOME is unset, so lake was not run', catalog.sorryCount, catalog.theorems.length);
  const lake = path.join(home, '.elan', 'bin', 'lake');
  if (!existsSync(lake)) return failedBuild('~/.elan/bin/lake is absent, so the build was not run', catalog.sorryCount, catalog.theorems.length);
  const started = Date.now();
  const run = runLake(home, ['build'], 120_000);
  const elapsedMs = Date.now() - started;
  const timedOut = run.error?.code === 'ETIMEDOUT' || run.signal === 'SIGTERM';
  const exitCode = run.status;
  const checked = exitCode === 0 && catalog.sorryCount === 0 && !timedOut && !run.error;
  const negativeResult = checked
    ? ''
    : (timedOut
      ? 'lake build exceeded 120 seconds'
      : (run.error ? run.error.message : `lake build exited ${exitCode}`));
  return {
    pass: checked,
    exitCode,
    timedOut,
    lakeRan: true,
    checked,
    sorryCount: catalog.sorryCount,
    theoremCount: catalog.theorems.length,
    refinesImplementation: false,
    elapsedMs,
    stdoutTail: tail(run.stdout),
    stderrTail: tail(run.stderr),
    negativeResult,
    note: NOT_A_REFINEMENT,
  };
}

/** `lake clean` then `lake build`. Not used by the HTTP handler. */
export function runCleanLeanBuild(): LeanBuildResult {
  const catalog = readFormalCatalog();
  const home = homeDir();
  if (!home) return failedBuild('HOME is unset, so lake was not run', catalog.sorryCount, catalog.theorems.length);
  const lake = path.join(home, '.elan', 'bin', 'lake');
  if (!existsSync(lake)) return failedBuild('~/.elan/bin/lake is absent, so the build was not run', catalog.sorryCount, catalog.theorems.length);
  const started = Date.now();
  const cleaned = runLake(home, ['clean'], 60_000);
  const cleanTimedOut = cleaned.error?.code === 'ETIMEDOUT' || cleaned.signal === 'SIGTERM';
  if (cleanTimedOut || cleaned.status !== 0 || cleaned.error) {
    return {
      pass: false,
      exitCode: cleaned.status,
      timedOut: cleanTimedOut,
      lakeRan: true,
      checked: false,
      sorryCount: catalog.sorryCount,
      theoremCount: catalog.theorems.length,
      refinesImplementation: false,
      elapsedMs: Date.now() - started,
      stdoutTail: tail(cleaned.stdout),
      stderrTail: tail(cleaned.stderr),
      negativeResult: cleanTimedOut ? 'lake clean exceeded 60 seconds' : `lake clean exited ${cleaned.status}`,
      note: NOT_A_REFINEMENT,
    };
  }
  const built = runLake(home, ['build'], 180_000);
  const timedOut = built.error?.code === 'ETIMEDOUT' || built.signal === 'SIGTERM';
  const exitCode = built.status;
  const checked = exitCode === 0 && catalog.sorryCount === 0 && catalog.vacuousCount === 0 && !timedOut && !built.error;
  return {
    pass: checked,
    exitCode,
    timedOut,
    lakeRan: true,
    checked,
    sorryCount: catalog.sorryCount,
    theoremCount: catalog.theorems.length,
    refinesImplementation: false,
    elapsedMs: Date.now() - started,
    stdoutTail: tail(built.stdout),
    stderrTail: tail(built.stderr),
    negativeResult: checked ? '' : (timedOut ? 'lake build exceeded 180 seconds' : `lake build exited ${exitCode}`),
    note: NOT_A_REFINEMENT,
  };
}

function sourceRejected(text: string): { sorryInSource: boolean; theoremOfTrue: boolean } {
  const sorryInSource = /\bsorry\b/.test(text);
  const theoremOfTrue = /^theorem\s+\S+\s*:\s*True\b/m.test(text);
  return { sorryInSource, theoremOfTrue };
}

function checkFixture(home: string, file: string): InvalidFixtureRow {
  const full = path.join(INVALID_DIR, file);
  const text = readFileSync(full, 'utf8');
  const { sorryInSource, theoremOfTrue } = sourceRejected(text);
  const lean = path.join(home, '.elan', 'bin', 'lean');
  const run = spawnSync(lean, [full], {
    cwd: FOUNDATIONS,
    env: leanEnv(home),
    timeout: 60_000,
    encoding: 'utf8',
    maxBuffer: 1_000_000,
    shell: false,
  });
  const timedOut = run.error?.code === 'ETIMEDOUT' || run.signal === 'SIGTERM';
  const leanAccepted = run.status === 0 && !timedOut && !run.error;
  let rejectedBy: InvalidFixtureRow['rejectedBy'] = null;
  if (!leanAccepted) rejectedBy = 'lean-error';
  else if (sorryInSource) rejectedBy = 'sorry-in-source';
  else if (theoremOfTrue) rejectedBy = 'theorem-of-true';
  return {
    file,
    exitCode: run.status,
    timedOut,
    rejectedBy,
    leanAccepted,
    sorryInSource,
    theoremOfTrue,
  };
}

export function runInvalidLeanFixtures(): InvalidFixtureResult {
  const home = homeDir();
  if (!home || !existsSync(path.join(home, '.elan', 'bin', 'lean'))) {
    return {
      pass: false,
      refinesImplementation: false,
      userCommandAccepted: false,
      fixtures: [],
      negativeResult: 'lean is absent, so the invalid fixtures were not run',
      note: NOT_A_REFINEMENT,
    };
  }
  const fixtures = INVALID_FIXTURES.map((file) => checkFixture(home, file));
  const pass = fixtures.length === INVALID_FIXTURES.length && fixtures.every((row) => row.rejectedBy !== null);
  return {
    pass,
    refinesImplementation: false,
    userCommandAccepted: false,
    fixtures,
    negativeResult: pass ? '' : 'an invalid fixture was accepted',
    note: 'A Lean exit of 0 on a sorry or on a theorem of True is still a rejection by this checker. Rejection is not a proof about the voting code. ' + NOT_A_REFINEMENT,
  };
}

export function runAxiomAudit(): AxiomAuditResult {
  const home = homeDir();
  const note = 'These are the axioms Lean printed for the abstract model. They are not a refinement proof. ' + NOT_A_REFINEMENT;
  if (!home || !existsSync(path.join(home, '.elan', 'bin', 'lake'))) {
    return {
      pass: false,
      exitCode: null,
      timedOut: false,
      sorryAx: false,
      userCommandAccepted: false,
      refinesImplementation: false,
      lines: [],
      negativeResult: 'lake is absent, so the axiom audit was not run',
      note,
    };
  }
  if (!existsSync(AUDIT_FILE)) {
    return {
      pass: false,
      exitCode: null,
      timedOut: false,
      sorryAx: false,
      userCommandAccepted: false,
      refinesImplementation: false,
      lines: [],
      negativeResult: 'audit/PrintAxioms.lean is absent',
      note,
    };
  }
  const run = runLake(home, ['env', 'lean', 'audit/PrintAxioms.lean'], 120_000);
  const timedOut = run.error?.code === 'ETIMEDOUT' || run.signal === 'SIGTERM';
  const combined = `${run.stdout ?? ''}\n${run.stderr ?? ''}`;
  const sorryAx = /\bsorryAx\b/.test(combined);
  const lines = String(run.stdout ?? '').split('\n').map((line) => line.trimEnd()).filter((line) => line.length > 0);
  const exitOk = run.status === 0 && !timedOut && !run.error;
  const pass = exitOk && !sorryAx && lines.length > 0;
  let negativeResult = '';
  if (!pass) {
    if (timedOut) negativeResult = 'axiom audit exceeded 120 seconds';
    else if (sorryAx) negativeResult = 'sorryAx appears in the axiom audit';
    else if (run.error) negativeResult = run.error.message;
    else negativeResult = `axiom audit exited ${run.status}`;
  }
  return {
    pass,
    exitCode: run.status,
    timedOut,
    sorryAx,
    userCommandAccepted: false,
    refinesImplementation: false,
    lines,
    negativeResult,
    note,
  };
}

export function unreviewedTheorems(catalog: FormalCatalog = readFormalCatalog()): string[] {
  return catalog.theorems.filter((theorem) => theorem.assumptions === NO_NOTE || theorem.coverage === 'unreviewed').map((theorem) => theorem.name);
}
