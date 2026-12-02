// Reads the Lean sources and, on request, runs the pinned lake build.
// A source read is not a proof check. A successful build checks the abstract
// model in formal/VvpFoundations. It does not show that the voting code
// refines that model.

import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';

const FOUNDATIONS = path.resolve(import.meta.dirname, '../../../formal/VvpFoundations');
const LEAN_SRC = path.join(FOUNDATIONS, 'VvpFoundations');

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

export interface FormalTheorem {
  name: string;
  module: string;
  bindsTo: string;
}

export interface FormalCatalog {
  isolatedFromElections: true;
  formallyVerified: false;
  checked: false;
  lakeRan: false;
  refinesImplementation: false;
  sorryCount: number;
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

function theoremName(line: string): string | null {
  const match = /^theorem\s+([A-Za-z_][A-Za-z0-9_']*)/.exec(line);
  return match ? match[1]! : null;
}

export function readFormalCatalog(): FormalCatalog {
  const files = readdirSync(LEAN_SRC).filter((name) => name.endsWith('.lean')).sort();
  const theorems: FormalTheorem[] = [];
  let sorryCount = 0;
  for (const file of files) {
    const text = readFileSync(path.join(LEAN_SRC, file), 'utf8');
    sorryCount += text.match(/\bsorry\b/g)?.length ?? 0;
    for (const line of text.split('\n')) {
      const name = theoremName(line);
      if (!name) continue;
      theorems.push({
        name,
        module: file,
        bindsTo: BINDS_TO[file] ?? 'no implementation binding recorded for this module',
      });
    }
  }
  return {
    isolatedFromElections: true,
    formallyVerified: false,
    checked: false,
    lakeRan: false,
    refinesImplementation: false,
    sorryCount,
    theorems,
    note: `Theorem names were read from the Lean sources. lake build was not run. ${NOT_A_REFINEMENT}`,
  };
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

export function runLeanFoundations(): LeanBuildResult {
  const catalog = readFormalCatalog();
  const home = process.env.HOME;
  if (!home) return failedBuild('HOME is unset, so lake was not run', catalog.sorryCount, catalog.theorems.length);
  const lake = path.join(home, '.elan', 'bin', 'lake');
  if (!existsSync(lake)) return failedBuild('~/.elan/bin/lake is absent, so the build was not run', catalog.sorryCount, catalog.theorems.length);
  const started = Date.now();
  const run = spawnSync(lake, ['build'], {
    cwd: FOUNDATIONS,
    env: {
      ...process.env,
      PATH: `${path.join(home, '.elan', 'bin')}${path.delimiter}${process.env.PATH ?? ''}`,
    },
    timeout: 120_000,
    encoding: 'utf8',
    maxBuffer: 1_000_000,
  });
  const elapsedMs = Date.now() - started;
  const timedOut = run.error?.code === 'ETIMEDOUT' || run.signal === 'SIGTERM';
  const exitCode = run.status;
  const stdoutTail = String(run.stdout ?? '').slice(-1500);
  const stderrTail = String(run.stderr ?? '').slice(-1500);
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
    stdoutTail,
    stderrTail,
    negativeResult,
    note: NOT_A_REFINEMENT,
  };
}
