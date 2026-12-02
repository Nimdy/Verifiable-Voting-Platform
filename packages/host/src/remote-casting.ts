// Starts the casting process for one election. ensureCasting reads the casting
// bearer and keeps it in this process. launchCasting does not read that file
// and does not keep the bearer. Neither path reads the board signing secret.
// Loopback on this kernel is a shared host trust boundary.

import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { chmodSync, closeSync, existsSync, mkdirSync, openSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import type { SignedRoot } from './board.ts';
import { serviceChildEnv } from './child-env.ts';

interface CastingProc {
  pid: number;
  port: number;
  signerPubHex: string;
  token: string;
  child: ChildProcess | null;
}

const castings = new Map<string, CastingProc>();
let tokenReads = 0;

function noteTokenRead(): void {
  tokenReads += 1;
}

/** Times this process read or created a casting bearer. */
export function castingTokenReads(): number {
  return tokenReads;
}

/** Bearers retained in this process. A launch does not add an entry. */
export function castingBearerCacheSize(): number {
  return castings.size;
}

const FETCH = `
const url = process.argv[1];
const token = process.argv[2] ?? '';
const body = process.argv[3] ?? '';
const init = body === ''
  ? { method: 'GET', headers: token ? { authorization: 'Bearer ' + token } : {} }
  : {
      method: 'POST',
      headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' },
      body,
    };
const res = await fetch(url, init);
const text = await res.text();
if (!res.ok) {
  process.stderr.write(text);
  process.exit(2);
}
process.stdout.write(text);
`;

function electionKey(electionDir: string): string {
  return path.resolve(electionDir);
}

function castingDirOf(electionDir: string): string {
  return path.join(electionKey(electionDir), 'casting');
}

function cmdlineHas(pid: number, marker: string): boolean {
  if (!existsSync('/proc')) return true;
  try {
    return readFileSync(`/proc/${pid}/cmdline`).includes(marker);
  } catch {
    return false;
  }
}

function dead(pid: number): boolean {
  if (!existsSync('/proc')) {
    try {
      process.kill(pid, 0);
      return false;
    } catch {
      return true;
    }
  }
  try {
    const stat = readFileSync(`/proc/${pid}/stat`, 'utf8');
    const state = stat.slice(stat.lastIndexOf(')') + 2, stat.lastIndexOf(')') + 3);
    return state === 'Z' || state === 'X';
  } catch {
    return true;
  }
}

function waitUntil(predicate: () => boolean, timeoutMs: number): boolean {
  const view = new Int32Array(new SharedArrayBuffer(4));
  const start = Date.now();
  while (!predicate() && Date.now() - start < timeoutMs) Atomics.wait(view, 0, 0, 20);
  return predicate();
}

function readNumber(file: string): number | null {
  if (!existsSync(file)) return null;
  const value = Number(readFileSync(file, 'utf8').trim());
  if (!Number.isInteger(value) || value <= 0) return null;
  return value;
}

function httpJson(url: string, token = '', body?: string): Record<string, unknown> {
  const args = ['--input-type=module', '-e', FETCH, url, token];
  if (body !== undefined) args.push(body);
  const run = spawnSync(process.execPath, args, { encoding: 'utf8', timeout: 20000 });
  if (run.error) throw new Error(`casting request failed: ${run.error.message}`);
  if (run.status !== 0) {
    const raw = (run.stderr || run.stdout || '').trim();
    try {
      const parsed = JSON.parse(raw) as { error?: unknown };
      if (typeof parsed.error === 'string') throw new Error(parsed.error);
    } catch (err) {
      if (err instanceof SyntaxError) throw new Error(`casting request failed: ${raw || run.status}`);
      throw err;
    }
    throw new Error(`casting request failed: ${raw || run.status}`);
  }
  return JSON.parse(run.stdout) as Record<string, unknown>;
}

function ensureToken(castingDir: string): string {
  noteTokenRead();
  const primary = path.join(castingDir, 'auth.token');
  if (existsSync(primary)) {
    const token = readFileSync(primary, 'utf8').trim();
    if (!/^[0-9a-f]{64}$/.test(token)) throw new Error('casting auth token is malformed');
    return token;
  }
  const token = randomBytes(32).toString('hex');
  writeFileSync(primary, `${token}\n`, { mode: 0o600 });
  chmodSync(primary, 0o600);
  return token;
}

function tryAdopt(electionDir: string): CastingProc | null {
  const castingDir = castingDirOf(electionDir);
  const pid = readNumber(path.join(castingDir, 'pid'));
  if (!pid || dead(pid)) return null;
  const port = readNumber(path.join(castingDir, 'ready'));
  if (!port) return null;
  const health = httpJson(`http://127.0.0.1:${port}/health`);
  if (health.ok !== true || health.role !== 'casting' || health.holdsCoordinatorKey !== false || health.holdsRegistrarKey !== false || health.holdsBoardSigner !== false || health.holdsSignerBearer !== true) {
    throw new Error('casting health refused');
  }
  if (typeof health.signerPubHex !== 'string' || !/^[0-9a-f]{64}$/.test(health.signerPubHex)) throw new Error('casting health had no signer');
  noteTokenRead();
  const token = readFileSync(path.join(castingDir, 'auth.token'), 'utf8').trim();
  return { pid, port, signerPubHex: health.signerPubHex, token, child: null };
}

function spawnCasting(electionDir: string): CastingProc {
  const key = electionKey(electionDir);
  const castingDir = castingDirOf(key);
  mkdirSync(castingDir, { recursive: true });
  const token = ensureToken(castingDir);
  rmSync(path.join(castingDir, 'ready'), { force: true });
  const electionId = path.basename(key);
  const dataDir = path.dirname(key);
  const tsx = path.join(import.meta.dirname, '../node_modules/.bin/tsx');
  const main = path.join(import.meta.dirname, 'casting-main.ts');
  const errFd = openSync(path.join(castingDir, 'stderr.log'), 'a', 0o600);
  const child = spawn(tsx, [main, '--data', dataDir, '--election', electionId, '--port', '0'], {
    cwd: castingDir,
    env: serviceChildEnv(),
    stdio: ['ignore', 'ignore', errFd],
  });
  closeSync(errFd);
  if (!child.pid) throw new Error('casting did not start');
  const pid = child.pid;
  writeFileSync(path.join(castingDir, 'pid'), `${pid}\n`, { mode: 0o600 });
  chmodSync(path.join(castingDir, 'pid'), 0o600);
  try {
    const ready = waitUntil(() => existsSync(path.join(castingDir, 'ready')) || dead(pid), 20000);
    if (!ready || dead(pid) || !existsSync(path.join(castingDir, 'ready'))) {
      const logged = existsSync(path.join(castingDir, 'stderr.log')) ? readFileSync(path.join(castingDir, 'stderr.log'), 'utf8') : '';
      throw new Error(`casting exited before it was ready\n${logged.trim()}`);
    }
    const port = readNumber(path.join(castingDir, 'ready'));
    if (!port) throw new Error('casting ready file was empty');
    const health = httpJson(`http://127.0.0.1:${port}/health`, token);
    if (health.role !== 'casting' || health.holdsCoordinatorKey !== false || health.holdsRegistrarKey !== false || health.holdsBoardSigner !== false || health.holdsSignerBearer !== true || typeof health.signerPubHex !== 'string') {
      throw new Error('casting health refused');
    }
    const proc: CastingProc = { pid, port, signerPubHex: health.signerPubHex, token, child };
    castings.set(key, proc);
    return proc;
  } catch (err) {
    if (!dead(pid)) {
      try { process.kill(pid, 'SIGKILL'); } catch { /* already gone */ }
    }
    castings.delete(key);
    throw err;
  }
}

function current(electionDir: string): CastingProc {
  const key = electionKey(electionDir);
  const cached = castings.get(key);
  if (cached && !dead(cached.pid)) return cached;
  if (cached) castings.delete(key);
  const adopted = tryAdopt(key);
  if (adopted) {
    castings.set(key, adopted);
    return adopted;
  }
  return spawnCasting(key);
}

function post(electionDir: string, pathname: string, body: unknown): Record<string, unknown> {
  const proc = current(electionDir);
  return httpJson(`http://127.0.0.1:${proc.port}${pathname}`, proc.token, JSON.stringify(body));
}

export interface LaunchedCasting {
  pid: number;
  port: number;
  signerPubHex: string;
}

/**
 * Start the casting process and return only its public signer key.
 * The child creates auth.token. This function does not read that file and
 * does not store a bearer.
 */
export function launchCasting(electionDir: string): LaunchedCasting {
  const key = electionKey(electionDir);
  const castingDir = castingDirOf(key);
  mkdirSync(castingDir, { recursive: true });
  rmSync(path.join(castingDir, 'ready'), { force: true });
  const electionId = path.basename(key);
  const dataDir = path.dirname(key);
  const tsx = path.join(import.meta.dirname, '../node_modules/.bin/tsx');
  const main = path.join(import.meta.dirname, 'casting-main.ts');
  const errFd = openSync(path.join(castingDir, 'stderr.log'), 'a', 0o600);
  const child = spawn(tsx, [main, '--data', dataDir, '--election', electionId, '--port', '0'], {
    cwd: castingDir,
    env: serviceChildEnv(),
    stdio: ['ignore', 'ignore', errFd],
  });
  closeSync(errFd);
  if (!child.pid) throw new Error('casting did not start');
  const pid = child.pid;
  writeFileSync(path.join(castingDir, 'pid'), `${pid}\n`, { mode: 0o600 });
  chmodSync(path.join(castingDir, 'pid'), 0o600);
  try {
    const ready = waitUntil(() => existsSync(path.join(castingDir, 'ready')) || dead(pid), 20000);
    if (!ready || dead(pid) || !existsSync(path.join(castingDir, 'ready'))) {
      const logged = existsSync(path.join(castingDir, 'stderr.log')) ? readFileSync(path.join(castingDir, 'stderr.log'), 'utf8') : '';
      throw new Error(`casting exited before it was ready\n${logged.trim()}`);
    }
    const port = readNumber(path.join(castingDir, 'ready'));
    if (!port) throw new Error('casting ready file was empty');
    const health = httpJson(`http://127.0.0.1:${port}/health`);
    if (health.role !== 'casting' || health.holdsCoordinatorKey !== false || health.holdsRegistrarKey !== false || health.holdsBoardSigner !== false || health.holdsSignerBearer !== true || typeof health.signerPubHex !== 'string') {
      throw new Error('casting health refused');
    }
    return { pid, port, signerPubHex: health.signerPubHex };
  } catch (err) {
    if (!dead(pid)) {
      try { process.kill(pid, 'SIGKILL'); } catch { /* already gone */ }
    }
    throw err;
  }
}

export function ensureCasting(electionDir: string): { signerPubHex: string } {
  const proc = current(electionDir);
  return { signerPubHex: proc.signerPubHex };
}

export function castingCast(electionDir: string, body: unknown): { ballotId: string; acceptance: { hash: string; sigHex: string; signerPubHex: string } } {
  const result = post(electionDir, '/cast', body);
  const acceptance = result.acceptance as { hash?: unknown; sigHex?: unknown; signerPubHex?: unknown } | undefined;
  if (typeof result.ballotId !== 'string' || !acceptance || typeof acceptance.hash !== 'string' || typeof acceptance.sigHex !== 'string' || typeof acceptance.signerPubHex !== 'string') {
    throw new Error('casting returned no acceptance');
  }
  return { ballotId: result.ballotId, acceptance: { hash: acceptance.hash, sigHex: acceptance.sigHex, signerPubHex: acceptance.signerPubHex } };
}

export function castingSignRoot(electionDir: string, anchoredAt: string, contestId?: string): SignedRoot {
  const result = post(electionDir, '/sign-root', { anchoredAt, ...(contestId ? { contestId } : {}) });
  if (typeof result.root !== 'string' || typeof result.sigHex !== 'string' || typeof result.signerPubHex !== 'string' || typeof result.seq !== 'number') {
    throw new Error('casting returned no checkpoint');
  }
  return { seq: result.seq, root: result.root, sigHex: result.sigHex, signerPubHex: result.signerPubHex };
}

export function castingPort(electionDir: string): number | null {
  const row = castings.get(electionKey(electionDir));
  if (row && !dead(row.pid)) return row.port;
  const pid = readNumber(path.join(castingDirOf(electionDir), 'pid'));
  const port = readNumber(path.join(castingDirOf(electionDir), 'ready'));
  if (!pid || !port || dead(pid)) return null;
  return port;
}

export function castingPid(electionDir: string): number | null {
  const row = castings.get(electionKey(electionDir));
  if (row && !dead(row.pid)) return row.pid;
  const pid = readNumber(path.join(castingDirOf(electionDir), 'pid'));
  if (!pid || dead(pid)) return null;
  return pid;
}

export function stopCasting(electionDir: string): void {
  const key = electionKey(electionDir);
  const row = castings.get(key);
  castings.delete(key);
  const castingDir = path.join(key, 'casting');
  const pid = row?.pid ?? readNumber(path.join(castingDir, 'pid'));
  if (!pid || !cmdlineHas(pid, 'casting-main')) return;
  rmSync(path.join(castingDir, 'ready'), { force: true });
  rmSync(path.join(castingDir, 'pid'), { force: true });
  if (dead(pid)) return;
  try { process.kill(pid, 'SIGTERM'); } catch { return; }
  if (!waitUntil(() => dead(pid), 2000)) {
    try { process.kill(pid, 'SIGKILL'); } catch { /* already gone */ }
    waitUntil(() => dead(pid), 1000);
  }
}

export function stopCastingsUnder(dataDir: string): void {
  const root = path.resolve(dataDir);
  const prefix = root.endsWith(path.sep) ? root : root + path.sep;
  for (const dir of [...castings.keys()]) {
    if (dir === root || dir.startsWith(prefix)) stopCasting(dir);
  }
  if (!existsSync(root)) return;
  for (const name of readdirSync(root)) {
    const electionDir = path.join(root, name);
    if (existsSync(path.join(electionDir, 'casting', 'auth.token'))) stopCasting(electionDir);
  }
}
