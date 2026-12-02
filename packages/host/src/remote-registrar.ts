// Starts the registrar for one election. This module never reads registrar.key.
// ensureRegistrar reads the registrar bearer and keeps it in this process.
// launchRegistrar does not read that file and does not keep the bearer.
// Loopback on this kernel is a shared host trust boundary.

import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { chmodSync, closeSync, existsSync, mkdirSync, openSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import type { RollVoter } from './roll-signature.ts';
import { serviceChildEnv } from './child-env.ts';

interface RegistrarProc {
  pid: number;
  port: number;
  registrarPubHex: string;
  token: string;
  child: ChildProcess | null;
}

export interface FrozenRoll {
  pubs: string[];
  voters: RollVoter[];
  sigHex: string;
  registrarPubHex: string;
}

const registrars = new Map<string, RegistrarProc>();
let tokenReads = 0;

function noteTokenRead(): void {
  tokenReads += 1;
}

/** Times this process read or created a registrar bearer. */
export function registrarTokenReads(): number {
  return tokenReads;
}

/** Bearers retained in this process. A launch does not add an entry. */
export function registrarBearerCacheSize(): number {
  return registrars.size;
}

const FETCH = `
const url = process.argv[1];
const token = process.argv[2] ?? '';
const body = process.argv[3] ?? '';
const init = body === ''
  ? { method: 'GET' }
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

function registrarDirOf(electionDir: string): string {
  return path.join(electionKey(electionDir), 'registrar');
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
  const run = spawnSync(process.execPath, args, { encoding: 'utf8', timeout: 10000 });
  if (run.error) throw new Error(`registrar request failed: ${run.error.message}`);
  if (run.status !== 0) {
    const raw = (run.stderr || run.stdout || '').trim();
    try {
      const parsed = JSON.parse(raw) as { error?: unknown };
      if (typeof parsed.error === 'string') throw new Error(parsed.error);
    } catch (err) {
      if (err instanceof SyntaxError) throw new Error(`registrar request failed: ${raw || run.status}`);
      throw err;
    }
    throw new Error(`registrar request failed: ${raw || run.status}`);
  }
  return JSON.parse(run.stdout) as Record<string, unknown>;
}

function ensureToken(electionDir: string, registrarDir: string): string {
  noteTokenRead();
  const primary = path.join(registrarDir, 'auth.token');
  const copy = path.join(electionDir, 'registrar-auth.token');
  let token: string;
  if (existsSync(primary)) token = readFileSync(primary, 'utf8').trim();
  else {
    token = randomBytes(32).toString('hex');
    writeFileSync(primary, `${token}\n`, { mode: 0o600 });
    chmodSync(primary, 0o600);
  }
  if (!/^[0-9a-f]{64}$/.test(token)) throw new Error('registrar auth token is malformed');
  if (!existsSync(copy)) {
    writeFileSync(copy, `${token}\n`, { mode: 0o600 });
    chmodSync(copy, 0o600);
  } else if (readFileSync(copy, 'utf8').trim() !== token) {
    throw new Error('registrar auth token does not match');
  }
  return token;
}

function healthOf(port: number): { registrarPubHex: string } {
  const health = httpJson(`http://127.0.0.1:${port}/health`);
  if (health.ok !== true || health.role !== 'registrar' || health.holdsCoordinatorKey !== false || health.holdsTrusteeShare !== false || health.holdsBoardSigner !== false) {
    throw new Error('registrar health refused');
  }
  const registrarPubHex = health.registrarPubHex;
  if (typeof registrarPubHex !== 'string' || !/^[0-9a-f]{64}$/.test(registrarPubHex)) throw new Error('registrar health had no public key');
  return { registrarPubHex };
}

function tryAdopt(electionDir: string): RegistrarProc | null {
  const registrarDir = registrarDirOf(electionDir);
  const pid = readNumber(path.join(registrarDir, 'pid'));
  if (!pid || dead(pid)) return null;
  const port = readNumber(path.join(registrarDir, 'ready'));
  if (!port) return null;
  const health = healthOf(port);
  noteTokenRead();
  const token = readFileSync(path.join(registrarDir, 'auth.token'), 'utf8').trim();
  if (!/^[0-9a-f]{64}$/.test(token)) throw new Error('registrar auth token is malformed');
  return { pid, port, registrarPubHex: health.registrarPubHex, token, child: null };
}

function spawnRegistrar(electionDir: string): RegistrarProc {
  const key = electionKey(electionDir);
  const registrarDir = registrarDirOf(key);
  mkdirSync(registrarDir, { recursive: true });
  const token = ensureToken(key, registrarDir);
  rmSync(path.join(registrarDir, 'ready'), { force: true });
  const tsx = path.join(import.meta.dirname, '../node_modules/.bin/tsx');
  const main = path.join(import.meta.dirname, 'registrar-main.ts');
  const errFd = openSync(path.join(registrarDir, 'stderr.log'), 'a', 0o600);
  const child = spawn(tsx, [main, '--dir', registrarDir, '--port', '0'], {
    cwd: registrarDir,
    env: serviceChildEnv(),
    stdio: ['ignore', 'ignore', errFd],
  });
  closeSync(errFd);
  if (!child.pid) throw new Error('registrar did not start');
  const pid = child.pid;
  writeFileSync(path.join(registrarDir, 'pid'), `${pid}\n`, { mode: 0o600 });
  chmodSync(path.join(registrarDir, 'pid'), 0o600);
  try {
    const ready = waitUntil(() => existsSync(path.join(registrarDir, 'ready')) || dead(pid), 20000);
    if (!ready || dead(pid) || !existsSync(path.join(registrarDir, 'ready'))) {
      const logged = existsSync(path.join(registrarDir, 'stderr.log')) ? readFileSync(path.join(registrarDir, 'stderr.log'), 'utf8') : '';
      throw new Error(`registrar exited before it was ready\n${logged.trim()}`);
    }
    const port = readNumber(path.join(registrarDir, 'ready'));
    if (!port) throw new Error('registrar ready file was empty');
    const health = healthOf(port);
    const proc: RegistrarProc = { pid, port, registrarPubHex: health.registrarPubHex, token, child };
    registrars.set(key, proc);
    return proc;
  } catch (err) {
    if (!dead(pid)) {
      try { process.kill(pid, 'SIGKILL'); } catch { /* already gone */ }
    }
    registrars.delete(key);
    throw err;
  }
}

function current(electionDir: string): RegistrarProc {
  const key = electionKey(electionDir);
  const cached = registrars.get(key);
  if (cached && !dead(cached.pid)) return cached;
  if (cached) registrars.delete(key);
  const adopted = tryAdopt(key);
  if (adopted) {
    registrars.set(key, adopted);
    return adopted;
  }
  return spawnRegistrar(key);
}

function post(electionDir: string, pathname: string, body: unknown): Record<string, unknown> {
  const proc = current(electionDir);
  return httpJson(`http://127.0.0.1:${proc.port}${pathname}`, proc.token, JSON.stringify(body));
}

export interface LaunchedRegistrar {
  pid: number;
  port: number;
  registrarPubHex: string;
}

/**
 * Start the registrar and return only its public roll-signing key.
 * The child creates auth.token. This function does not read that file,
 * does not copy it, and does not store a bearer.
 */
export function launchRegistrar(electionDir: string): LaunchedRegistrar {
  const key = electionKey(electionDir);
  const registrarDir = registrarDirOf(key);
  mkdirSync(registrarDir, { recursive: true });
  rmSync(path.join(registrarDir, 'ready'), { force: true });
  const tsx = path.join(import.meta.dirname, '../node_modules/.bin/tsx');
  const main = path.join(import.meta.dirname, 'registrar-main.ts');
  const errFd = openSync(path.join(registrarDir, 'stderr.log'), 'a', 0o600);
  const child = spawn(tsx, [main, '--dir', registrarDir, '--port', '0'], {
    cwd: registrarDir,
    env: serviceChildEnv(),
    stdio: ['ignore', 'ignore', errFd],
  });
  closeSync(errFd);
  if (!child.pid) throw new Error('registrar did not start');
  const pid = child.pid;
  writeFileSync(path.join(registrarDir, 'pid'), `${pid}\n`, { mode: 0o600 });
  chmodSync(path.join(registrarDir, 'pid'), 0o600);
  try {
    const ready = waitUntil(() => existsSync(path.join(registrarDir, 'ready')) || dead(pid), 20000);
    if (!ready || dead(pid) || !existsSync(path.join(registrarDir, 'ready'))) {
      const logged = existsSync(path.join(registrarDir, 'stderr.log')) ? readFileSync(path.join(registrarDir, 'stderr.log'), 'utf8') : '';
      throw new Error(`registrar exited before it was ready\n${logged.trim()}`);
    }
    const port = readNumber(path.join(registrarDir, 'ready'));
    if (!port) throw new Error('registrar ready file was empty');
    const health = healthOf(port);
    return { pid, port, registrarPubHex: health.registrarPubHex };
  } catch (err) {
    if (!dead(pid)) {
      try { process.kill(pid, 'SIGKILL'); } catch { /* already gone */ }
    }
    throw err;
  }
}

export function ensureRegistrar(electionDir: string): void {
  current(electionDir);
}

export function registrarEnroll(electionDir: string, voterIds: string[]): { voterId: string; pickupToken: string }[] {
  const body = post(electionDir, '/enroll', { voterIds });
  const voters = body.voters;
  if (!Array.isArray(voters)) throw new Error('registrar enroll returned no roster');
  return voters as { voterId: string; pickupToken: string }[];
}

export function registrarClaim(electionDir: string, voterId: string, pickupToken: string, credentialPub: string): { credentialPub: string } {
  const body = post(electionDir, '/claim', { voterId, pickupToken, credentialPub });
  if (typeof body.credentialPub !== 'string') throw new Error('registrar claim returned no credential');
  return { credentialPub: body.credentialPub };
}

export function registrarFreeze(electionDir: string): FrozenRoll {
  const body = post(electionDir, '/freeze', {});
  const pubs = body.pubs;
  const voters = body.voters;
  if (!Array.isArray(pubs) || !Array.isArray(voters) || typeof body.sigHex !== 'string' || typeof body.registrarPubHex !== 'string') {
    throw new Error('registrar freeze returned no roll');
  }
  return { pubs: pubs as string[], voters: voters as RollVoter[], sigHex: body.sigHex, registrarPubHex: body.registrarPubHex };
}

export function registrarPid(electionDir: string): number | null {
  const row = registrars.get(electionKey(electionDir));
  if (!row || dead(row.pid)) return null;
  return row.pid;
}

export function registrarPort(electionDir: string): number | null {
  const row = registrars.get(electionKey(electionDir));
  if (!row || dead(row.pid)) return null;
  return row.port;
}

export function stopRegistrar(electionDir: string): void {
  const key = electionKey(electionDir);
  const row = registrars.get(key);
  registrars.delete(key);
  const registrarDir = path.join(key, 'registrar');
  const pid = row?.pid ?? readNumber(path.join(registrarDir, 'pid'));
  if (!pid || !cmdlineHas(pid, 'registrar-main')) return;
  rmSync(path.join(registrarDir, 'ready'), { force: true });
  rmSync(path.join(registrarDir, 'pid'), { force: true });
  if (dead(pid)) return;
  try { process.kill(pid, 'SIGTERM'); } catch { return; }
  if (!waitUntil(() => dead(pid), 2000)) {
    try { process.kill(pid, 'SIGKILL'); } catch { /* already gone */ }
    waitUntil(() => dead(pid), 1000);
  }
}

export function stopRegistrarsUnder(dataDir: string): void {
  const root = path.resolve(dataDir);
  const prefix = root.endsWith(path.sep) ? root : root + path.sep;
  for (const dir of [...registrars.keys()]) {
    if (dir === root || dir.startsWith(prefix)) stopRegistrar(dir);
  }
}
