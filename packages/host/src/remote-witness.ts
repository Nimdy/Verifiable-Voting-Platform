// Starts the witness process. This module does not read witness.key and does
// not open the database. The bearer lets a caller ask for a witness signature.
// It is not the board credential and not the signing secret.

import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { chmodSync, closeSync, existsSync, mkdirSync, openSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import type { SignedRoot, WitnessRecord } from './board.ts';
import { serviceChildEnv } from './child-env.ts';

interface WitnessProc { pid: number; port: number; token: string; child: ChildProcess | null }
const witnesses = new Map<string, WitnessProc>();

const FETCH = `
const url = process.argv[1];
const token = process.argv[2] ?? '';
const method = process.argv[3] ?? 'GET';
let body = '';
if (method === 'POST') {
  process.stdin.setEncoding('utf8');
  for await (const chunk of process.stdin) body += chunk;
}
const res = await fetch(url, method === 'GET'
  ? { method: 'GET', headers: token ? { authorization: 'Bearer ' + token } : {} }
  : { method: 'POST', headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' }, body });
const text = await res.text();
if (!res.ok) {
  process.stderr.write(text);
  process.exit(2);
}
process.stdout.write(text);
`;

function dead(pid: number): boolean {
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
  return Number.isInteger(value) && value > 0 ? value : null;
}

function witnessDir(dataDir: string): string {
  return path.join(path.resolve(dataDir), 'witness-service');
}

function httpRaw(port: number, token: string, pathname: string, body?: string): Record<string, unknown> {
  const run = spawnSync(process.execPath, ['--input-type=module', '-e', FETCH, `http://127.0.0.1:${port}${pathname}`, token, body === undefined ? 'GET' : 'POST'], {
    encoding: 'utf8',
    timeout: 20000,
    input: body,
  });
  if (run.error) throw new Error(`witness request failed: ${run.error.message}`);
  if (run.status !== 0) {
    const raw = (run.stderr || run.stdout || '').trim();
    try {
      const parsed = JSON.parse(raw) as { error?: unknown };
      if (typeof parsed.error === 'string') throw new Error(parsed.error);
    } catch (err) {
      if (err instanceof SyntaxError) throw new Error(`witness request failed: ${raw || run.status}`);
      throw err;
    }
    throw new Error(`witness request failed: ${raw || run.status}`);
  }
  return JSON.parse(run.stdout) as Record<string, unknown>;
}

function spawnWitness(dataDir: string): WitnessProc {
  const dir = witnessDir(dataDir);
  mkdirSync(dir, { recursive: true });
  rmSync(path.join(dir, 'ready'), { force: true });
  const tsx = path.join(import.meta.dirname, '../node_modules/.bin/tsx');
  const errFd = openSync(path.join(dir, 'stderr.log'), 'a', 0o600);
  const child = spawn(tsx, [path.join(import.meta.dirname, 'witness-main.ts')], {
    cwd: dir,
    env: { ...serviceChildEnv(), VVP_WITNESS_DIR: dir },
    stdio: ['ignore', 'ignore', errFd],
  });
  closeSync(errFd);
  if (!child.pid) throw new Error('witness did not start');
  const pid = child.pid;
  writeFileSync(path.join(dir, 'pid'), `${pid}\n`, { mode: 0o600 });
  const ready = waitUntil(() => existsSync(path.join(dir, 'ready')) || dead(pid), 20000);
  if (!ready || dead(pid)) {
    const logged = existsSync(path.join(dir, 'stderr.log')) ? readFileSync(path.join(dir, 'stderr.log'), 'utf8') : '';
    throw new Error(`witness exited before it was ready\n${logged.trim()}`);
  }
  const port = readNumber(path.join(dir, 'ready'));
  if (!port) throw new Error('witness ready file was empty');
  const health = httpRaw(port, '', '/health');
  if (health.role !== 'witness' || health.holdsSignerKey !== false || health.holdsDatabaseUrl !== false || typeof health.witnessPubHex !== 'string') {
    throw new Error('witness health refused');
  }
  const token = readFileSync(path.join(dir, 'auth.token'), 'utf8').trim();
  const proc = { pid, port, token, child };
  witnesses.set(path.resolve(dataDir), proc);
  return proc;
}

export function ensureWitness(dataDir: string): { port: number; pid: number; witnessPubHex: string } {
  const key = path.resolve(dataDir);
  const cached = witnesses.get(key);
  if (cached && !dead(cached.pid)) {
    const health = httpRaw(cached.port, '', '/health');
    return { port: cached.port, pid: cached.pid, witnessPubHex: String(health.witnessPubHex) };
  }
  const proc = spawnWitness(key);
  const health = httpRaw(proc.port, '', '/health');
  return { port: proc.port, pid: proc.pid, witnessPubHex: String(health.witnessPubHex) };
}

export function witnessCheckpoint(dataDir: string, schema: string, anchoredAt: string, checkpoint: SignedRoot): WitnessRecord & { schema: string } {
  const proc = witnesses.get(path.resolve(dataDir)) ?? spawnWitness(dataDir);
  const body = httpRaw(proc.port, proc.token, '/witness', JSON.stringify({ schema, anchoredAt, checkpoint }));
  const witness = body.witness as WitnessRecord['witness'] | undefined;
  const stored = body.checkpoint as SignedRoot | undefined;
  if (!witness || !stored) throw new Error('witness returned no record');
  return { schema, anchoredAt, checkpoint: stored, witness };
}

export function witnessLog(dataDir: string): Array<WitnessRecord & { schema: string }> {
  const proc = witnesses.get(path.resolve(dataDir)) ?? spawnWitness(dataDir);
  const body = httpRaw(proc.port, proc.token, '/log');
  const entries = body.entries;
  if (!Array.isArray(entries)) throw new Error('witness log was malformed');
  return entries as Array<WitnessRecord & { schema: string }>;
}

export function stopWitness(dataDir: string): void {
  const key = path.resolve(dataDir);
  const row = witnesses.get(key);
  witnesses.delete(key);
  const dir = witnessDir(key);
  const pid = row?.pid ?? readNumber(path.join(dir, 'pid'));
  rmSync(path.join(dir, 'ready'), { force: true });
  rmSync(path.join(dir, 'pid'), { force: true });
  if (!pid || dead(pid)) return;
  try { process.kill(pid, 'SIGTERM'); } catch { return; }
  if (!waitUntil(() => dead(pid), 2000)) {
    try { process.kill(pid, 'SIGKILL'); } catch { /* already gone */ }
  }
}
