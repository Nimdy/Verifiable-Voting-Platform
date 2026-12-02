// Starts the board signer for one election and asks it to sign. This module
// never reads signer.key. The bearer token is not the signing secret and it
// is not the coordinator key. A caller that holds the token can request the
// two allowed signatures. It cannot sign while the process is dead and the
// key file is absent. Loopback on this kernel is a shared host trust boundary.

import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { chmodSync, closeSync, existsSync, mkdirSync, openSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { ed25519 } from '@noble/curves/ed25519';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';
import type { ExternalSigner } from './board.ts';
import { serviceChildEnv } from './child-env.ts';

interface SignerProc {
  pid: number;
  port: number;
  signerPubHex: string;
  token: string;
  child: ChildProcess | null;
  remote?: boolean;
  electionId?: string;
}

const signers = new Map<string, SignerProc>();

const FETCH = `
const url = process.argv[1];
const token = process.argv[2] ?? '';
const messageHex = process.argv[3] ?? '';
const init = messageHex === ''
  ? { method: 'GET' }
  : {
      method: 'POST',
      headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' },
      body: JSON.stringify({ messageHex }),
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

function signerDirOf(electionDir: string): string {
  return path.join(electionKey(electionDir), 'signer');
}

/** An unreaped child stays visible to kill(pid, 0). /proc state Z means it has exited. */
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

const POST = `
const url = process.argv[1];
const token = process.argv[2] ?? '';
const body = process.argv[3] ?? '';
const res = await fetch(url, {
  method: 'POST',
  headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' },
  body,
});
const text = await res.text();
if (!res.ok) {
  process.stderr.write(text);
  process.exit(2);
}
process.stdout.write(text);
`;

function httpPost(url: string, token: string, body: string): Record<string, unknown> {
  const run = spawnSync(process.execPath, ['--input-type=module', '-e', POST, url, token, body], { encoding: 'utf8', timeout: 20000 });
  if (run.error) throw new Error(`board signer request failed: ${run.error.message}`);
  if (run.status !== 0) throw new Error(`board signer request failed: ${(run.stderr || run.stdout || String(run.status)).trim()}`);
  return JSON.parse(run.stdout) as Record<string, unknown>;
}

function cmdlineHas(pid: number, marker: string): boolean {
  if (!existsSync('/proc')) return true;
  try {
    return readFileSync(`/proc/${pid}/cmdline`).includes(marker);
  } catch {
    return false;
  }
}

function httpJson(url: string, token = '', messageHex?: string): Record<string, unknown> {
  const args = ['--input-type=module', '-e', FETCH, url, token];
  if (messageHex !== undefined) args.push(messageHex);
  const run = spawnSync(process.execPath, args, { encoding: 'utf8', timeout: 10000 });
  if (run.error) throw new Error(`board signer request failed: ${run.error.message}`);
  if (run.status !== 0) throw new Error(`board signer request failed: ${(run.stderr || run.stdout || String(run.status)).trim()}`);
  return JSON.parse(run.stdout) as Record<string, unknown>;
}

function ensureToken(electionDir: string, signerDir: string): string {
  const primary = path.join(signerDir, 'auth.token');
  const copy = path.join(electionDir, 'signer-auth.token');
  let token: string;
  if (existsSync(primary)) token = readFileSync(primary, 'utf8').trim();
  else {
    token = randomBytes(32).toString('hex');
    writeFileSync(primary, `${token}\n`, { mode: 0o600 });
    chmodSync(primary, 0o600);
  }
  if (!/^[0-9a-f]{64}$/.test(token)) throw new Error('board signer auth token is malformed');
  if (!existsSync(copy)) {
    writeFileSync(copy, `${token}\n`, { mode: 0o600 });
    chmodSync(copy, 0o600);
  } else if (readFileSync(copy, 'utf8').trim() !== token) {
    throw new Error('board signer auth token does not match');
  }
  return token;
}

function healthOf(port: number): { signerPubHex: string } {
  const health = httpJson(`http://127.0.0.1:${port}/health`);
  if (health.ok !== true || health.role !== 'board-signer' || health.holdsCoordinatorKey !== false || health.holdsTrusteeShare !== false) {
    throw new Error('board signer health refused');
  }
  const signerPubHex = health.signerPubHex;
  if (typeof signerPubHex !== 'string' || !/^[0-9a-f]{64}$/.test(signerPubHex)) throw new Error('board signer health had no public key');
  return { signerPubHex };
}

function tryAdopt(electionDir: string): SignerProc | null {
  const signerDir = signerDirOf(electionDir);
  const pid = readNumber(path.join(signerDir, 'pid'));
  if (!pid || dead(pid)) return null;
  const port = readNumber(path.join(signerDir, 'ready'));
  if (!port) return null;
  const health = healthOf(port);
  const token = readFileSync(path.join(signerDir, 'auth.token'), 'utf8').trim();
  if (!/^[0-9a-f]{64}$/.test(token)) throw new Error('board signer auth token is malformed');
  return { pid, port, signerPubHex: health.signerPubHex, token, child: null };
}

function spawnSigner(electionDir: string): SignerProc {
  const key = electionKey(electionDir);
  const signerDir = signerDirOf(key);
  mkdirSync(signerDir, { recursive: true });
  const token = ensureToken(key, signerDir);
  rmSync(path.join(signerDir, 'ready'), { force: true });
  const tsx = path.join(import.meta.dirname, '../node_modules/.bin/tsx');
  const main = path.join(import.meta.dirname, 'signer-main.ts');
  const errFd = openSync(path.join(signerDir, 'stderr.log'), 'a', 0o600);
  const child = spawn(tsx, [main, '--dir', signerDir, '--port', '0'], {
    cwd: signerDir,
    env: serviceChildEnv(),
    stdio: ['ignore', 'ignore', errFd],
  });
  closeSync(errFd);
  if (!child.pid) throw new Error('board signer did not start');
  const pid = child.pid;
  writeFileSync(path.join(signerDir, 'pid'), `${pid}\n`, { mode: 0o600 });
  chmodSync(path.join(signerDir, 'pid'), 0o600);
  try {
    const ready = waitUntil(() => existsSync(path.join(signerDir, 'ready')) || dead(pid), 20000);
    if (!ready || dead(pid) || !existsSync(path.join(signerDir, 'ready'))) {
      const logged = existsSync(path.join(signerDir, 'stderr.log')) ? readFileSync(path.join(signerDir, 'stderr.log'), 'utf8') : '';
      throw new Error(`board signer exited before it was ready\n${logged.trim()}`);
    }
    const port = readNumber(path.join(signerDir, 'ready'));
    if (!port) throw new Error('board signer ready file was empty');
    const health = healthOf(port);
    const proc: SignerProc = { pid, port, signerPubHex: health.signerPubHex, token, child };
    signers.set(key, proc);
    return proc;
  } catch (err) {
    if (!dead(pid)) {
      try { process.kill(pid, 'SIGKILL'); } catch { /* already gone */ }
    }
    signers.delete(key);
    throw err;
  }
}

function openRemote(electionDir: string): SignerProc {
  const key = electionKey(electionDir);
  const cached = signers.get(key);
  if (cached?.remote) return cached;
  const electionId = path.basename(key);
  if (!/^[a-f0-9]{16}$/.test(electionId)) throw new Error('bad election id');
  const base = process.env.VVP_SIGNER_URL!.replace(/\/$/, '');
  const serviceToken = process.env.VVP_SIGNER_SERVICE_TOKEN ?? '';
  if (!/^[0-9a-f]{64}$/.test(serviceToken)) throw new Error('signer service credential is malformed');
  const opened = httpPost(`${base}/open`, serviceToken, JSON.stringify({ electionId }));
  const signerPubHex = opened.signerPubHex;
  const token = opened.token;
  if (typeof signerPubHex !== 'string' || !/^[0-9a-f]{64}$/.test(signerPubHex)) throw new Error('signer service returned no public key');
  if (typeof token !== 'string' || !/^[0-9a-f]{64}$/.test(token)) throw new Error('signer service returned no credential');
  const copy = path.join(key, 'signer-auth.token');
  if (!existsSync(copy)) {
    writeFileSync(copy, `${token}\n`, { mode: 0o600 });
    chmodSync(copy, 0o600);
  } else if (readFileSync(copy, 'utf8').trim() !== token) {
    throw new Error('board signer auth token does not match');
  }
  const proc: SignerProc = { pid: -1, port: 0, signerPubHex, token, child: null, remote: true, electionId };
  signers.set(key, proc);
  return proc;
}

function current(electionDir: string): SignerProc {
  if (process.env.VVP_SIGNER_URL && process.env.VVP_SIGNER_SERVICE_TOKEN) return openRemote(electionDir);
  const key = electionKey(electionDir);
  const cached = signers.get(key);
  if (cached && !dead(cached.pid)) return cached;
  if (cached) signers.delete(key);
  const adopted = tryAdopt(key);
  if (adopted) {
    signers.set(key, adopted);
    return adopted;
  }
  return spawnSigner(key);
}

function requestSignature(proc: SignerProc, message: Uint8Array): Uint8Array {
  const body = proc.remote
    ? httpPost(`${process.env.VVP_SIGNER_URL!.replace(/\/$/, '')}/sign`, proc.token, JSON.stringify({ electionId: proc.electionId, messageHex: bytesToHex(message) }))
    : httpJson(`http://127.0.0.1:${proc.port}/sign`, proc.token, bytesToHex(message));
  const sigHex = body.sigHex;
  if (typeof sigHex !== 'string' || !/^[0-9a-f]{128}$/.test(sigHex)) throw new Error('board signer returned a bad signature');
  const sig = hexToBytes(sigHex);
  if (!ed25519.verify(sig, message, hexToBytes(proc.signerPubHex))) {
    throw new Error('board signer returned a signature that does not verify');
  }
  return sig;
}

export function ensureSigner(electionDir: string): ExternalSigner {
  const proc = current(electionDir);
  const signerPubHex = proc.signerPubHex;
  return {
    signerPubHex,
    sign(message: Uint8Array): Uint8Array {
      const used = current(electionDir);
      if (used.signerPubHex !== signerPubHex) throw new Error('board signer public key changed');
      return requestSignature(used, message);
    },
  };
}

export function signerPid(electionDir: string): number | null {
  const row = signers.get(electionKey(electionDir));
  if (row?.remote) return null;
  if (row && !dead(row.pid)) return row.pid;
  const pid = readNumber(path.join(signerDirOf(electionDir), 'pid'));
  if (!pid || dead(pid)) return null;
  return pid;
}

export function signerPort(electionDir: string): number | null {
  const row = signers.get(electionKey(electionDir));
  if (row && !dead(row.pid)) return row.port;
  const pid = readNumber(path.join(signerDirOf(electionDir), 'pid'));
  const port = readNumber(path.join(signerDirOf(electionDir), 'ready'));
  if (!pid || !port || dead(pid)) return null;
  return port;
}

export function stopSigner(electionDir: string): void {
  const key = electionKey(electionDir);
  const row = signers.get(key);
  signers.delete(key);
  if (row?.remote) return;
  const signerDir = path.join(key, 'signer');
  const pid = row?.pid ?? readNumber(path.join(signerDir, 'pid'));
  if (!pid || !cmdlineHas(pid, 'signer-main')) return;
  rmSync(path.join(signerDir, 'ready'), { force: true });
  rmSync(path.join(signerDir, 'pid'), { force: true });
  if (dead(pid)) return;
  try { process.kill(pid, 'SIGTERM'); } catch { return; }
  if (!waitUntil(() => dead(pid), 2000)) {
    try { process.kill(pid, 'SIGKILL'); } catch { /* already gone */ }
    waitUntil(() => dead(pid), 1000);
  }
}

/** Stop signers whose election directory is this data directory or inside it. */
export function stopSignersUnder(dataDir: string): void {
  const root = path.resolve(dataDir);
  const prefix = root.endsWith(path.sep) ? root : root + path.sep;
  for (const dir of [...signers.keys()]) {
    if (dir === root || dir.startsWith(prefix)) stopSigner(dir);
  }
  if (!existsSync(root)) return;
  for (const name of readdirSync(root)) {
    const electionDir = path.join(root, name);
    if (existsSync(path.join(electionDir, 'signer', 'signer.key'))) stopSigner(electionDir);
  }
}
