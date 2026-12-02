// Host-side coordinator for the trustee processes in packages/roles.
// This module routes public DKG messages and decryption shares. It does not
// read a share file, and it does not interpolate the joint scalar.

import { spawn, type ChildProcess } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { ed25519 } from '@noble/curves/ed25519';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';
import { pointFromHex, pointToHex, scalarFromDecimal, type Point } from '../../../reference/src/group.ts';
import { verifyDecryption, type DecProof } from '../../../reference/src/proofs.ts';
import { verificationKeyAt } from '../../../reference/src/threshold.ts';
import { boundaryNote, SHARED_HOST_NOTE } from '../../roles/src/config.ts';
import { coordinatorKey, requestDecryption, runRemoteDkg, type CoordinatorKey } from '../../roles/src/remote-dkg.ts';
import { serviceChildEnv } from './child-env.ts';

export interface TrusteeEndpoint {
  index: number;
  /** Relative to the election directory when this host created the process. Empty when it did not. An older record may still hold an absolute path. */
  dir: string;
  /** Stable only for a trustee this host did not start. */
  url: string;
  signPub: string;
}

export interface PublicTrustees {
  qualified: number[];
  retired: number[];
  publicKey: string;
  jointCommitments: string[];
  verificationKeys: { index: number; verificationKey: string }[];
  trustees: TrusteeEndpoint[];
  coordinatorPub: string;
  trustBoundary: 'shared-host' | 'separate-machine';
  trustBoundaryNote: string;
}

export interface LiveTrustee {
  index: number;
  url: string;
  dir: string;
  child: ChildProcess | null;
}

const PUBLIC_NAME = 'trustees-public.json';
const COORD_NAME = 'coordinator.key';

export function publicTrusteesPath(electionDir: string): string {
  return path.join(electionDir, PUBLIC_NAME);
}

export function readPublicTrustees(electionDir: string): PublicTrustees {
  const parsed = JSON.parse(readFileSync(publicTrusteesPath(electionDir), 'utf8')) as PublicTrustees;
  parsed.retired ??= [];
  return parsed;
}

function writePublicTrustees(electionDir: string, record: PublicTrustees): void {
  writeFileSync(publicTrusteesPath(electionDir), `${JSON.stringify(record)}\n`, { mode: 0o644 });
}

function writeCoordinator(electionDir: string, key: CoordinatorKey): void {
  writeFileSync(path.join(electionDir, COORD_NAME), `${bytesToHex(key.secret)}\n`, { mode: 0o600 });
}

let coordinatorKeyReadCount = 0;

/** Times this process read coordinator.key. Creating the key does not count. */
export function coordinatorKeyReads(): number {
  return coordinatorKeyReadCount;
}

export function loadCoordinator(electionDir: string): CoordinatorKey {
  coordinatorKeyReadCount += 1;
  const secret = hexToBytes(readFileSync(path.join(electionDir, COORD_NAME), 'utf8').trim());
  return { secret, pub: ed25519.getPublicKey(secret) };
}

function spawnTrustee(dir: string): Promise<LiveTrustee> {
  const tsx = path.join(import.meta.dirname, '../../roles/node_modules/.bin/tsx');
  const main = path.join(import.meta.dirname, '../../roles/src/trustee-main.ts');
  return new Promise((resolve, reject) => {
    const child = spawn(tsx, [main, '--dir', dir, '--port', '0'], {
      cwd: path.join(import.meta.dirname, '../../roles'),
      env: serviceChildEnv(),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let text = '';
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      child.kill('SIGKILL');
      reject(new Error(`trustee did not listen\n${text}`));
    }, 20000);
    const take = (chunk: Buffer) => {
      text += chunk.toString();
      const line = text.split('\n').find((item) => item.startsWith('vvp-trustee-listening '));
      if (!line || settled) return;
      settled = true;
      clearTimeout(timer);
      const port = Number(line.trim().split(' ').at(-1));
      resolve({ index: 0, url: `http://127.0.0.1:${port}`, dir, child });
    };
    child.stdout!.on('data', take);
    child.stderr!.on('data', take);
    child.on('exit', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new Error(`trustee exited ${code} before listening\n${text}`));
    });
  });
}

export async function establishTrustees(electionDir: string, n: number, k: number): Promise<{ record: PublicTrustees; live: LiveTrustee[] }> {
  const key = coordinatorKey();
  writeCoordinator(electionDir, key);
  const live: LiveTrustee[] = [];
  try {
    for (let index = 1; index <= n; index += 1) {
      const dir = path.join(electionDir, 'trustees', String(index));
      mkdirSync(dir, { recursive: true });
      writeFileSync(path.join(dir, 'node.json'), `${JSON.stringify({
        index,
        n,
        k,
        boundary: 'shared-host',
        coordinatorPubs: [bytesToHex(key.pub)],
      })}\n`);
      const spawned = await spawnTrustee(dir);
      spawned.index = index;
      live.push(spawned);
    }
    const ceremony = await runRemoteDkg(live.map((row) => row.url), k, key, path.join(electionDir, 'dkg-public.json'));
    const commitments = ceremony.jointCommitments.map((hex) => pointFromHex(hex));
    for (const row of ceremony.verificationKeys) {
      const derived = pointToHex(verificationKeyAt(commitments, row.index));
      if (derived !== row.verificationKey) throw new Error('verification key does not match the joint commitments');
    }
    const trustees: TrusteeEndpoint[] = [];
    for (const row of live) {
      const health = await fetch(`${row.url}/health`).then((res) => res.json()) as {
        signPub: string;
        holdsJointSecret: boolean;
        trustBoundary: string;
      };
      if (health.holdsJointSecret !== false) throw new Error('trustee claimed the joint secret');
      if (health.trustBoundary !== 'shared-host') throw new Error('loopback trustees cannot claim a separate-machine boundary');
      trustees.push({ index: row.index, dir: path.relative(electionDir, row.dir), url: '', signPub: health.signPub });
    }
    const record: PublicTrustees = {
      qualified: ceremony.qualified,
      retired: [],
      publicKey: ceremony.publicKey,
      jointCommitments: ceremony.jointCommitments,
      verificationKeys: ceremony.verificationKeys.map((row) => ({ index: row.index, verificationKey: row.verificationKey })),
      trustees,
      coordinatorPub: bytesToHex(key.pub),
      trustBoundary: 'shared-host',
      trustBoundaryNote: SHARED_HOST_NOTE,
    };
    writePublicTrustees(electionDir, record);
    return { record, live };
  } catch (err) {
    for (const row of live) {
      if (row.child.exitCode === null) row.child.kill('SIGTERM');
    }
    throw err;
  }
}

function isUp(row: LiveTrustee): boolean {
  return row.child === null || row.child.exitCode === null;
}

function boundaryFor(urls: string[]): { trustBoundary: PublicTrustees['trustBoundary']; trustBoundaryNote: string } {
  const loopback = urls.every((url) => {
    const host = new URL(url).hostname;
    return host === '127.0.0.1' || host === 'localhost' || host === '::1';
  });
  if (loopback) return { trustBoundary: 'shared-host', trustBoundaryNote: SHARED_HOST_NOTE };
  const remote = urls.every((url) => {
    const host = new URL(url).hostname;
    return host !== '127.0.0.1' && host !== 'localhost' && host !== '::1';
  });
  if (!remote) throw new Error('refusing a mix of loopback and non-loopback trustees');
  return { trustBoundary: 'separate-machine', trustBoundaryNote: boundaryNote('separate-machine') };
}

/** Use trustees someone else already started. This host does not learn their directories. */
export async function adoptRunningTrustees(
  electionDir: string,
  urls: string[],
  coordinator: CoordinatorKey,
  k: number,
): Promise<{ record: PublicTrustees; live: LiveTrustee[] }> {
  writeCoordinator(electionDir, coordinator);
  const ceremony = await runRemoteDkg(urls, k, coordinator, path.join(electionDir, 'dkg-public.json'));
  const commitments = ceremony.jointCommitments.map((hex) => pointFromHex(hex));
  for (const row of ceremony.verificationKeys) {
    const derived = pointToHex(verificationKeyAt(commitments, row.index));
    if (derived !== row.verificationKey) throw new Error('verification key does not match the joint commitments');
  }
  const trustees: TrusteeEndpoint[] = [];
  const live: LiveTrustee[] = [];
  for (const url of urls) {
    const health = await fetch(`${url}/health`).then((res) => res.json()) as {
      index: number;
      signPub: string;
      holdsJointSecret: boolean;
      trustBoundary: string;
    };
    if (health.holdsJointSecret !== false) throw new Error('trustee claimed the joint secret');
    trustees.push({ index: health.index, dir: '', url, signPub: health.signPub });
    live.push({ index: health.index, url, dir: '', child: null });
  }
  const boundary = boundaryFor(urls);
  const record: PublicTrustees = {
    qualified: ceremony.qualified,
    retired: [],
    publicKey: ceremony.publicKey,
    jointCommitments: ceremony.jointCommitments,
    verificationKeys: ceremony.verificationKeys.map((row) => ({ index: row.index, verificationKey: row.verificationKey })),
    trustees,
    coordinatorPub: bytesToHex(coordinator.pub),
    ...boundary,
  };
  writePublicTrustees(electionDir, record);
  return { record, live };
}

export async function ensureLive(electionDir: string, record: PublicTrustees, current: LiveTrustee[]): Promise<LiveTrustee[]> {
  const retired = new Set(record.retired);
  const live = current.filter((row) => isUp(row) && !retired.has(row.index));
  for (const endpoint of record.trustees) {
    if (retired.has(endpoint.index)) continue;
    if (live.some((row) => row.index === endpoint.index)) continue;
    if (!endpoint.dir) {
      if (!endpoint.url) continue;
      try {
        const health = await fetch(`${endpoint.url}/health`);
        if (!health.ok) continue;
      } catch {
        continue;
      }
      live.push({ index: endpoint.index, url: endpoint.url, dir: '', child: null });
      continue;
    }
    const dir = path.isAbsolute(endpoint.dir) ? endpoint.dir : path.resolve(electionDir, endpoint.dir);
    const spawned = await spawnTrustee(dir);
    spawned.index = endpoint.index;
    live.push(spawned);
  }
  return live;
}

export async function trusteeHealth(live: LiveTrustee[]): Promise<{ index: number; finalized: boolean; holdsJointSecret: boolean }[]> {
  const out = [];
  for (const row of live) {
    const body = await fetch(`${row.url}/health`).then((res) => res.json()) as { finalized: boolean; holdsJointSecret: boolean };
    out.push({ index: row.index, finalized: body.finalized === true, holdsJointSecret: body.holdsJointSecret === true });
  }
  return out;
}

export function retireIndex(electionDir: string, index: number): PublicTrustees {
  const record = readPublicTrustees(electionDir);
  if (!record.retired.includes(index)) record.retired.push(index);
  writePublicTrustees(electionDir, record);
  return record;
}

export async function collectDecryptionShares(
  live: LiveTrustee[],
  record: PublicTrustees,
  coordinator: CoordinatorKey,
  aggregates: { a: Point }[],
  k: number,
): Promise<{ trusteeIndex: number; shares: Point[]; proofs: DecProof[] }[]> {
  const commitments = record.jointCommitments.map((hex) => pointFromHex(hex));
  const retired = new Set(record.retired);
  const quorum: { trusteeIndex: number; shares: Point[]; proofs: DecProof[] }[] = [];
  for (const index of record.qualified) {
    if (quorum.length >= k) break;
    if (retired.has(index)) continue;
    const node = live.find((row) => row.index === index && isUp(row));
    const endpoint = record.trustees.find((row) => row.index === index);
    if (!node || !endpoint) continue;
    const vk = verificationKeyAt(commitments, index);
    const shares: Point[] = [];
    const proofs: DecProof[] = [];
    let accepted = true;
    for (const aggregate of aggregates) {
      try {
        const opened = await requestDecryption(node.url, index, pointToHex(aggregate.a), coordinator, endpoint.signPub);
        const proof: DecProof = {
          Tg: pointFromHex(opened.proof.Tg),
          Ta: pointFromHex(opened.proof.Ta),
          c: scalarFromDecimal(opened.proof.c),
          s: scalarFromDecimal(opened.proof.s),
        };
        const d = pointFromHex(opened.d);
        if (!verifyDecryption(aggregate.a, vk, d, proof)) {
          accepted = false;
          break;
        }
        shares.push(d);
        proofs.push(proof);
      } catch {
        accepted = false;
        break;
      }
    }
    if (accepted) quorum.push({ trusteeIndex: index, shares, proofs });
  }
  if (quorum.length < k) throw new Error('fewer than k trustees produced a decryption share');
  return quorum;
}

export function writeTrusteeNode(dir: string, index: number, n: number, k: number, coordinatorPubHex: string): void {
  mkdirSync(dir, { recursive: true });
  writeFileSync(path.join(dir, 'node.json'), `${JSON.stringify({
    index,
    n,
    k,
    boundary: 'shared-host',
    coordinatorPubs: [coordinatorPubHex],
  })}\n`);
}

/** Start a trustee directory this host did not create. Tests and operators use this. */
export async function spawnPreparedTrustee(dir: string): Promise<LiveTrustee> {
  const spawned = await spawnTrustee(dir);
  const health = await fetch(`${spawned.url}/health`).then((res) => res.json()) as { index: number };
  spawned.index = health.index;
  return spawned;
}

export async function stopLive(live: LiveTrustee[]): Promise<void> {
  const owned = live.filter((row) => row.child !== null);
  for (const row of owned) {
    if (row.child!.exitCode === null) row.child!.kill('SIGTERM');
  }
  await new Promise((resolve) => setTimeout(resolve, 300));
  for (const row of owned) {
    if (row.child!.exitCode === null) row.child!.kill('SIGKILL');
  }
}
