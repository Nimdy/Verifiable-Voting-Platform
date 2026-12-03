// Election host. Casting accepts only a signed ciphertext ballot. It does not
// take a plaintext choice. Trustee shares stay in separate trustee processes.
// New elections keep the board signing secret in a signer process and the
// roster in a registrar process. Ballot acceptance for a new election runs in
// a casting process. That process is the one that asks the board signer to
// sign.
//
// The orchestrator role still holds the coordinator key, the registrar bearer,
// and the casting bearer. The public, registrar, cast, and coordinator roles
// each refuse the others' actions. A coordinator launch does not read those
// bearers. On one machine these processes share a kernel and a user account.
// That is a shared host, not an independent trust boundary.

import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, renameSync, writeFileSync } from 'node:fs';
import { createHash, randomBytes } from 'node:crypto';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { z } from 'zod';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils';
import { ed25519 } from '@noble/curves/ed25519';
import {
  pointFromHex, pointToHex, scalarFromDecimal, ZERO, type Point,
} from '../../../reference/src/group.ts';
import {
  addCiphertexts, discreteLog, type Ciphertext,
} from '../../../reference/src/elgamal.ts';
import { verifyBit, verifySumEqual, type BitProof, type SumProof } from '../../../reference/src/proofs.ts';
import { combineShares } from '../../../reference/src/threshold.ts';
import {
  adoptRunningTrustees, collectDecryptionShares, ensureLive, establishTrustees, loadCoordinator, readPublicTrustees,
  retireIndex, stopLive, trusteeHealth, type LiveTrustee,
} from './remote-trustees.ts';
import { verifySig, sign, type Signature, type Credential } from '../../../reference/src/credentials.ts';
import { boardBytes, electionContext, signingBytes } from '../../../reference/src/codec.ts';
import { BulletinBoard } from '../../../reference/src/bulletin.ts';
import { verifyTranscript, type Transcript } from '../../../reference/src/verify.ts';
import { leafContests, validateSpec, verifyStructured, type ElectionResult, type ElectionSpec } from '../../../reference/src/structured.ts';
import { bravoBallotPolling, makeManifest, representativeSample, toArloManifestCsv } from '../../../reference/src/rla.ts';
import { rankedTranscriptFromJSON, rankedTranscriptToJSON, transcriptFromJSON, transcriptToJSON } from '../../../reference/src/transcript-json.ts';
import {
  bordaBallotTotals, rankedBoardBytes, rankedSigningBytes, verifyRankedTranscript, verifyRankingValid,
  type RankedBallot, type RankedTranscript,
} from '../../../reference/src/ranked.ts';
import type { BallotEntry, Selection } from '../../../reference/src/election.ts';
import { DurableBoard, conflictingHistory, inclusionProof, verifyInclusion, type BoardStore, type ExternalSigner, type ProofStep, type SignedRoot } from './board.ts';
import { ensureSigner, stopSigner, stopSignersUnder } from './remote-signer.ts';
import { boardSchema, openRemoteBoard, postgresBoardConfigured, stopBoard } from './remote-board.ts';
import { castingCast, castingSignRoot, ensureCasting, launchCasting, stopCasting, stopCastingsUnder } from './remote-casting.ts';
import { ensureRegistrar, launchRegistrar, registrarClaim, registrarEnroll, registrarFreeze, stopRegistrar, stopRegistrarsUnder, type FrozenRoll } from './remote-registrar.ts';
import { verifyRoll, type RollVoter } from './roll-signature.ts';
import { writeLocalAnchor } from './local-anchor.ts';
import { assertTransition, nextPhase, type Phase } from './lifecycle.ts';

const ContestNode = z.object({
  id: z.string().regex(/^[a-z0-9][a-z0-9-]{0,40}$/),
  title: z.string().min(1).max(200),
  tags: z.array(z.string().min(1).max(40)).max(12).default([]),
  parent: z.string().regex(/^[a-z0-9][a-z0-9-]{0,40}$/).optional(),
  candidates: z.array(z.string().min(1).max(80)).min(2).max(12).optional(),
  selectionLimit: z.number().int().min(1).max(6).optional(),
});

const Spec = z.object({
  title: z.string().min(1).max(200),
  contests: z.array(ContestNode).min(1).max(24),
});

export const Manifest = z.object({
  contest: z.string().min(1).max(200),
  candidates: z.array(z.string().min(1).max(80)).min(2).max(12).optional(),
  trustees: z.number().int().min(1).max(9),
  threshold: z.number().int().min(1),
  profile: z.enum(['society', 'governance', 'polling-place']),
  /** `borda` is a secret strict ranking. Instant-runoff is not a host method. */
  method: z.enum(['plurality', 'borda']).default('plurality'),
  selectionLimit: z.number().int().min(1).max(6).default(1),
  trusteeUrls: z.array(z.string().url()).optional(),
  coordinatorSecretHex: z.string().regex(/^[0-9a-f]{64}$/).optional(),
  spec: Spec.optional(),
}).refine((m) => m.contest.trim().length > 0 && m.contest === m.contest.trim(), { message: 'contest name cannot be blank' })
  .refine((m) => m.threshold <= m.trustees, { message: 'threshold cannot exceed trustees' })
  .refine((m) => m.spec !== undefined || (m.candidates !== undefined && m.candidates.length >= 2), {
    message: 'a single contest needs at least two candidates',
  })
  .refine((m) => m.spec !== undefined || m.method === 'borda' || (m.candidates !== undefined && m.selectionLimit < m.candidates.length), {
    message: 'selection limit must be smaller than the candidate count',
  })
  .refine((m) => m.method !== 'borda' || (m.spec === undefined && m.profile !== 'governance'), {
    message: 'a Borda election is one secret contest',
  })
  .refine((m) => (m.trusteeUrls === undefined) === (m.coordinatorSecretHex === undefined), {
    message: 'external trustees require the coordinator secret, and a spawned ceremony must not be given one',
  })
  .refine((m) => m.trusteeUrls === undefined || m.trusteeUrls.length === m.trustees, {
    message: 'trustee URL count must match the trustee count',
  });

export type ManifestIn = z.input<typeof Manifest>;

const WireProof = z.object({
  T0g: z.string(), T0h: z.string(), T1g: z.string(), T1h: z.string(),
  c0: z.string(), c1: z.string(), s0: z.string(), s1: z.string(),
});
const WireSum = z.object({ Tg: z.string(), Th: z.string(), c: z.string(), s: z.string() });
export const CastBody = z.object({
  credentialPub: z.string(),
  enc: z.array(z.object({ a: z.string(), b: z.string() })).min(2),
  bitProofs: z.array(WireProof),
  sumProof: WireSum,
  sigR: z.string(),
  sigS: z.string(),
  contestId: z.string().regex(/^[a-z0-9][a-z0-9-]{0,40}$/).optional(),
});
export type CastBodyIn = z.infer<typeof CastBody>;

export const RankedCastBody = z.object({
  method: z.literal('borda'),
  credentialPub: z.string(),
  matrix: z.array(z.array(z.object({ a: z.string(), b: z.string() })).min(2).max(12)).min(2).max(12),
  bitProofs: z.array(z.array(WireProof).min(2).max(12)).min(2).max(12),
  rowSums: z.array(WireSum).min(2).max(12),
  colSums: z.array(WireSum).min(2).max(12),
  sigR: z.string(),
  sigS: z.string(),
});
export type RankedCastBodyIn = z.infer<typeof RankedCastBody>;

interface StoredBallot {
  credentialPub: string;
  enc: { a: string; b: string }[];
  bitProofs: z.infer<typeof WireProof>[];
  sumProof: z.infer<typeof WireSum>;
  sigR: string;
  sigS: string;
}

interface StoredRanked {
  method: 'borda';
  credentialPub: string;
  matrix: { a: string; b: string }[][];
  bitProofs: z.infer<typeof WireProof>[][];
  rowSums: z.infer<typeof WireSum>[];
  colSums: z.infer<typeof WireSum>[];
  sigR: string;
  sigS: string;
}

export interface PublicElection {
  id: string;
  contest: string;
  candidates: string[];
  profile: 'society' | 'governance' | 'polling-place';
  method: 'plurality' | 'borda';
  selectionLimit: number;
  trustees: number;
  threshold: number;
  phase: Phase;
  nextPhase: Phase | null;
  boardRoot: string | null;
  frozen: boolean;
  numBallots: number;
  publicKey: string;
  softwareIndependent: false;
  disclaimer: string;
  /** Present only when the election is a tree of leaf contests. Each leaf has its own board. */
  leaves?: PublicLeaf[];
}

export interface PublicLeaf {
  id: string;
  title: string;
  candidates: string[];
  selectionLimit: number;
  numBallots: number;
  boardRoot: string | null;
}

const DISCLAIMER = 'Digital-only voting does not achieve software independence. This host is not for binding government elections. A polling-place profile still needs voter-verified paper and an external risk-limiting audit.';

function sha256hex(s: string): string {
  return createHash('sha256').update(s).digest('hex');
}

/** Bind published leaf roots in leaf order. Each leaf root is its own Merkle tree. */
function bundleRoot(roots: string[]): string {
  return bytesToHex(sha256(utf8ToBytes(JSON.stringify(roots))));
}

function assertStructured(spec: ElectionSpec, profile: string): void {
  if (profile === 'governance') throw new Error('a structured election is not a public governance ballot');
  validateSpec(spec);
  for (const leaf of leafContests(spec)) {
    const limit = leaf.selectionLimit ?? 1;
    if (!leaf.candidates || limit >= leaf.candidates.length) {
      throw new Error(`selection limit must be smaller than the candidate count on ${leaf.id}`);
    }
  }
}

interface PackedStructured {
  kind: 'structured-v1';
  spec: ElectionSpec;
  results: { id: string; title: string; tags: string[]; candidates: string[]; transcriptJson: string }[];
}

function packStructured(result: ElectionResult): string {
  const packed: PackedStructured = {
    kind: 'structured-v1',
    spec: result.spec,
    results: result.results.map((row) => ({
      id: row.id,
      title: row.title,
      tags: row.tags,
      candidates: row.candidates,
      transcriptJson: transcriptToJSON(row.transcript),
    })),
  };
  return JSON.stringify(packed);
}

function unpackStructured(raw: string): ElectionResult {
  const parsed = JSON.parse(raw) as PackedStructured;
  return {
    spec: parsed.spec,
    results: parsed.results.map((row) => ({
      id: row.id,
      title: row.title,
      tags: row.tags,
      candidates: row.candidates,
      transcript: transcriptFromJSON(row.transcriptJson),
    })),
  };
}

function pt(hex: string): Point {
  return pointFromHex(hex);
}

function bitFromWire(w: z.infer<typeof WireProof>): BitProof {
  return {
    T0g: pt(w.T0g), T0h: pt(w.T0h), T1g: pt(w.T1g), T1h: pt(w.T1h),
    c0: scalarFromDecimal(w.c0), c1: scalarFromDecimal(w.c1),
    s0: scalarFromDecimal(w.s0), s1: scalarFromDecimal(w.s1),
  };
}

function sumFromWire(w: z.infer<typeof WireSum>): SumProof {
  return { Tg: pt(w.Tg), Th: pt(w.Th), c: scalarFromDecimal(w.c), s: scalarFromDecimal(w.s) };
}

function wirePoint(w: { a: string; b: string }): Ciphertext {
  return { a: pt(w.a), b: pt(w.b) };
}

function rankedFromStored(b: StoredRanked): { pub: Point; ballot: RankedBallot; sig: Signature } {
  return {
    pub: pt(b.credentialPub),
    ballot: {
      matrix: b.matrix.map((row) => row.map(wirePoint)),
      bitProofs: b.bitProofs.map((row) => row.map(bitFromWire)),
      rowSums: b.rowSums.map(sumFromWire),
      colSums: b.colSums.map(sumFromWire),
    },
    sig: { R: pt(b.sigR), s: scalarFromDecimal(b.sigS) },
  };
}

function selectionFrom(b: StoredBallot): { pub: Point; sel: Selection; sig: Signature } {
  const sel: Selection = {
    enc: b.enc.map((c) => ({ a: pt(c.a), b: pt(c.b) })),
    bitProofs: b.bitProofs.map(bitFromWire),
    sumProof: sumFromWire(b.sumProof),
  };
  return { pub: pt(b.credentialPub), sel, sig: { R: pt(b.sigR), s: scalarFromDecimal(b.sigS) } };
}

export function ballotIdOf(enc: { a: Point; b: Point }[]): string {
  const parts = enc.flatMap((c) => [c.a.toRawBytes(), c.b.toRawBytes()]);
  return bytesToHex(sha256(concatBytes(...parts)));
}

export type HostRole = 'orchestrator' | 'casting' | 'public' | 'registrar' | 'coordinator' | 'cast';
export type HostAction = 'create' | 'enroll' | 'cast' | 'coordinate' | 'read';

const ROLE_ACTIONS: Record<HostRole, readonly HostAction[]> = {
  orchestrator: ['create', 'enroll', 'cast', 'coordinate', 'read'],
  casting: ['cast', 'read'],
  public: ['read'],
  registrar: ['enroll', 'read'],
  coordinator: ['create', 'coordinate', 'read'],
  cast: ['cast', 'read'],
};

async function requestPrepare(url: string, token: string, electionId: string): Promise<{ signerPubHex?: string; registrarPubHex?: string }> {
  if (!/^[0-9a-f]{64}$/.test(token)) throw new Error('prepare credential is malformed');
  const response = await fetch(`${url.replace(/\/$/, '')}/api/internal/prepare`, {
    method: 'POST',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: JSON.stringify({ electionId }),
  });
  const text = await response.text();
  if (!response.ok) throw new Error(`prepare failed: ${response.status} ${text}`);
  return JSON.parse(text) as { signerPubHex?: string; registrarPubHex?: string };
}

export class ElectionHost {
  private readonly sessions = new Map<string, LiveTrustee[]>();
  readonly role: HostRole;

  constructor(readonly dataDir: string, role: HostRole = 'orchestrator') {
    this.role = role;
    mkdirSync(dataDir, { recursive: true });
  }

  allows(action: HostAction): boolean {
    return ROLE_ACTIONS[this.role].includes(action);
  }

  private require(action: HostAction): void {
    if (!this.allows(action)) throw new Error(`this process cannot ${action}`);
  }

  private dir(id: string): string {
    if (!/^[a-f0-9]{16}$/.test(id)) throw new Error('bad election id');
    return path.join(this.dataDir, id);
  }

  async create(input: ManifestIn): Promise<PublicElection> {
    this.require('create');
    const m = Manifest.parse(input);
    if (m.spec) assertStructured(m.spec, m.profile);
    const id = randomBytes(8).toString('hex');
    const dir = path.join(this.dataDir, id);
    mkdirSync(dir, { recursive: true });
    if (process.env.VVP_SHARED_VOLUME === '1') chmodSync(dir, 0o2770);
    const remotePrepare = Boolean(process.env.VVP_CAST_PREPARE_URL && process.env.VVP_REGISTRAR_PREPARE_URL);
    const session = m.trusteeUrls
      ? await adoptRunningTrustees(dir, m.trusteeUrls, {
        secret: hexToBytes(m.coordinatorSecretHex!),
        pub: ed25519.getPublicKey(hexToBytes(m.coordinatorSecretHex!)),
      }, m.threshold)
      : await establishTrustees(dir, m.trustees, m.threshold);
    this.sessions.set(id, session.live);
    try {
      let signerPubHex: string;
      if (remotePrepare) {
        const castPrep = await requestPrepare(process.env.VVP_CAST_PREPARE_URL!, process.env.VVP_CAST_PREPARE_TOKEN ?? '', id);
        const regPrep = await requestPrepare(process.env.VVP_REGISTRAR_PREPARE_URL!, process.env.VVP_REGISTRAR_PREPARE_TOKEN ?? '', id);
        if (typeof castPrep.signerPubHex !== 'string' || !/^[0-9a-f]{64}$/.test(castPrep.signerPubHex)) {
          throw new Error('remote prepare did not return the signer public key');
        }
        if (typeof regPrep.registrarPubHex !== 'string' || !/^[0-9a-f]{64}$/.test(regPrep.registrarPubHex)) {
          throw new Error('remote prepare did not return the registrar public key');
        }
        signerPubHex = castPrep.signerPubHex;
      } else {
        const started = this.role === 'coordinator' ? launchCasting(dir) : ensureCasting(dir);
        if (this.role === 'coordinator') launchRegistrar(dir);
        else ensureRegistrar(dir);
        signerPubHex = started.signerPubHex;
      }
      const external: ExternalSigner = {
        signerPubHex,
        sign() { throw new Error('this process cannot sign'); },
      };
      const usePg = postgresBoardConfigured(this.dataDir);
      const board = usePg
        ? openRemoteBoard(this.dataDir, boardSchema(id), this.role)
        : new DurableBoard(path.join(dir, 'board.sqlite'), external);
      if (usePg) board.setMeta('signer_pub', signerPubHex);
      board.setMeta('contest', m.contest);
      board.setMeta('candidates', JSON.stringify(m.spec ? [] : m.candidates));
      board.setMeta('profile', m.profile);
      board.setMeta('method', m.spec ? 'plurality' : m.method);
      board.setMeta('selectionLimit', String(m.spec ? 1 : m.selectionLimit));
      if (m.spec) board.setMeta('spec', JSON.stringify(m.spec));
      board.setMeta('trustees', String(m.trustees));
      board.setMeta('threshold', String(m.threshold));
      board.setMeta('phase', 'draft');
      board.setMeta('publicKey', session.record.publicKey);
      board.setMeta('commitments', JSON.stringify(session.record.jointCommitments));
      board.setMeta('roll', '[]');
      board.setMeta('pending', '[]');
      board.setMeta('weights', '{}');
      if (m.spec) {
        const leavesDir = path.join(dir, 'leaves');
        mkdirSync(leavesDir, { recursive: true });
        for (const leaf of leafContests(m.spec)) {
          const leafBoard = usePg
            ? openRemoteBoard(this.dataDir, boardSchema(id, leaf.id), this.role)
            : new DurableBoard(path.join(leavesDir, `${leaf.id}.sqlite`), external);
          if (usePg) leafBoard.setMeta('signer_pub', signerPubHex);
          leafBoard.setMeta('contest', leaf.id);
          leafBoard.setMeta('title', leaf.title);
          leafBoard.setMeta('candidates', JSON.stringify(leaf.candidates));
          leafBoard.setMeta('selectionLimit', String(leaf.selectionLimit ?? 1));
          leafBoard.setMeta('tags', JSON.stringify(leaf.tags));
          leafBoard.close();
        }
      }
      board.close();
    } catch (err) {
      await stopLive(session.live);
      this.sessions.delete(id);
      if (!remotePrepare) {
        stopCasting(dir);
        stopSigner(dir);
        stopRegistrar(dir);
      }
      throw err;
    }
    return this.public(id);
  }

  /** Start this container's per-election helper. The caller receives a public key, not a bearer. */
  prepareElection(electionId: string): { signerPubHex?: string; registrarPubHex?: string } {
    const dir = this.dir(electionId);
    if (!existsSync(dir)) throw new Error('election directory is missing');
    if (this.role === 'cast') return { signerPubHex: launchCasting(dir).signerPubHex };
    if (this.role === 'registrar') return { registrarPubHex: launchRegistrar(dir).registrarPubHex };
    throw new Error('this process cannot prepare');
  }

  /** Stop the trustees this process started. Their sealed shares stay in their directories. */
  async closeTrustees(): Promise<void> {
    const running = [...this.sessions.values()].flat();
    this.sessions.clear();
    await stopLive(running);
    stopCastingsUnder(this.dataDir);
    stopSignersUnder(this.dataDir);
    stopRegistrarsUnder(this.dataDir);
    stopBoard(this.dataDir);
  }

  /** Kill the live trustees for one election without retiring them, so a later tally restarts them. */
  async stopTrustees(id: string): Promise<void> {
    const live = this.sessions.get(id) ?? [];
    await stopLive(live);
    this.sessions.set(id, []);
  }

  /** Start any non-retired trustee whose process is not running. */
  async restoreTrustees(id: string): Promise<{ index: number; finalized: boolean; holdsJointSecret: boolean }[]> {
    const record = readPublicTrustees(this.dir(id));
    const live = await ensureLive(this.dir(id), record, this.sessions.get(id) ?? []);
    this.sessions.set(id, live);
    return trusteeHealth(live);
  }

  /** Disqualify one trustee. A later restore does not start it again. */
  async retireTrustee(id: string, index: number): Promise<void> {
    retireIndex(this.dir(id), index);
    const live = this.sessions.get(id) ?? [];
    const row = live.find((item) => item.index === index);
    if (row) await stopLive([row]);
    this.sessions.set(id, live.filter((item) => item.index !== index));
  }

  private delegatesCasting(id: string): boolean {
    return this.role !== 'casting' && existsSync(path.join(this.dir(id), 'casting', 'auth.token'));
  }

  private signerFor(id: string): ExternalSigner | undefined {
    if (this.role !== 'casting' && this.role !== 'cast') return undefined;
    const dir = this.dir(id);
    if (process.env.VVP_SIGNER_URL) return ensureSigner(dir);
    if (this.role !== 'casting') return undefined;
    if (!existsSync(path.join(dir, 'signer', 'signer.key'))) return undefined;
    return ensureSigner(dir);
  }

  private openBoard(id: string): BoardStore {
    const external = this.signerFor(id);
    if (postgresBoardConfigured(this.dataDir)) return openRemoteBoard(this.dataDir, boardSchema(id), this.role, external);
    const boardPath = path.join(this.dir(id), 'board.sqlite');
    if (!external) this.refuseNewBoard(boardPath);
    return external ? new DurableBoard(boardPath, external) : new DurableBoard(boardPath);
  }

  /** A read-only role must not create a board file, because that would mint a signing secret. */
  private refuseNewBoard(boardPath: string): void {
    if (this.role === 'orchestrator' || this.role === 'casting') return;
    if (!existsSync(boardPath)) throw new Error('board is not ready');
  }

  private storeRoll(board: BoardStore, frozen: FrozenRoll): void {
    if (!verifyRoll(frozen.voters, frozen.pubs, frozen.sigHex, frozen.registrarPubHex)) throw new Error('registrar signature rejected');
    board.setMeta('roll', JSON.stringify(frozen.pubs));
    board.setMeta('rollVoters', JSON.stringify(frozen.voters));
    board.setMeta('rollSig', frozen.sigHex);
    board.setMeta('registrarPub', frozen.registrarPubHex);
  }

  /** The registrar process published this file. It has no pickup token and no bearer. */
  private readPublishedRoll(id: string): FrozenRoll {
    const file = path.join(this.dir(id), 'roll-public.json');
    if (!existsSync(file)) throw new Error('registrar has not published the roll');
    const parsed = JSON.parse(readFileSync(file, 'utf8')) as FrozenRoll;
    if (!Array.isArray(parsed.pubs) || !Array.isArray(parsed.voters) || typeof parsed.sigHex !== 'string' || typeof parsed.registrarPubHex !== 'string') {
      throw new Error('published roll is malformed');
    }
    return parsed;
  }

  private specOf(board: BoardStore): ElectionSpec | null {
    const raw = board.getMeta('spec');
    return raw ? JSON.parse(raw) as ElectionSpec : null;
  }

  private openLeaf(id: string, leafId: string): BoardStore {
    if (!/^[a-z0-9][a-z0-9-]{0,40}$/.test(leafId)) throw new Error('bad contest id');
    const external = this.signerFor(id);
    if (postgresBoardConfigured(this.dataDir)) return openRemoteBoard(this.dataDir, boardSchema(id, leafId), this.role, external);
    const leafPath = path.join(this.dir(id), 'leaves', `${leafId}.sqlite`);
    if (!external) this.refuseNewBoard(leafPath);
    return external ? new DurableBoard(leafPath, external) : new DurableBoard(leafPath);
  }

  private leafView(id: string, spec: ElectionSpec): PublicLeaf[] {
    return leafContests(spec).map((leaf) => {
      const board = this.openLeaf(id, leaf.id);
      try {
        const size = board.size();
        const staged = board.stagedCount();
        const published = board.getMeta('published') === '1';
        return {
          id: leaf.id,
          title: leaf.title,
          candidates: JSON.parse(board.getMeta('candidates')!) as string[],
          selectionLimit: Number(board.getMeta('selectionLimit')),
          numBallots: size > 0 ? size : staged,
          boardRoot: published ? board.root() : null,
        };
      } finally {
        board.close();
      }
    });
  }

  list(): PublicElection[] {
    this.require('read');
    const remote = postgresBoardConfigured(this.dataDir);
    return readdirSync(this.dataDir, { withFileTypes: true })
      .filter((d) => {
        if (!d.isDirectory() || !/^[a-f0-9]{16}$/.test(d.name)) return false;
        if (existsSync(path.join(this.dataDir, d.name, 'board.sqlite'))) return true;
        // Postgres elections have no local board file. The directory name is the id.
        return remote;
      })
      .map((d) => this.public(d.name));
  }

  public(id: string): PublicElection {
    this.require('read');
    const board = this.openBoard(id);
    const phase = board.getMeta('phase') as Phase;
    const size = board.size();
    const staged = board.stagedCount();
    const spec = this.specOf(board);
    const leaves = spec ? this.leafView(id, spec) : undefined;
    const publishedLeaves = leaves?.every((leaf) => leaf.boardRoot) ?? false;
    const out: PublicElection = {
      id,
      contest: board.getMeta('contest')!,
      candidates: JSON.parse(board.getMeta('candidates')!),
      profile: board.getMeta('profile') as PublicElection['profile'],
      method: board.getMeta('method') === 'borda' ? 'borda' : 'plurality',
      selectionLimit: Number(board.getMeta('selectionLimit')),
      trustees: Number(board.getMeta('trustees')),
      threshold: Number(board.getMeta('threshold')),
      phase,
      nextPhase: nextPhase(phase),
      boardRoot: leaves
        ? (publishedLeaves && leaves.length > 0 ? bundleRoot(leaves.map((leaf) => leaf.boardRoot!)) : null)
        : (size ? board.root() : null),
      frozen: board.frozen,
      numBallots: leaves ? leaves.reduce((sum, leaf) => sum + leaf.numBallots, 0) : (size > 0 ? size : staged),
      publicKey: board.getMeta('publicKey')!,
      softwareIndependent: false,
      disclaimer: DISCLAIMER,
      ...(leaves ? { leaves } : {}),
    };
    board.close();
    return out;
  }

  transition(id: string, to: Phase): PublicElection {
    this.require('coordinate');
    const board = this.openBoard(id);
    try {
      const from = board.getMeta('phase') as Phase;
      assertTransition(from, to);
      if (to === 'opening') {
        if (this.role === 'coordinator') {
          const frozen = this.readPublishedRoll(id);
          this.storeRoll(board, frozen);
        } else if (this.usesRegistrarProcess(id)) {
          const frozen = registrarFreeze(this.dir(id));
          this.storeRoll(board, frozen);
        } else {
          const reg = new DatabaseSync(path.join(this.dir(id), 'registrar.sqlite'));
          const rows = reg.prepare('SELECT credential_pub FROM voters').all() as { credential_pub: string | null }[];
          reg.close();
          const pubs = rows.map((r) => r.credential_pub).filter((p): p is string => !!p);
          if (pubs.length < 1) throw new Error('registration is empty');
          board.setMeta('roll', JSON.stringify(pubs));
        }
      }
      if (to === 'closed' && board.getMeta('profile') !== 'governance') {
        const spec = this.specOf(board);
        if (spec) {
          for (const leaf of leafContests(spec)) {
            const leafBoard = this.openLeaf(id, leaf.id);
            try { this.flushPending(leafBoard); } finally { leafBoard.close(); }
          }
        } else {
          this.flushPending(board);
        }
      }
      if (to === 'closed') {
        const root = this.closedRoot(id, board);
        if (root) {
          const anchoredAt = new Date().toISOString();
          board.setMeta('anchoredAt', anchoredAt);
          writeLocalAnchor(this.dir(id), board.getMeta('contest')!, root, anchoredAt);
        }
      }
      if (to === 'published') {
        if (!board.getMeta('tally')) throw new Error('tally before publish');
        board.freeze();
        const spec = this.specOf(board);
        if (spec) {
          for (const leaf of leafContests(spec)) {
            const leafBoard = this.openLeaf(id, leaf.id);
            try { leafBoard.freeze(); } finally { leafBoard.close(); }
          }
        }
      }
      board.setMeta('phase', to);
    } finally {
      board.close();
    }
    return this.public(id);
  }

  /** The root close will show. An empty single board has no public root. */
  private closedRoot(id: string, board: BoardStore): string | null {
    const spec = this.specOf(board);
    if (!spec) return board.size() > 0 ? board.root() : null;
    const roots: string[] = [];
    for (const leaf of leafContests(spec)) {
      const leafBoard = this.openLeaf(id, leaf.id);
      try {
        if (leafBoard.getMeta('published') !== '1') return null;
        roots.push(leafBoard.root());
      } finally {
        leafBoard.close();
      }
    }
    return roots.length > 0 ? bundleRoot(roots) : null;
  }

  /**
   * Publish accepted ballots in credential order. The sort key was fixed at
   * acceptance, so arrival time is not the public position. The credential is
   * already inside the ballot, so the ordering does not add a new identifier.
   */
  private flushPending(board: BoardStore): void {
    if (board.size() > 0) throw new Error('board already has entries');
    if (board.getMeta('published') === '1') return;
    const published = board.publishStaged();
    const items = board.payloads();
    if (items.length !== published) throw new Error('staged publication diverged');
    items.forEach((payload, i) => {
      const hash = bytesToHex(sha256(payload));
      const wire = board.getMeta(`accepted:${hash}`);
      if (!wire) throw new Error('accepted ballot missing from the operator record');
      board.setMeta(`ballot:${i}`, wire);
    });
    board.setMeta('pending', '[]');
    board.setMeta('published', '1');
  }

  /** Registrar accepts a voter-contributed public key. The secret stays with the voter. */
  enroll(id: string, voterIds: string[]): { voterId: string; pickupToken: string }[] {
    this.require('enroll');
    const board = this.openBoard(id);
    if (board.getMeta('phase') !== 'registration') {
      board.close();
      throw new Error('roster is only accepted during registration');
    }
    board.close();
    for (const voterId of voterIds) {
      if (!/^[A-Za-z0-9._:-]{1,64}$/.test(voterId)) throw new Error(`bad voter id ${voterId}`);
    }
    if (this.usesRegistrarProcess(id)) return registrarEnroll(this.dir(id), voterIds);
    const reg = new DatabaseSync(path.join(this.dir(id), 'registrar.sqlite'));
    const out: { voterId: string; pickupToken: string }[] = [];
    const ins = reg.prepare('INSERT INTO voters (voter_id, pickup_hash) VALUES (?, ?)');
    for (const voterId of voterIds) {
      const token = randomBytes(16).toString('hex');
      ins.run(voterId, sha256hex(token));
      out.push({ voterId, pickupToken: token });
    }
    reg.close();
    return out;
  }

  claim(id: string, voterId: string, pickupToken: string, credentialPub: string): { credentialPub: string } {
    this.require('enroll');
    const board = this.openBoard(id);
    const phase = board.getMeta('phase');
    board.close();
    if (phase !== 'registration') throw new Error('credentials are claimed during registration');
    const canonicalPub = pointToHex(pt(credentialPub));
    if (this.usesRegistrarProcess(id)) return registrarClaim(this.dir(id), voterId, pickupToken, canonicalPub);
    const reg = new DatabaseSync(path.join(this.dir(id), 'registrar.sqlite'));
    const row = reg.prepare('SELECT pickup_hash, credential_pub FROM voters WHERE voter_id = ?').get(voterId) as { pickup_hash: string; credential_pub: string | null } | undefined;
    if (!row) { reg.close(); throw new Error('unknown voter'); }
    if (row.credential_pub) { reg.close(); throw new Error('credential already claimed'); }
    if (row.pickup_hash !== sha256hex(pickupToken)) { reg.close(); throw new Error('pickup token rejected'); }
    const dup = reg.prepare('SELECT 1 AS x FROM voters WHERE credential_pub = ?').get(canonicalPub) as { x: number } | undefined;
    if (dup) { reg.close(); throw new Error('credential public key already enrolled'); }
    reg.prepare('UPDATE voters SET credential_pub = ? WHERE voter_id = ?').run(canonicalPub, voterId);
    reg.close();
    return { credentialPub: canonicalPub };
  }

  /** A new election has a registrar key. An older election keeps the roster sqlite in the election directory. */
  private usesRegistrarProcess(id: string): boolean {
    if (existsSync(path.join(this.dir(id), 'registrar', 'registrar.key'))) return true;
    return !existsSync(path.join(this.dir(id), 'registrar.sqlite'));
  }

  private credentialRoll(id: string, board: BoardStore): Set<string> {
    const pubs = JSON.parse(board.getMeta('roll') ?? '[]') as string[];
    if (!this.usesRegistrarProcess(id)) return new Set(pubs);
    const voters = JSON.parse(board.getMeta('rollVoters') ?? '[]') as RollVoter[];
    if (!verifyRoll(voters, pubs, board.getMeta('rollSig') ?? '', board.getMeta('registrarPub') ?? '')) {
      throw new Error('registrar signature rejected');
    }
    return new Set(pubs);
  }

  private legacyVoters(id: string): Map<string, string> {
    const reg = new DatabaseSync(path.join(this.dir(id), 'registrar.sqlite'));
    try {
      const rows = reg.prepare('SELECT voter_id AS voterId, credential_pub AS credentialPub FROM voters').all() as { voterId: string; credentialPub: string | null }[];
      return new Map(rows.filter((row) => row.credentialPub).map((row) => [row.voterId, row.credentialPub!]));
    } finally {
      reg.close();
    }
  }

  /** Ask the registrar to freeze the roll and write the public roll file. No bearer is written. */
  freezeRoll(id: string): FrozenRoll {
    this.require('enroll');
    const board = this.openBoard(id);
    const phase = board.getMeta('phase');
    board.close();
    if (phase !== 'registration') throw new Error('the roll is published from registration');
    const frozen = registrarFreeze(this.dir(id));
    if (!verifyRoll(frozen.voters, frozen.pubs, frozen.sigHex, frozen.registrarPubHex)) throw new Error('registrar signature rejected');
    const dest = path.join(this.dir(id), 'roll-public.json');
    const tmp = `${dest}.tmp`;
    writeFileSync(tmp, `${JSON.stringify({ pubs: frozen.pubs, voters: frozen.voters, sigHex: frozen.sigHex, registrarPubHex: frozen.registrarPubHex })}\n`, { mode: 0o644 });
    renameSync(tmp, dest);
    return frozen;
  }

  roll(id: string): string[] {
    this.require('read');
    const board = this.openBoard(id);
    const roll = JSON.parse(board.getMeta('roll')!) as string[];
    board.close();
    return roll;
  }

  cast(id: string, body: unknown): { ballotId: string; acceptance: { hash: string; sigHex: string; signerPubHex: string } } {
    this.require('cast');
    if (this.delegatesCasting(id)) return castingCast(this.dir(id), body);
    if (body !== null && typeof body === 'object' && (body as { method?: unknown }).method === 'borda') {
      return this.castRanked(id, body);
    }
    const parsed = CastBody.parse(body);
    const board = this.openBoard(id);
    let leaf: BoardStore | null = null;
    try {
      if (board.getMeta('phase') !== 'casting') throw new Error('ballots are accepted only during casting');
      if (board.getMeta('profile') === 'governance') throw new Error('governance profile uses a public signed ballot, not a secret one');
      const spec = this.specOf(board);
      let target = board;
      let contest: string;
      let candidates: string[];
      let limit: number;
      if (spec) {
        if (!parsed.contestId) throw new Error('name the contest');
        const row = leafContests(spec).find((item) => item.id === parsed.contestId);
        if (!row) throw new Error('unknown contest');
        leaf = this.openLeaf(id, row.id);
        target = leaf;
        contest = row.id;
        candidates = JSON.parse(leaf.getMeta('candidates')!) as string[];
        limit = Number(leaf.getMeta('selectionLimit'));
      } else {
        if (parsed.contestId) throw new Error('this election has one contest');
        contest = board.getMeta('contest')!;
        candidates = JSON.parse(board.getMeta('candidates')!) as string[];
        limit = Number(board.getMeta('selectionLimit'));
      }
      if ((board.getMeta('method') ?? 'plurality') === 'borda') throw new Error('this election takes a strict ranking');
      const { pub, sel, sig } = selectionFrom(parsed);
      if (sel.enc.length !== candidates.length) throw new Error('ballot width does not match the candidate list');
      const ballotId = ballotIdOf(sel.enc);
      if (target.isSpoiled(ballotId)) throw new Error('this prepared ballot was challenged and cannot be cast');
      const roll = this.credentialRoll(id, board);
      const pubHex = pointToHex(pub);
      if (!roll.has(pubHex)) throw new Error('credential is not on the frozen roll');
      const pk = pt(board.getMeta('publicKey')!);
      for (let j = 0; j < sel.enc.length; j++) {
        if (!verifyBit(pk, sel.enc[j]!, sel.bitProofs[j]!)) throw new Error('ballot validity proof rejected');
      }
      if (!verifySumEqual(pk, addCiphertexts(sel.enc), sel.sumProof, limit)) throw new Error('selection-limit proof rejected');
      const ctx = electionContext(contest, pk, candidates);
      if (!verifySig(pub, signingBytes(ctx, sel), sig)) throw new Error('ballot signature rejected');
      const payload = boardBytes(ctx, pub, sel, sig);
      const stored: StoredBallot = { ...parsed, credentialPub: pubHex };
      let acceptance: { hash: string; sigHex: string; signerPubHex: string };
      try {
        acceptance = target.accept(pubHex, pubHex, payload);
      } catch (err) {
        if (err instanceof Error && err.message === 'duplicate nullifier') throw new Error('credential already voted');
        throw err;
      }
      target.setMeta(`accepted:${acceptance.hash}`, JSON.stringify(stored));
      return { ballotId, acceptance };
    } finally {
      leaf?.close();
      board.close();
    }
  }

  /** Secret strict ranking. The wire body is a permutation matrix, not the order. */
  private castRanked(id: string, body: unknown): { ballotId: string; acceptance: { hash: string; sigHex: string; signerPubHex: string } } {
    const parsed = RankedCastBody.parse(body);
    const board = this.openBoard(id);
    try {
      if (board.getMeta('phase') !== 'casting') throw new Error('ballots are accepted only during casting');
      if (board.getMeta('method') !== 'borda') throw new Error('this election is not a ranked ballot');
      if (this.specOf(board)) throw new Error('a Borda election is one contest');
      const contest = board.getMeta('contest')!;
      const candidates = JSON.parse(board.getMeta('candidates')!) as string[];
      const ranked = rankedFromStored(parsed);
      const width = ranked.ballot.matrix.length;
      if (width !== candidates.length || ranked.ballot.matrix.some((row) => row.length !== width) || ranked.ballot.bitProofs.length !== width || ranked.ballot.rowSums.length !== width || ranked.ballot.colSums.length !== width) {
        throw new Error('ranking width does not match the candidate list');
      }
      const ballotId = ballotIdOf(ranked.ballot.matrix.flat());
      if (board.isSpoiled(ballotId)) throw new Error('this prepared ballot was challenged and cannot be cast');
      const roll = this.credentialRoll(id, board);
      const pubHex = pointToHex(ranked.pub);
      if (!roll.has(pubHex)) throw new Error('credential is not on the frozen roll');
      const pk = pt(board.getMeta('publicKey')!);
      if (!verifyRankingValid(pk, ranked.ballot)) throw new Error('ranking proof rejected');
      const ctx = electionContext(contest, pk, candidates);
      if (!verifySig(ranked.pub, rankedSigningBytes(ctx, ranked.ballot), ranked.sig)) throw new Error('ballot signature rejected');
      const payload = rankedBoardBytes(ctx, ranked.pub, ranked.ballot, ranked.sig);
      const stored: StoredRanked = { ...parsed, credentialPub: pubHex };
      let acceptance: { hash: string; sigHex: string; signerPubHex: string };
      try {
        acceptance = board.accept(pubHex, pubHex, payload);
      } catch (err) {
        if (err instanceof Error && err.message === 'duplicate nullifier') throw new Error('credential already voted');
        throw err;
      }
      board.setMeta(`accepted:${acceptance.hash}`, JSON.stringify(stored));
      return { ballotId, acceptance };
    } finally {
      board.close();
    }
  }

  spoil(id: string, ballotId: string): void {
    this.require('cast');
    if (!/^[0-9a-f]{64}$/.test(ballotId)) throw new Error('ballot id must be 32-byte hex');
    const board = this.openBoard(id);
    const phase = board.getMeta('phase');
    if (phase !== 'casting' && phase !== 'opening') {
      board.close();
      throw new Error('spoil is only recorded while the election is open');
    }
    const spec = this.specOf(board);
    if (!spec) {
      board.spoil(ballotId);
      board.close();
      return;
    }
    board.close();
    for (const leaf of leafContests(spec)) {
      const leafBoard = this.openLeaf(id, leaf.id);
      try { leafBoard.spoil(ballotId); } finally { leafBoard.close(); }
    }
  }

  private stored(board: BoardStore): StoredBallot[] {
    const n = board.size();
    const out: StoredBallot[] = [];
    for (let i = 0; i < n; i++) {
      const raw = board.getMeta(`ballot:${i}`);
      if (!raw) throw new Error(`missing ballot record ${i}`);
      out.push(JSON.parse(raw) as StoredBallot);
    }
    return out;
  }

  async tally(id: string): Promise<{ results: number[]; ok: boolean; transcriptJson: string; contests?: { id: string; title: string; results: number[] }[] }> {
    this.require('coordinate');
    const board = this.openBoard(id);
    try {
      if (board.getMeta('phase') !== 'tallying' && board.getMeta('phase') !== 'published') {
        throw new Error('tally runs only in the tallying phase');
      }
      if (board.getMeta('profile') === 'governance') throw new Error('governance tally is a public weight sum');
      const existing = board.getMeta('tally');
      if (existing) return JSON.parse(existing) as { results: number[]; ok: boolean; transcriptJson: string; contests?: { id: string; title: string; results: number[] }[] };
      const spec = this.specOf(board);
      const record = readPublicTrustees(this.dir(id));
      const live = await ensureLive(this.dir(id), record, this.sessions.get(id) ?? []);
      this.sessions.set(id, live);
      const trustees = Number(board.getMeta('trustees'));
      const threshold = Number(board.getMeta('threshold'));
      const roll = JSON.parse(board.getMeta('roll')!) as string[];
      if (!spec) {
        const candidates = JSON.parse(board.getMeta('candidates')!) as string[];
        const contest = board.getMeta('contest')!;
        const limit = Number(board.getMeta('selectionLimit'));
        if ((board.getMeta('method') ?? 'plurality') === 'borda') {
          const transcript = await this.tallyRanked(id, board, record, live, contest, candidates, trustees, threshold, roll);
          const verdict = verifyRankedTranscript(transcript);
          if (!verdict.ok) throw new Error(`tally failed verification: ${verdict.checks.filter((c) => !c.ok).map((c) => c.name).join('; ')}`);
          const packed = { results: transcript.results, ok: true, transcriptJson: rankedTranscriptToJSON(transcript) };
          board.setMeta('tally', JSON.stringify(packed));
          board.setMeta('liveRoot', board.root());
          return packed;
        }
        const transcript = await this.tallyOpened(id, board, record, live, contest, candidates, limit, trustees, threshold, roll);
        const verdict = verifyTranscript(transcript);
        if (!verdict.ok) throw new Error(`tally failed verification: ${verdict.checks.filter((c) => !c.ok).map((c) => c.name).join('; ')}`);
        const packed = { results: transcript.results, ok: true, transcriptJson: transcriptToJSON(transcript) };
        board.setMeta('tally', JSON.stringify(packed));
        board.setMeta('liveRoot', board.root());
        return packed;
      }
      const contests: { id: string; title: string; results: number[] }[] = [];
      const results: ElectionResult['results'] = [];
      for (const leaf of leafContests(spec)) {
        const leafBoard = this.openLeaf(id, leaf.id);
        try {
          const candidates = JSON.parse(leafBoard.getMeta('candidates')!) as string[];
          const limit = Number(leafBoard.getMeta('selectionLimit'));
          const transcript = await this.tallyOpened(id, leafBoard, record, live, leaf.id, candidates, limit, trustees, threshold, roll);
          results.push({ id: leaf.id, title: leaf.title, tags: leaf.tags, candidates, transcript });
          contests.push({ id: leaf.id, title: leaf.title, results: transcript.results });
          leafBoard.setMeta('tally', transcriptToJSON(transcript));
        } finally {
          leafBoard.close();
        }
      }
      const bundle: ElectionResult = { spec, results };
      const verdict = verifyStructured(bundle);
      if (!verdict.ok) throw new Error(`structured tally failed verification: ${verdict.checks.filter((c) => !c.ok).map((c) => c.name).join('; ')}`);
      const packed = { results: [] as number[], ok: true, transcriptJson: packStructured(bundle), contests };
      board.setMeta('tally', JSON.stringify(packed));
      return packed;
    } finally {
      board.close();
    }
  }

  /** Decrypt one published board. The joint scalar is not assembled. An empty board decrypts the identity aggregate. */
  private async tallyOpened(
    id: string,
    board: BoardStore,
    record: ReturnType<typeof readPublicTrustees>,
    live: LiveTrustee[],
    contest: string,
    candidates: string[],
    limit: number,
    trustees: number,
    threshold: number,
    rollHex: string[],
  ): Promise<Transcript> {
    const roll = rollHex.map(pt);
    const ballotsIn = this.stored(board);
    const publicKey = pt(record.publicKey);
    const commitments = record.jointCommitments.map(pt);
    const ctx = electionContext(contest, publicKey, candidates);
    const prepared = ballotsIn.map((b) => selectionFrom(b));
    const ballots: BallotEntry[] = prepared.map((e, i) => ({
      voter: `ballot-${i + 1}`,
      credentialPub: e.pub,
      selection: e.sel,
      sig: e.sig,
    }));
    const aggregates = candidates.map((_, j) => addCiphertexts(ballots.map((b) => b.selection.enc[j]!)));
    const decShares = await collectDecryptionShares(live, record, loadCoordinator(this.dir(id)), aggregates, threshold);
    const results = aggregates.map((agg, j) => {
      const combined = combineShares(decShares.map((ds) => ({ index: ds.trusteeIndex, d: ds.shares[j]! })));
      return discreteLog(agg.b.subtract(combined), ballots.length * limit);
    });
    const transcript: Transcript = {
      contest, candidates, numVoters: ballots.length, selectionLimit: limit, eligibleRoll: roll,
      publicKey, commitments, trustees, threshold, ballots, boardRoot: board.root(), aggregates, decShares, results,
    };
    const checkBoard = new BulletinBoard();
    for (const b of ballots) checkBoard.append(boardBytes(ctx, b.credentialPub, b.selection, b.sig));
    if (checkBoard.root() !== board.root()) throw new Error('live board root diverges from the sorted transcript');
    return transcript;
  }

  /** Homomorphic Borda totals. The joint scalar is not assembled. An empty board decrypts the identity. */
  private async tallyRanked(
    id: string,
    board: BoardStore,
    record: ReturnType<typeof readPublicTrustees>,
    live: LiveTrustee[],
    contest: string,
    candidates: string[],
    trustees: number,
    threshold: number,
    rollHex: string[],
  ): Promise<RankedTranscript> {
    const roll = rollHex.map(pt);
    const stored = this.storedRanked(board);
    const publicKey = pt(record.publicKey);
    const commitments = record.jointCommitments.map(pt);
    const ctx = electionContext(contest, publicKey, candidates);
    const opened = stored.map(rankedFromStored);
    const ballots = opened.map((entry, i) => ({
      voter: `ballot-${i + 1}`,
      credentialPub: entry.pub,
      ballot: entry.ballot,
      sig: entry.sig,
    }));
    const perBallot = ballots.map((entry) => bordaBallotTotals(entry.ballot));
    const bordaAggregates = candidates.map((_, index) => perBallot.reduce<Ciphertext>(
      (acc, row) => ({ a: acc.a.add(row[index]!.a), b: acc.b.add(row[index]!.b) }),
      { a: ZERO, b: ZERO },
    ));
    const decShares = await collectDecryptionShares(live, record, loadCoordinator(this.dir(id)), bordaAggregates, threshold);
    const maxBorda = (candidates.length - 1) * ballots.length;
    const results = bordaAggregates.map((agg, index) => {
      const combined = combineShares(decShares.map((ds) => ({ index: ds.trusteeIndex, d: ds.shares[index]! })));
      return discreteLog(agg.b.subtract(combined), maxBorda);
    });
    const transcript: RankedTranscript = {
      contest, candidates, numVoters: ballots.length, eligibleRoll: roll,
      publicKey, commitments, trustees, threshold, ballots, boardRoot: board.root(), bordaAggregates, decShares, results,
    };
    const checkBoard = new BulletinBoard();
    for (const entry of ballots) checkBoard.append(rankedBoardBytes(ctx, entry.credentialPub, entry.ballot, entry.sig));
    if (checkBoard.root() !== board.root()) throw new Error('live board root diverges from the sorted transcript');
    return transcript;
  }

  private storedRanked(board: BoardStore): StoredRanked[] {
    const n = board.size();
    const out: StoredRanked[] = [];
    for (let i = 0; i < n; i++) {
      const raw = board.getMeta(`ballot:${i}`);
      if (!raw) throw new Error(`missing ballot record ${i}`);
      const parsed = JSON.parse(raw) as StoredRanked;
      if (parsed.method !== 'borda') throw new Error(`ballot record ${i} is not a ranking`);
      out.push(parsed);
    }
    return out;
  }

  trusteesPublic(id: string): { index: number; verificationKey: string }[] {
    this.require('read');
    return readPublicTrustees(this.dir(id)).verificationKeys;
  }

  boardView(id: string, contestId?: string): { size: number; root: string; frozen: boolean; entries: { seq: number; payloadHex: string }[]; signed: SignedRoot | null; contestId?: string } {
    this.require('read');
    const parent = this.openBoard(id);
    const spec = this.specOf(parent);
    if (contestId) {
      if (!spec) {
        parent.close();
        throw new Error('this election has one contest');
      }
      if (!leafContests(spec).some((leaf) => leaf.id === contestId)) {
        parent.close();
        throw new Error('unknown contest');
      }
    }
    parent.close();
    const board = contestId ? this.openLeaf(id, contestId) : this.openBoard(id);
    const items = board.payloads();
    const maySign = this.role === 'orchestrator' || this.role === 'casting';
    if (maySign && !board.getMeta('anchoredAt')) board.setMeta('anchoredAt', new Date(0).toISOString());
    const anchoredAt = board.getMeta('anchoredAt') ?? '';
    const frozen = board.frozen;
    const root = board.root();
    const entries = items.map((p, seq) => ({ seq, payloadHex: bytesToHex(p) }));
    if (maySign) {
      const delegate = this.delegatesCasting(id);
      if (delegate) board.close();
      const signed = delegate ? castingSignRoot(this.dir(id), anchoredAt, contestId) : board.signRoot(anchoredAt);
      if (!delegate) board.close();
      return {
        size: items.length,
        root,
        frozen,
        entries,
        signed,
        ...(contestId ? { contestId } : {}),
      };
    }
    const signed = anchoredAt ? readCheckpoint(this.dir(id), contestId, anchoredAt, root, items.length) : null;
    board.close();
    return {
      size: items.length,
      root,
      frozen,
      entries,
      signed,
      ...(contestId ? { contestId } : {}),
    };
  }

  /** Governance profile: the choice is public by design. Not a secret ballot. */
  castGovernanceSigned(id: string, voterId: string, choice: number, credentialPub: string, sigR: string, sigS: string): { root: string } {
    this.require('cast');
    const pub = pt(credentialPub);
    const sig = { R: pt(sigR), s: scalarFromDecimal(sigS) };
    const board = this.openBoard(id);
    try {
      if (board.getMeta('profile') !== 'governance') throw new Error('not a governance election');
      if (board.getMeta('phase') !== 'casting') throw new Error('governance votes are accepted only during casting');
      const candidates = JSON.parse(board.getMeta('candidates')!) as string[];
      if (!Number.isInteger(choice) || choice < 0 || choice >= candidates.length) throw new Error('choice out of range');
      const voters = this.usesRegistrarProcess(id)
        ? new Map((JSON.parse(board.getMeta('rollVoters') ?? '[]') as RollVoter[]).map((row) => [row.voterId, row.credentialPub]))
        : this.legacyVoters(id);
      if (this.usesRegistrarProcess(id)) {
        const pubs = JSON.parse(board.getMeta('roll') ?? '[]') as string[];
        const signed = JSON.parse(board.getMeta('rollVoters') ?? '[]') as RollVoter[];
        if (!verifyRoll(signed, pubs, board.getMeta('rollSig') ?? '', board.getMeta('registrarPub') ?? '')) {
          throw new Error('registrar signature rejected');
        }
      }
      const expected = voters.get(voterId);
      if (!expected || expected !== pointToHex(pub)) throw new Error('voter credential does not match the roll');
      const msg = utf8ToBytes(`vvp-gov-v1|${id}|${board.getMeta('contest')}|${choice}`);
      if (!verifySig(pub, msg, sig)) throw new Error('governance signature rejected');
      const used = board.getMeta('gov-used') ?? '';
      if (used.split(',').includes(pointToHex(pub))) throw new Error('credential already voted');
      const payload = utf8ToBytes(JSON.stringify({ voterId, choice, pub: pointToHex(pub) }));
      const { root } = board.append(payload);
      board.setMeta('gov-used', `${used}${used ? ',' : ''}${pointToHex(pub)}`);
      const prev = JSON.parse(board.getMeta('gov-ballots') ?? '[]') as { choice: number; weight: number }[];
      prev.push({ choice, weight: 1 });
      board.setMeta('gov-ballots', JSON.stringify(prev));
      return { root };
    } finally {
      board.close();
    }
  }

  castGovernance(id: string, voterId: string, choice: number, credential: Credential): { root: string } {
    const contest = this.public(id).contest;
    const msg = utf8ToBytes(`vvp-gov-v1|${id}|${contest}|${choice}`);
    const sig = sign(credential.secret, msg);
    return this.castGovernanceSigned(id, voterId, choice, pointToHex(credential.pub), pointToHex(sig.R), sig.s.toString(10));
  }

  tallyGovernance(id: string): { results: number[]; secretBallot: false } {
    this.require('coordinate');
    const board = this.openBoard(id);
    try {
      if (board.getMeta('profile') !== 'governance') throw new Error('not a governance election');
      if (board.getMeta('phase') !== 'tallying') throw new Error('wrong phase');
      const candidates = JSON.parse(board.getMeta('candidates')!) as string[];
      const ballots = JSON.parse(board.getMeta('gov-ballots') ?? '[]') as { choice: number; weight: number }[];
      const results = candidates.map(() => 0);
      for (const b of ballots) results[b.choice] = (results[b.choice] ?? 0) + b.weight;
      board.setMeta('tally', JSON.stringify({ results, ok: true, transcriptJson: JSON.stringify({ kind: 'governance-public', results }) }));
      return { results, secretBallot: false };
    } finally {
      board.close();
    }
  }

  paperAudit(id: string, paperCounts: number[]): { confirmed: boolean; drawsExamined: number; note: string; arloCsv: string; softwareIndependent: false } {
    this.require('read');
    const board = this.openBoard(id);
    const raw = board.getMeta('tally');
    const contest = board.getMeta('contest')!;
    if (board.getMeta('method') === 'borda') {
      board.close();
      throw new Error('a Borda score is not a ballot-polling comparison');
    }
    if (board.getMeta('spec')) {
      board.close();
      throw new Error('paper comparison for a structured election is not a single tally');
    }
    board.close();
    if (!raw) throw new Error('tally the digital companion before comparing paper');
    const { results } = JSON.parse(raw) as { results: number[] };
    if (paperCounts.length !== results.length) throw new Error('paper counts must match the candidate list');
    const audit = bravoBallotPolling(results, representativeSample(paperCounts), 0.05);
    const csv = toArloManifestCsv(makeManifest(contest, [{ batchId: 'box-1', ballotCount: paperCounts.reduce((a, b) => a + b, 0) }]));
    return { ...audit, arloCsv: csv, softwareIndependent: false };
  }

  verify(id: string): { ok: boolean; checks: { name: string; ok: boolean; detail?: string }[]; results: number[] | null; contests?: { id: string; title: string; results: number[] }[] } {
    this.require('read');
    const board = this.openBoard(id);
    const raw = board.getMeta('tally');
    board.close();
    if (!raw) throw new Error('nothing has been tallied');
    const packed = JSON.parse(raw) as { transcriptJson: string; results: number[] };
    const parsed = JSON.parse(packed.transcriptJson) as { kind?: string };
    if (parsed.kind === 'governance-public') {
      return { ok: true, checks: [{ name: 'Governance profile is a public weight sum, not a secret-ballot transcript', ok: true }], results: packed.results };
    }
    if (parsed.kind === 'ranked') {
      const verdict = verifyRankedTranscript(rankedTranscriptFromJSON(packed.transcriptJson));
      return { ok: verdict.ok, checks: verdict.checks, results: verdict.results };
    }
    if (parsed.kind === 'structured-v1') {
      const bundle = unpackStructured(packed.transcriptJson);
      const verdict = verifyStructured(bundle);
      return {
        ok: verdict.ok,
        checks: verdict.checks,
        results: null,
        contests: bundle.results.map((row) => ({ id: row.id, title: row.title, results: row.transcript.results })),
      };
    }
    const verdict = verifyTranscript(transcriptFromJSON(packed.transcriptJson));
    return { ok: verdict.ok, checks: verdict.checks, results: verdict.results };
  }

  /**
   * Whether a hash the voter already holds was accepted, and whether the
   * public log includes that payload. The payload is returned only after it
   * has been published. Nothing here is the plaintext choice.
   */
  inclusion(id: string, hash: string): {
    hash: string;
    accepted: true;
    published: boolean;
    included: boolean;
    index: number | null;
    root: string | null;
    size: number;
    proof: ProofStep[];
    payloadHex: string | null;
    sigHex: string;
    signerPubHex: string;
    contestId?: string;
    note: string;
  } | null {
    this.require('read');
    if (!/^[0-9a-f]{64}$/.test(hash)) throw new Error('hash must be 64 hex characters');
    const located = this.openAcceptedBoard(id, hash);
    if (!located) return null;
    const { board, contestId, row } = located;
    try {
      const items = board.payloads();
      let index = -1;
      for (let i = 0; i < items.length; i++) {
        if (bytesToHex(sha256(items[i]!)) === hash) {
          index = i;
          break;
        }
      }
      const size = items.length;
      const root = size > 0 ? board.root() : null;
      const base = {
        hash,
        accepted: true as const,
        sigHex: row.sigHex,
        signerPubHex: row.signerPubHex,
        ...(contestId ? { contestId } : {}),
      };
      if (index < 0) {
        return {
          ...base,
          published: false,
          included: false,
          index: null,
          root,
          size,
          proof: [],
          payloadHex: null,
          note: 'A signed acceptance is on file. This hash is not in the public log. Secret ballots are published at close. After close, a still-missing hash is evidence the accepted ballot was omitted.',
        };
      }
      const proof = inclusionProof(items, index);
      const included = root !== null && verifyInclusion(items[index]!, index, proof, root, size);
      return {
        ...base,
        published: true,
        included,
        index,
        root,
        size,
        proof,
        payloadHex: bytesToHex(items[index]!),
        note: included
          ? 'The public log contains this payload, and the inclusion proof matches the board root. The payload is a ciphertext. The acceptance does not reveal the choice.'
          : 'The payload hash is on the public log, but the inclusion proof did not match the root.',
      };
    } finally {
      board.close();
    }
  }

  private openAcceptedBoard(id: string, hash: string): { board: BoardStore; contestId?: string; row: { hash: string; sigHex: string; signerPubHex: string } } | null {
    const parent = this.openBoard(id);
    const spec = this.specOf(parent);
    const parentRow = parent.acceptance(hash);
    if (parentRow && DurableBoard.verifyAcceptance(parentRow.hash, parentRow.sigHex, parentRow.signerPubHex)) {
      return { board: parent, row: parentRow };
    }
    parent.close();
    if (!spec) return null;
    for (const leaf of leafContests(spec)) {
      const leafBoard = this.openLeaf(id, leaf.id);
      const row = leafBoard.acceptance(hash);
      if (row && DurableBoard.verifyAcceptance(row.hash, row.sigHex, row.signerPubHex)) {
        return { board: leafBoard, contestId: leaf.id, row };
      }
      leafBoard.close();
    }
    return null;
  }

  /** Recover the signature for a hash the voter already holds. No plaintext is returned. */
  acceptance(id: string, hash: string): { hash: string; sigHex: string; signerPubHex: string } | null {
    this.require('read');
    const board = this.openBoard(id);
    const spec = this.specOf(board);
    try {
      const row = board.acceptance(hash);
      if (row && DurableBoard.verifyAcceptance(row.hash, row.sigHex, row.signerPubHex)) return row;
    } finally {
      board.close();
    }
    if (!spec) return null;
    for (const leaf of leafContests(spec)) {
      const leafBoard = this.openLeaf(id, leaf.id);
      try {
        const row = leafBoard.acceptance(hash);
        if (row && DurableBoard.verifyAcceptance(row.hash, row.sigHex, row.signerPubHex)) return row;
      } finally {
        leafBoard.close();
      }
    }
    return null;
  }

  /** Sign the checkpoint the board currently holds. The casting process is the caller that can sign. */
  signCheckpoint(id: string, anchoredAt: string, contestId?: string): SignedRoot {
    this.require('cast');
    const board = contestId ? this.openLeaf(id, contestId) : this.openBoard(id);
    try {
      return board.signRoot(anchoredAt);
    } finally {
      board.close();
    }
  }

  /**
   * Ask the casting process to sign the closed board and store that signature.
   * This process reads the casting bearer. It does not read the signing secret.
   */
  signPublished(id: string): { signed: SignedRoot; leaves?: { contestId: string; signed: SignedRoot }[] } {
    this.require('cast');
    const board = this.openBoard(id);
    try {
      const phase = board.getMeta('phase');
      if (phase !== 'closed' && phase !== 'tallying' && phase !== 'published') throw new Error('checkpoint is signed after close');
      const anchoredAt = board.getMeta('anchoredAt');
      if (!anchoredAt) throw new Error('close did not record an anchor time');
      const spec = this.specOf(board);
      if (!spec) {
        const signed = castingSignRoot(this.dir(id), anchoredAt);
        if (!DurableBoard.verifySignedRoot(signed, anchoredAt)) throw new Error('checkpoint signature rejected');
        if (signed.root !== board.root() || signed.seq !== board.size()) throw new Error('checkpoint does not match the board');
        writeCheckpoint(this.dir(id), undefined, signed, anchoredAt);
        return { signed };
      }
      const leaves: { contestId: string; signed: SignedRoot }[] = [];
      for (const leaf of leafContests(spec)) {
        const leafBoard = this.openLeaf(id, leaf.id);
        try {
          const signed = castingSignRoot(this.dir(id), anchoredAt, leaf.id);
          if (!DurableBoard.verifySignedRoot(signed, anchoredAt)) throw new Error('checkpoint signature rejected');
          if (signed.root !== leafBoard.root() || signed.seq !== leafBoard.size()) throw new Error('checkpoint does not match the board');
          writeCheckpoint(this.dir(id), leaf.id, signed, anchoredAt);
          leaves.push({ contestId: leaf.id, signed });
        } finally {
          leafBoard.close();
        }
      }
      if (leaves.length < 1) throw new Error('checkpoint had no contest');
      return { signed: leaves[0]!.signed, leaves };
    } finally {
      board.close();
    }
  }

  /** The tally that was already stored. This does not decrypt and does not read coordinator.key. */
  publishedTranscript(id: string): { results: number[]; ok: boolean; transcriptJson: string; contests?: { id: string; title: string; results: number[] }[] } {
    this.require('read');
    const board = this.openBoard(id);
    try {
      const existing = board.getMeta('tally');
      if (!existing) throw new Error('no published transcript');
      return JSON.parse(existing) as { results: number[]; ok: boolean; transcriptJson: string; contests?: { id: string; title: string; results: number[] }[] };
    } finally {
      board.close();
    }
  }

  signedRootsForTest(id: string, at: string): SignedRoot {
    if (this.delegatesCasting(id)) return castingSignRoot(this.dir(id), at);
    return this.signCheckpoint(id, at);
  }
}

function checkpointPath(electionDir: string, contestId?: string): string {
  return path.join(electionDir, contestId ? `checkpoint-${contestId}.json` : 'checkpoint.json');
}

function writeCheckpoint(electionDir: string, contestId: string | undefined, signed: SignedRoot, anchoredAt: string): void {
  const dest = checkpointPath(electionDir, contestId);
  const tmp = `${dest}.tmp`;
  const body = { ...signed, anchoredAt, ...(contestId ? { contestId } : {}) };
  writeFileSync(tmp, `${JSON.stringify(body)}\n`, { mode: 0o644 });
  renameSync(tmp, dest);
}

function readCheckpoint(electionDir: string, contestId: string | undefined, anchoredAt: string, root: string, size: number): SignedRoot | null {
  const dest = checkpointPath(electionDir, contestId);
  if (!existsSync(dest)) return null;
  let parsed: SignedRoot & { anchoredAt?: string };
  try {
    parsed = JSON.parse(readFileSync(dest, 'utf8')) as SignedRoot & { anchoredAt?: string };
  } catch {
    return null;
  }
  if (parsed.root !== root || parsed.seq !== size || parsed.anchoredAt !== anchoredAt) return null;
  if (typeof parsed.sigHex !== 'string' || typeof parsed.signerPubHex !== 'string') return null;
  const signed: SignedRoot = { seq: parsed.seq, root: parsed.root, sigHex: parsed.sigHex, signerPubHex: parsed.signerPubHex };
  if (!DurableBoard.verifySignedRoot(signed, anchoredAt)) return null;
  return signed;
}

export { conflictingHistory };
