// Pedersen DKG (Pedersen 1991) with Feldman VSS, plus the commit-then-reveal
// round from Gennaro, Jarecki, Krawczyk, and Rabin (GJKR). Each trustee
// samples its own polynomial. The joint secret is the sum of the qualified
// dealers' constant terms and is never assembled. This is not a new protocol.
//
// Complaint resolution follows Feldman VSS: the accused dealer opens the
// disputed share. A match that equals the share the recipient already opened
// is a false complaint and the complainant is removed from the qualified set.
// A match that differs is treated as a damaged delivery and the opened value
// is adopted. A mismatch disqualifies the dealer. One revealed evaluation is
// public after a complaint. The polynomial and the other shares are not.
//
// The in-process Feldman helper in the reference is a different construction:
// one process samples the whole polynomial and therefore knows the secret.

import { ed25519 } from '@noble/curves/ed25519';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils';
import { G, N, ZERO, hashToScalar, mod, mul, pointFromHex, pointToHex, randScalar, scalarFromDecimal, type Point } from '../../../reference/src/group.ts';
import { verificationKeyAt } from '../../../reference/src/threshold.ts';
import { proveDecryption, verifyDecryption, type DecProof } from '../../../reference/src/proofs.ts';
import { decryptionShare } from '../../../reference/src/elgamal.ts';
import { boxKeypair, openSeal, sealTo } from './seal.ts';

function evalPoly(coeffs: bigint[], z: bigint): bigint {
  let r = 0n;
  for (let i = coeffs.length - 1; i >= 0; i--) r = mod(r * z + coeffs[i]!, N);
  return r;
}

function commitHash(commitments: Point[]): string {
  const body = commitments.map(pointToHex).join(',');
  return bytesToHex(sha256(utf8ToBytes(`vvp-dkg-commit-v1|${body}`)));
}

export interface SharePok { T: string; s: string }

export function proveShareKnowledge(share: bigint, vk: Point): SharePok {
  const t = randScalar();
  const T = mul(G, t);
  const c = hashToScalar('dkg-pok-v1', [vk, T]);
  return { T: pointToHex(T), s: mod(t + c * share, N).toString(10) };
}

export function verifyShareKnowledge(vk: Point, pok: SharePok): boolean {
  const T = pointFromHex(pok.T);
  const s = scalarFromDecimal(pok.s);
  const c = hashToScalar('dkg-pok-v1', [vk, T]);
  return mul(G, s).equals(T.add(mul(vk, c)));
}

export interface PublicDealer { index: number; commitments: string[] }

export interface Envelope { from: number; to: number; body: string; sig: string }

export interface Defense { from: number; to: number; share: string; sig: string }

function envMessage(from: number, to: number, body: string): Uint8Array {
  return utf8ToBytes(`vvp-dkg-env-v1|${from}|${to}|${body}`);
}

function defenseMessage(from: number, to: number, share: string): Uint8Array {
  return utf8ToBytes(`vvp-dkg-defense-v1|${from}|${to}|${share}`);
}

interface SecretState {
  boxSecret: Uint8Array;
  signSecret: Uint8Array;
  coeffs: bigint[] | null;
  commitments: Point[] | null;
  outgoing: Map<number, bigint>;
  received: Map<number, bigint>;
  seen: Map<number, bigint>;
  ownShare: bigint | null;
  sealCorrupt: boolean;
  defendLie: boolean;
}

const secrets = new WeakMap<Trustee, SecretState>();

function state(trustee: Trustee): SecretState {
  const found = secrets.get(trustee);
  if (!found) throw new Error('trustee secret state is gone');
  return found;
}

export class Trustee {
  readonly index: number;
  readonly n: number;
  readonly k: number;
  readonly boxPub: Uint8Array;
  readonly signPub: Uint8Array;
  commitHex = '';
  readonly complaints: { from: number; against: number }[] = [];
  dealerDisqualified = false;

  constructor(index: number, n: number, k: number, faults: { sealCorrupt?: boolean; defendLie?: boolean } = {}) {
    if (index < 1 || index > n || k < 1 || k > n) throw new Error('bad trustee parameters');
    this.index = index;
    this.n = n;
    this.k = k;
    const box = boxKeypair();
    this.boxPub = box.pub;
    const signSecret = ed25519.utils.randomPrivateKey();
    this.signPub = ed25519.getPublicKey(signSecret);
    secrets.set(this, {
      boxSecret: box.secret,
      signSecret,
      coeffs: null,
      commitments: null,
      outgoing: new Map(),
      received: new Map(),
      seen: new Map(),
      ownShare: null,
      sealCorrupt: faults.sealCorrupt === true,
      defendLie: faults.defendLie === true,
    });
  }

  /** Round 1. Publish only the hash of the Feldman commitments. */
  commit(): string {
    const mine = state(this);
    mine.coeffs = Array.from({ length: this.k }, () => randScalar());
    mine.commitments = mine.coeffs.map((a) => mul(G, a));
    mine.outgoing.clear();
    for (let j = 1; j <= this.n; j++) {
      if (j === this.index) continue;
      mine.outgoing.set(j, evalPoly(mine.coeffs, BigInt(j)));
    }
    this.commitHex = commitHash(mine.commitments);
    return this.commitHex;
  }

  /** Round 2. Refuses to open if the published hash is not the one from round 1. */
  reveal(published: { index: number; hash: string }[]): PublicDealer {
    const mine = state(this);
    if (!mine.commitments || published.length !== this.n) throw new Error('commit round is incomplete');
    const row = published.find((item) => item.index === this.index);
    if (!row || row.hash !== this.commitHex) throw new Error('commit-then-reveal mismatch');
    return { index: this.index, commitments: mine.commitments.map(pointToHex) };
  }

  sealShare(toIndex: number, toBoxPub: Uint8Array): Envelope {
    const mine = state(this);
    const share = mine.outgoing.get(toIndex);
    if (share === undefined) throw new Error('no share for that trustee');
    const sent = mine.sealCorrupt ? mod(share + 1n, N) : share;
    const body = bytesToHex(sealTo(toBoxPub, utf8ToBytes(sent.toString(10))));
    const sig = bytesToHex(ed25519.sign(envMessage(this.index, toIndex, body), mine.signSecret));
    return { from: this.index, to: toIndex, body, sig };
  }

  /**
   * Open shares addressed here. A bad signature is rejected. A Feldman
   * mismatch becomes a complaint and the opened value is remembered so the
   * defense round can tell a lie from a damaged delivery.
   */
  ingest(envelopes: Envelope[], revealed: PublicDealer[], signPubs: Map<number, Uint8Array>): void {
    const mine = state(this);
    for (const env of envelopes) {
      if (env.to !== this.index) continue;
      const pub = signPubs.get(env.from);
      if (!pub || !ed25519.verify(hexToBytes(env.sig), envMessage(env.from, env.to, env.body), pub)) {
        throw new Error('share envelope signature rejected');
      }
      const dealer = revealed.find((row) => row.index === env.from);
      if (!dealer) throw new Error('share from an unrevealed dealer');
      const plain = new TextDecoder().decode(openSeal(mine.boxSecret, hexToBytes(env.body)));
      const share = scalarFromDecimal(plain);
      mine.seen.set(env.from, share);
      const commitments = dealer.commitments.map(pointFromHex);
      const ok = verificationKeyAt(commitments, this.index).equals(mul(G, share));
      if (!ok) this.complaints.push({ from: this.index, against: env.from });
      else mine.received.set(env.from, share);
    }
  }

  /** Broadcast the disputed evaluation. The polynomial stays here. */
  defend(toIndex: number): Defense {
    const mine = state(this);
    const share = mine.outgoing.get(toIndex);
    if (share === undefined) throw new Error('no share to defend');
    const sent = mine.defendLie ? mod(share + 1n, N) : share;
    const decimal = sent.toString(10);
    const sig = bytesToHex(ed25519.sign(defenseMessage(this.index, toIndex, decimal), mine.signSecret));
    return { from: this.index, to: toIndex, share: decimal, sig };
  }

  /**
   * Check a dealer's opening against the revealed commitments. The scalar is
   * not echoed to the caller beyond the boolean result.
   */
  receiveDefense(defense: Defense, dealerSignPub: Uint8Array, dealerCommitments: string[]): { matchesCommitments: boolean; equalsOpened: boolean } {
    if (defense.to !== this.index) throw new Error('defense is for a different trustee');
    const msg = defenseMessage(defense.from, defense.to, defense.share);
    if (!ed25519.verify(hexToBytes(defense.sig), msg, dealerSignPub)) throw new Error('defense signature rejected');
    const share = scalarFromDecimal(defense.share);
    const commitments = dealerCommitments.map(pointFromHex);
    const matches = verificationKeyAt(commitments, this.index).equals(mul(G, share));
    const opened = state(this).seen.get(defense.from);
    if (matches) state(this).received.set(defense.from, share);
    return { matchesCommitments: matches, equalsOpened: opened !== undefined && opened === share };
  }

  /** A recipient who claims a good share was bad. The defense round decides. */
  fileFalseComplaint(against: number): void {
    if (!state(this).received.has(against)) throw new Error('no accepted share to dispute');
    this.complaints.push({ from: this.index, against });
  }

  /**
   * Drop disqualified dealers, sum the remaining shares, erase the polynomial,
   * and publish only a verification key plus a proof of knowledge.
   */
  finalize(qualified: number[], revealed: PublicDealer[]): { index: number; verificationKey: string; pok: SharePok; jointCommitments: string[] } {
    const mine = state(this);
    if (!mine.coeffs || !mine.commitments) throw new Error('dealer has not committed');
    if (qualified.length < this.k) throw new Error('fewer than k qualified dealers');
    if (!qualified.includes(this.index)) {
      this.dealerDisqualified = true;
      this.erase();
      throw new Error('this dealer is disqualified');
    }
    let share = evalPoly(mine.coeffs, BigInt(this.index));
    for (const dealer of qualified) {
      if (dealer === this.index) continue;
      const part = mine.received.get(dealer);
      if (part === undefined) throw new Error(`missing share from dealer ${dealer}`);
      share = mod(share + part, N);
    }
    const joint: Point[] = [];
    for (let level = 0; level < this.k; level++) {
      let acc: Point = ZERO;
      for (const dealer of qualified) {
        const row = revealed.find((item) => item.index === dealer);
        if (!row) throw new Error('qualified dealer did not reveal');
        acc = acc.add(pointFromHex(row.commitments[level]!));
      }
      joint.push(acc);
    }
    const vk = mul(G, share);
    if (!vk.equals(verificationKeyAt(joint, this.index))) throw new Error('combined share does not match the joint commitments');
    mine.ownShare = share;
    mine.coeffs = null;
    mine.commitments = null;
    mine.outgoing.clear();
    mine.received.clear();
    mine.seen.clear();
    return {
      index: this.index,
      verificationKey: pointToHex(vk),
      pok: proveShareKnowledge(share, vk),
      jointCommitments: joint.map(pointToHex),
    };
  }

  holdsPolynomial(): boolean {
    return state(this).coeffs !== null;
  }

  erase(): void {
    const mine = state(this);
    mine.coeffs = null;
    mine.commitments = null;
    mine.outgoing.clear();
    mine.received.clear();
    mine.seen.clear();
    mine.ownShare = null;
  }

  residual(): { polynomial: boolean; outgoing: number; received: number; seen: number; hasShare: boolean } {
    const mine = state(this);
    return {
      polynomial: mine.coeffs !== null,
      outgoing: mine.outgoing.size,
      received: mine.received.size,
      seen: mine.seen.size,
      hasShare: mine.ownShare !== null,
    };
  }

  /** Decryption share only. The scalar share is not in the return value. */
  partialDecrypt(a: Point, vk: Point): { d: Point; proof: DecProof } {
    const share = state(this).ownShare;
    if (share === null) throw new Error('no share');
    const d = decryptionShare(a, share);
    const proof = proveDecryption(a, vk, d, share);
    if (!verifyDecryption(a, vk, d, proof)) throw new Error('local decryption proof failed');
    return { d, proof };
  }

  /** Identity secrets needed to restart this process. Not other trustees' shares. */
  persisted(): { index: number; share: string; boxPub: string; signPub: string; signSecret: string } {
    const mine = state(this);
    if (mine.ownShare === null) throw new Error('nothing to persist');
    return {
      index: this.index,
      share: mine.ownShare.toString(10),
      boxPub: bytesToHex(this.boxPub),
      signPub: bytesToHex(this.signPub),
      signSecret: bytesToHex(mine.signSecret),
    };
  }
}

export interface Resolution {
  qualified: number[];
  falseComplainants: number[];
  disqualifiedDealers: number[];
}

/** Feldman complaint round. Dealers who refuse to open are disqualified. */
export function resolveComplaints(trustees: Trustee[], revealed: PublicDealer[]): Resolution {
  const falseComplainants = new Set<number>();
  const disqualifiedDealers = new Set<number>();
  for (const trustee of trustees) {
    for (const complaint of [...trustee.complaints]) {
      const dealer = trustees.find((item) => item.index === complaint.against);
      const row = revealed.find((item) => item.index === complaint.against);
      if (!dealer || !row) {
        disqualifiedDealers.add(complaint.against);
        continue;
      }
      let defense: Defense;
      try {
        defense = dealer.defend(complaint.from);
      } catch {
        disqualifiedDealers.add(complaint.against);
        continue;
      }
      try {
        const verdict = trustee.receiveDefense(defense, dealer.signPub, row.commitments);
        if (!verdict.matchesCommitments) disqualifiedDealers.add(complaint.against);
        else if (verdict.equalsOpened) falseComplainants.add(complaint.from);
      } catch {
        disqualifiedDealers.add(complaint.against);
      }
    }
  }
  const banned = new Set<number>([...falseComplainants, ...disqualifiedDealers]);
  return {
    qualified: trustees.map((item) => item.index).filter((index) => !banned.has(index)),
    falseComplainants: [...falseComplainants],
    disqualifiedDealers: [...disqualifiedDealers],
  };
}

export interface Ceremony {
  trustees: Trustee[];
  qualified: number[];
  jointCommitments: string[];
  publicKey: string;
  verificationKeys: { index: number; verificationKey: string; pok: SharePok }[];
  resolution: Resolution;
}

export interface DkgFaults {
  sealCorrupt?: number;
  defendLie?: number;
  falseComplaint?: { from: number; against: number };
}

/** Public fields only. Trustee objects stay out of this view so a log cannot pick up a share. */
export function publicCeremonyView(ceremony: Ceremony): {
  qualified: number[];
  jointCommitments: string[];
  publicKey: string;
  verificationKeys: Ceremony['verificationKeys'];
  falseComplainants: number[];
  disqualifiedDealers: number[];
} {
  return {
    qualified: ceremony.qualified,
    jointCommitments: ceremony.jointCommitments,
    publicKey: ceremony.publicKey,
    verificationKeys: ceremony.verificationKeys,
    falseComplainants: ceremony.resolution.falseComplainants,
    disqualifiedDealers: ceremony.resolution.disqualifiedDealers,
  };
}

/** Run the rounds. Fault indexes select a dealer, not a new sharing scheme. */
export function runPedersenDkg(n: number, k: number, faults: DkgFaults = {}): Ceremony {
  const trustees = Array.from({ length: n }, (_, i) => new Trustee(i + 1, n, k, {
    sealCorrupt: faults.sealCorrupt === i + 1,
    defendLie: faults.defendLie === i + 1,
  }));
  const published = trustees.map((trustee) => ({ index: trustee.index, hash: trustee.commit() }));
  const revealed = trustees.map((trustee) => trustee.reveal(published));
  const signPubs = new Map(trustees.map((trustee) => [trustee.index, trustee.signPub]));
  const envelopes = trustees.flatMap((trustee) => trustees
    .filter((peer) => peer.index !== trustee.index)
    .map((peer) => trustee.sealShare(peer.index, peer.boxPub)));
  for (const trustee of trustees) trustee.ingest(envelopes, revealed, signPubs);
  if (faults.falseComplaint) {
    const who = trustees.find((trustee) => trustee.index === faults.falseComplaint!.from);
    if (!who) throw new Error('false complainant is not a trustee');
    who.fileFalseComplaint(faults.falseComplaint.against);
  }
  const resolution = resolveComplaints(trustees, revealed);
  if (resolution.qualified.length < k) throw new Error('fewer than k qualified dealers');
  for (const trustee of trustees) {
    if (!resolution.qualified.includes(trustee.index)) trustee.erase();
  }
  const done = trustees
    .filter((trustee) => resolution.qualified.includes(trustee.index))
    .map((trustee) => trustee.finalize(resolution.qualified, revealed));
  const joint = done[0]!.jointCommitments;
  for (const row of done) {
    if (row.jointCommitments.join() !== joint.join()) throw new Error('trustees disagree on the joint key');
    if (!verifyShareKnowledge(pointFromHex(row.verificationKey), row.pok)) throw new Error('proof of knowledge failed');
  }
  return {
    trustees,
    qualified: resolution.qualified,
    jointCommitments: joint,
    publicKey: joint[0]!,
    verificationKeys: done.map((row) => ({ index: row.index, verificationKey: row.verificationKey, pok: row.pok })),
    resolution,
  };
}
