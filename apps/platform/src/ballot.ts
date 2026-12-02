import { bytesToHex, concatBytes, utf8ToBytes } from '@noble/hashes/utils';
import { sha256 } from '@noble/hashes/sha2';
import {
  auditSelection,
  castBallot,
  challengeBallot,
  electionContext,
  encryptSelection,
  issueCredential,
  newSession,
  pointFromHex,
  pointToHex,
  prepareBallot,
  sign,
  signingBytes,
  type Credential,
  type PreparedBallot,
  type Selection,
  type VotingSession,
} from '@engine';
import { isRecord } from './present';

export interface ElectionCrypto {
  contest: string;
  candidates: string[];
  publicKey: string;
  /** Leaf id on a hierarchical ballot. Omitted for a single contest. */
  contestId?: string;
}

/** Fields the browser needs in order to encrypt. Missing public key or candidates returns null. */
export function readElectionCrypto(election: unknown): ElectionCrypto | null {
  if (!isRecord(election)) return null;
  if (typeof election.contest !== 'string') return null;
  if (typeof election.publicKey !== 'string' || election.publicKey.length === 0) return null;
  if (!Array.isArray(election.candidates) || !election.candidates.every((c) => typeof c === 'string')) return null;
  return { contest: election.contest, candidates: election.candidates, publicKey: election.publicKey };
}

export function issueLocalCredential(): { credential: Credential; credentialPub: string; credentialSecret: string } {
  const credential = issueCredential();
  return {
    credential,
    credentialPub: pointToHex(credential.pub),
    credentialSecret: credential.secret.toString(10),
  };
}

export function freshSession(): VotingSession {
  return newSession();
}

export function prepareChoice(election: ElectionCrypto, choice: number): PreparedBallot {
  return prepareBallot(pointFromHex(election.publicKey), choice, election.candidates.length);
}

export function auditClaim(session: VotingSession, election: ElectionCrypto, prepared: PreparedBallot, claimedChoice: number): boolean {
  return challengeBallot(session, pointFromHex(election.publicKey), prepared, claimedChoice);
}

export function assertCastable(session: VotingSession, prepared: PreparedBallot): void {
  castBallot(session, prepared);
}

export function freshCredential(): Credential {
  return issueCredential();
}

export interface CastBundle {
  id: string;
  selection: Selection;
  randomness: bigint[];
  body: {
    credentialPub: string;
    enc: { a: string; b: string }[];
    bitProofs: {
      T0g: string; T0h: string; T1g: string; T1h: string;
      c0: string; c1: string; s0: string; s1: string;
    }[];
    sumProof: { Tg: string; Th: string; c: string; s: string };
    sigR: string;
    sigS: string;
    contestId?: string;
  };
}

/**
 * Encrypt the bit layer in Rust/WASM and the exactly-one sum proof in the TypeScript reference.
 * The Rust crate does not implement the sum proof. A missing WASM module throws.
 */
export async function buildCastWasm(
  election: ElectionCrypto & { selectionLimit?: number },
  credential: Credential,
  choice: number,
): Promise<CastBundle> {
  const limit = election.selectionLimit ?? 1;
  if (limit !== 1) {
    throw new Error(`the Rust/WASM cast path supports one selection; this election asks for ${limit}`);
  }
  if (!Number.isInteger(choice) || choice < 0 || choice >= election.candidates.length) {
    throw new Error(`choice ${choice} out of range`);
  }
  const { encryptBit } = await import('./wasm-crypto');
  const { addCiphertexts, mod, N, proveSumEqual } = await import('@engine');
  const pk = pointFromHex(election.publicKey);
  const bits = [];
  for (let j = 0; j < election.candidates.length; j++) {
    bits.push(await encryptBit(election.publicKey, j === choice ? 1 : 0));
  }
  const enc = bits.map((bit) => ({ a: pointFromHex(bit.a), b: pointFromHex(bit.b) }));
  const bitProofs = bits.map((bit) => ({
    T0g: pointFromHex(bit.t0g),
    T0h: pointFromHex(bit.t0h),
    T1g: pointFromHex(bit.t1g),
    T1h: pointFromHex(bit.t1h),
    c0: BigInt(`0x${bit.c0}`),
    c1: BigInt(`0x${bit.c1}`),
    s0: BigInt(`0x${bit.s0}`),
    s1: BigInt(`0x${bit.s1}`),
  }));
  const randomness = bits.map((bit) => mod(bit.randomness, N));
  const sumRandomness = randomness.reduce((acc, r) => mod(acc + r, N), 0n);
  const sumProof = proveSumEqual(pk, addCiphertexts(enc), sumRandomness, limit);
  const selection: Selection = { enc, bitProofs, sumProof };
  const ctx = electionContext(election.contest, pk, election.candidates);
  const sig = sign(credential.secret, signingBytes(ctx, selection));
  const id = bytesToHex(sha256(concatBytes(...selection.enc.flatMap((c) => [c.a.toRawBytes(), c.b.toRawBytes()]))));
  return {
    id,
    selection,
    randomness,
    body: {
      credentialPub: pointToHex(credential.pub),
      enc: selection.enc.map((c) => ({ a: pointToHex(c.a), b: pointToHex(c.b) })),
      bitProofs: selection.bitProofs.map((p) => ({
        T0g: pointToHex(p.T0g),
        T0h: pointToHex(p.T0h),
        T1g: pointToHex(p.T1g),
        T1h: pointToHex(p.T1h),
        c0: p.c0.toString(10),
        c1: p.c1.toString(10),
        s0: p.s0.toString(10),
        s1: p.s1.toString(10),
      })),
      sumProof: {
        Tg: pointToHex(selection.sumProof.Tg),
        Th: pointToHex(selection.sumProof.Th),
        c: selection.sumProof.c.toString(10),
        s: selection.sumProof.s.toString(10),
      },
      sigR: pointToHex(sig.R),
      sigS: sig.s.toString(10),
      ...(election.contestId ? { contestId: election.contestId } : {}),
    },
  };
}

/** Encrypt and sign in the browser. The wire body has ciphertexts and proofs, not the choice. */
export function buildCast(
  election: ElectionCrypto & { selectionLimit?: number },
  credential: Credential,
  choice: number,
): CastBundle {
  const pk = pointFromHex(election.publicKey);
  const limit = election.selectionLimit ?? 1;
  const { selection, randomness } = encryptSelection(pk, choice, election.candidates.length, limit);
  const ctx = electionContext(election.contest, pk, election.candidates);
  const sig = sign(credential.secret, signingBytes(ctx, selection));
  const id = bytesToHex(sha256(concatBytes(...selection.enc.flatMap((c) => [c.a.toRawBytes(), c.b.toRawBytes()]))));
  return {
    id,
    selection,
    randomness,
    body: {
      credentialPub: pointToHex(credential.pub),
      enc: selection.enc.map((c) => ({ a: pointToHex(c.a), b: pointToHex(c.b) })),
      bitProofs: selection.bitProofs.map((p) => ({
        T0g: pointToHex(p.T0g),
        T0h: pointToHex(p.T0h),
        T1g: pointToHex(p.T1g),
        T1h: pointToHex(p.T1h),
        c0: p.c0.toString(10),
        c1: p.c1.toString(10),
        s0: p.s0.toString(10),
        s1: p.s1.toString(10),
      })),
      sumProof: {
        Tg: pointToHex(selection.sumProof.Tg),
        Th: pointToHex(selection.sumProof.Th),
        c: selection.sumProof.c.toString(10),
        s: selection.sumProof.s.toString(10),
      },
      sigR: pointToHex(sig.R),
      sigS: sig.s.toString(10),
      ...(election.contestId ? { contestId: election.contestId } : {}),
    },
  };
}

export function audit(
  election: ElectionCrypto,
  selection: Selection,
  randomness: bigint[],
  claimedChoice: number,
): boolean {
  return auditSelection(pointFromHex(election.publicKey), selection, randomness, claimedChoice);
}

/** Public governance profile. The choice is intentionally visible; the secret stays local. */
export function governanceSignature(
  id: string,
  contest: string,
  choice: number,
  credential: Credential,
): { credentialPub: string; sigR: string; sigS: string } {
  const sig = sign(credential.secret, utf8ToBytes(`vvp-gov-v1|${id}|${contest}|${choice}`));
  return { credentialPub: pointToHex(credential.pub), sigR: pointToHex(sig.R), sigS: sig.s.toString(10) };
}

/** Signed ciphertext ballot. The secret and the plaintext choice stay off this body. */
export function castWire(election: ElectionCrypto, credential: Credential, prepared: PreparedBallot) {
  const pk = pointFromHex(election.publicKey);
  const ctx = electionContext(election.contest, pk, election.candidates);
  const sig = sign(credential.secret, signingBytes(ctx, prepared.selection));
  const { selection } = prepared;
  return {
    credentialPub: pointToHex(credential.pub),
    enc: selection.enc.map((c) => ({ a: pointToHex(c.a), b: pointToHex(c.b) })),
    bitProofs: selection.bitProofs.map((p) => ({
      T0g: pointToHex(p.T0g),
      T0h: pointToHex(p.T0h),
      T1g: pointToHex(p.T1g),
      T1h: pointToHex(p.T1h),
      c0: p.c0.toString(10),
      c1: p.c1.toString(10),
      s0: p.s0.toString(10),
      s1: p.s1.toString(10),
    })),
    sumProof: {
      Tg: pointToHex(selection.sumProof.Tg),
      Th: pointToHex(selection.sumProof.Th),
      c: selection.sumProof.c.toString(10),
      s: selection.sumProof.s.toString(10),
    },
    sigR: pointToHex(sig.R),
    sigS: sig.s.toString(10),
    ...(election.contestId ? { contestId: election.contestId } : {}),
  };
}
