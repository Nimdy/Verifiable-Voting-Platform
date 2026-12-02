import { bytesToHex, concatBytes, utf8ToBytes } from '@noble/hashes/utils';
import { sha256 } from '@noble/hashes/sha2';
import {
  auditSelection,
  castBallot,
  challengeBallot,
  electionContext,
  encrypt,
  encryptSelection,
  issueCredential,
  newSession,
  pointFromHex,
  pointToHex,
  prepareBallot,
  rankedSigningBytes,
  sign,
  signingBytes,
  verifyRankingValid,
  type Credential,
  type PreparedBallot,
  type RankedBallot,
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

function scalarHex(value: bigint): string {
  const hex = value.toString(16);
  if (hex.length > 64) throw new Error('scalar does not fit in 32 bytes');
  return hex.padStart(64, '0');
}

/**
 * Encrypt each bit and prove the exact selection count in Rust/WASM.
 * The TypeScript verifier checks that proof and does not replace it.
 * A missing WASM module throws.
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
  const { encryptBit, proveSumEqualWasm } = await import('./wasm-crypto');
  const { addCiphertexts, mod, N, verifySumEqual } = await import('@engine');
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
  const wasmSum = await proveSumEqualWasm(
    election.publicKey,
    bits.map((bit) => ({ a: bit.a, b: bit.b })),
    scalarHex(sumRandomness),
    limit,
  );
  const sumProof = {
    Tg: pointFromHex(wasmSum.tg),
    Th: pointFromHex(wasmSum.th),
    c: BigInt(`0x${wasmSum.c}`),
    s: BigInt(`0x${wasmSum.s}`),
  };
  if (!verifySumEqual(pk, addCiphertexts(enc), sumProof, limit)) {
    throw new Error('TypeScript verifier rejected the Rust sum proof');
  }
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

export interface RankedCastBundle {
  id: string;
  ballot: RankedBallot;
  randomness: bigint[][];
  body: {
    method: 'borda';
    credentialPub: string;
    matrix: { a: string; b: string }[][];
    bitProofs: CastBundle['body']['bitProofs'][];
    rowSums: CastBundle['body']['sumProof'][];
    colSums: CastBundle['body']['sumProof'][];
    sigR: string;
    sigS: string;
  };
}

/**
 * Encrypt a strict ranking. Each matrix bit and each row and column sum proof
 * comes from Rust/WASM. The TypeScript verifier checks those proofs. The body has no ranking.
 */
export async function buildRankedCastWasm(
  election: ElectionCrypto,
  credential: Credential,
  ranking: number[],
): Promise<RankedCastBundle> {
  const width = election.candidates.length;
  if (ranking.length !== width || new Set(ranking).size !== width || ranking.some((rank) => !Number.isInteger(rank) || rank < 0 || rank >= width)) {
    throw new Error('ranking must be a permutation of 0..K-1');
  }
  const { encryptBit, proveSumEqualWasm } = await import('./wasm-crypto');
  const { addCiphertexts, mod, N, verifySumEqual } = await import('@engine');
  const pk = pointFromHex(election.publicKey);
  const matrix: RankedBallot['matrix'] = [];
  const bitProofs: RankedBallot['bitProofs'] = [];
  const randomness: bigint[][] = [];
  for (let candidate = 0; candidate < width; candidate++) {
    matrix[candidate] = [];
    bitProofs[candidate] = [];
    randomness[candidate] = [];
    for (let rank = 0; rank < width; rank++) {
      const bit = await encryptBit(election.publicKey, ranking[candidate] === rank ? 1 : 0);
      const ciphertext = { a: pointFromHex(bit.a), b: pointFromHex(bit.b) };
      matrix[candidate]!.push(ciphertext);
      bitProofs[candidate]!.push({
        T0g: pointFromHex(bit.t0g),
        T0h: pointFromHex(bit.t0h),
        T1g: pointFromHex(bit.t1g),
        T1h: pointFromHex(bit.t1h),
        c0: BigInt(`0x${bit.c0}`),
        c1: BigInt(`0x${bit.c1}`),
        s0: BigInt(`0x${bit.s0}`),
        s1: BigInt(`0x${bit.s1}`),
      });
      randomness[candidate]!.push(mod(bit.randomness, N));
    }
  }
  const rowSums = [];
  for (const [candidate, row] of matrix.entries()) {
    const sum = randomness[candidate]!.reduce((acc, value) => mod(acc + value, N), 0n);
    const wasmSum = await proveSumEqualWasm(
      election.publicKey,
      row.map((cell) => ({ a: pointToHex(cell.a), b: pointToHex(cell.b) })),
      scalarHex(sum),
      1,
    );
    const proof = {
      Tg: pointFromHex(wasmSum.tg),
      Th: pointFromHex(wasmSum.th),
      c: BigInt(`0x${wasmSum.c}`),
      s: BigInt(`0x${wasmSum.s}`),
    };
    if (!verifySumEqual(pk, addCiphertexts(row), proof, 1)) throw new Error('TypeScript verifier rejected a Rust row-sum proof');
    rowSums.push(proof);
  }
  const colSums = [];
  for (let rank = 0; rank < width; rank++) {
    const column = matrix.map((row) => row[rank]!);
    const sum = randomness.reduce((acc, row) => mod(acc + row[rank]!, N), 0n);
    const wasmSum = await proveSumEqualWasm(
      election.publicKey,
      column.map((cell) => ({ a: pointToHex(cell.a), b: pointToHex(cell.b) })),
      scalarHex(sum),
      1,
    );
    const proof = {
      Tg: pointFromHex(wasmSum.tg),
      Th: pointFromHex(wasmSum.th),
      c: BigInt(`0x${wasmSum.c}`),
      s: BigInt(`0x${wasmSum.s}`),
    };
    if (!verifySumEqual(pk, addCiphertexts(column), proof, 1)) throw new Error('TypeScript verifier rejected a Rust column-sum proof');
    colSums.push(proof);
  }
  const ballot: RankedBallot = { matrix, bitProofs, rowSums, colSums };
  if (!verifyRankingValid(pk, ballot)) throw new Error('ranking proof rejected before it was sent');
  const ctx = electionContext(election.contest, pk, election.candidates);
  const sig = sign(credential.secret, rankedSigningBytes(ctx, ballot));
  const id = bytesToHex(sha256(concatBytes(...matrix.flatMap((row) => row.flatMap((cell) => [cell.a.toRawBytes(), cell.b.toRawBytes()])))));
  const proofWire = (proof: RankedBallot['bitProofs'][number][number]) => ({
    T0g: pointToHex(proof.T0g),
    T0h: pointToHex(proof.T0h),
    T1g: pointToHex(proof.T1g),
    T1h: pointToHex(proof.T1h),
    c0: proof.c0.toString(10),
    c1: proof.c1.toString(10),
    s0: proof.s0.toString(10),
    s1: proof.s1.toString(10),
  });
  const sumWire = (proof: RankedBallot['rowSums'][number]) => ({
    Tg: pointToHex(proof.Tg),
    Th: pointToHex(proof.Th),
    c: proof.c.toString(10),
    s: proof.s.toString(10),
  });
  return {
    id,
    ballot,
    randomness,
    body: {
      method: 'borda',
      credentialPub: pointToHex(credential.pub),
      matrix: matrix.map((row) => row.map((cell) => ({ a: pointToHex(cell.a), b: pointToHex(cell.b) }))),
      bitProofs: bitProofs.map((row) => row.map(proofWire)),
      rowSums: rowSums.map(sumWire),
      colSums: colSums.map(sumWire),
      sigR: pointToHex(sig.R),
      sigS: sig.s.toString(10),
    },
  };
}

/** Recompute the matrix from revealed randomness. A match attests the displayed ranking and spoils that ballot. */
export function auditRanking(
  election: ElectionCrypto,
  ballot: RankedBallot,
  randomness: bigint[][],
  ranking: number[],
): boolean {
  const pk = pointFromHex(election.publicKey);
  const width = ranking.length;
  if (ballot.matrix.length !== width || randomness.length !== width) return false;
  for (let candidate = 0; candidate < width; candidate++) {
    if (ballot.matrix[candidate]!.length !== width || randomness[candidate]!.length !== width) return false;
    for (let rank = 0; rank < width; rank++) {
      const expected = encrypt(pk, ranking[candidate] === rank ? 1n : 0n, randomness[candidate]![rank]!);
      const cell = ballot.matrix[candidate]![rank]!;
      if (!expected.a.equals(cell.a) || !expected.b.equals(cell.b)) return false;
    }
  }
  return verifyRankingValid(pk, ballot);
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
