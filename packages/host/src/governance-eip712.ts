// Disposable typed-data lab. No chain, no relay, and no funds.
// A valid signature is not settlement authorization.

import { secp256k1 } from '@noble/curves/secp256k1';
import { keccak_256 } from '@noble/hashes/sha3';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils';

export const DOMAIN_TYPE = 'EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)';
export const VOTE_TYPE = 'Vote(bytes32 proposalId,uint8 choice,address voter,uint256 power,uint256 snapshot,uint256 nonce)';

export const LAB_DOMAIN = {
  name: 'VVP Governance',
  version: '1',
  chainId: 31337n,
  verifyingContract: '0x0000000000000000000000000000000000000712',
} as const;

export type Domain = {
  name: string;
  version: string;
  chainId: bigint;
  verifyingContract: string;
};

export type Vote = {
  proposalId: string;
  choice: number;
  voter: string;
  power: bigint;
  snapshot: bigint;
  nonce: bigint;
};

export type Balance = { address: string; balance: bigint };
export type PowerStrategy = 'allowlist' | 'token' | 'quadratic';

const ETHER_MAIL_DIGEST = 'be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2';
const ETHER_MAIL_DOMAIN = 'f2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f';

function uint256(value: bigint): Uint8Array {
  if (value < 0n || value >= 1n << 256n) throw new Error('uint256 out of range');
  const out = new Uint8Array(32);
  let rest = value;
  for (let i = 31; i >= 0; i -= 1) {
    out[i] = Number(rest & 0xffn);
    rest >>= 8n;
  }
  return out;
}

function bytes32(hex: string): Uint8Array {
  const body = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (!/^[0-9a-fA-F]{64}$/.test(body)) throw new Error('bytes32');
  return hexToBytes(body);
}

function addressWord(address: string): Uint8Array {
  const body = address.startsWith('0x') ? address.slice(2) : address;
  if (!/^[0-9a-fA-F]{40}$/.test(body)) throw new Error('address');
  const out = new Uint8Array(32);
  out.set(hexToBytes(body), 12);
  return out;
}

function hashString(value: string): Uint8Array {
  return keccak_256(utf8ToBytes(value));
}

function hashStruct(encodeType: string, fields: Uint8Array[]): Uint8Array {
  return keccak_256(concatBytes(keccak_256(utf8ToBytes(encodeType)), ...fields));
}

export function domainSeparator(domain: Domain = LAB_DOMAIN): Uint8Array {
  return hashStruct(DOMAIN_TYPE, [
    hashString(domain.name),
    hashString(domain.version),
    uint256(domain.chainId),
    addressWord(domain.verifyingContract),
  ]);
}

export function voteDigest(vote: Vote, domain: Domain = LAB_DOMAIN): Uint8Array {
  if (!Number.isInteger(vote.choice) || vote.choice < 0 || vote.choice > 255) throw new Error('choice out of range');
  const structHash = hashStruct(VOTE_TYPE, [
    bytes32(vote.proposalId),
    uint256(BigInt(vote.choice)),
    addressWord(vote.voter),
    uint256(vote.power),
    uint256(vote.snapshot),
    uint256(vote.nonce),
  ]);
  return keccak_256(concatBytes(Uint8Array.of(0x19, 0x01), domainSeparator(domain), structHash));
}

/** Published EIP-712 Ether Mail vector. Locks the encoder to the specification. */
export function referenceEtherMail(): { domainSeparator: string; digest: string } {
  const personType = 'Person(string name,address wallet)';
  const mailType = 'Mail(Person from,Person to,string contents)Person(string name,address wallet)';
  const person = (name: string, wallet: string) => hashStruct(personType, [hashString(name), addressWord(wallet)]);
  const mail = hashStruct(mailType, [
    person('Cow', '0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826'),
    person('Bob', '0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB'),
    hashString('Hello, Bob!'),
  ]);
  const domain = domainSeparator({
    name: 'Ether Mail',
    version: '1',
    chainId: 1n,
    verifyingContract: '0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC',
  });
  const digest = keccak_256(concatBytes(Uint8Array.of(0x19, 0x01), domain, mail));
  const out = { domainSeparator: bytesToHex(domain), digest: bytesToHex(digest) };
  if (out.domainSeparator !== ETHER_MAIL_DOMAIN || out.digest !== ETHER_MAIL_DIGEST) {
    throw new Error('Ether Mail vector drifted');
  }
  return out;
}

export function addressFromPublicKey(publicKey: Uint8Array): string {
  if (publicKey.length !== 65 || publicKey[0] !== 4) throw new Error('uncompressed public key required');
  return `0x${bytesToHex(keccak_256(publicKey.subarray(1)).subarray(12))}`;
}

export function signVote(secretKey: Uint8Array, vote: Vote, domain: Domain = LAB_DOMAIN): {
  digest: string;
  signature: string;
  publicKey: string;
  address: string;
} {
  const digest = voteDigest(vote, domain);
  const signature = secp256k1.sign(digest, secretKey, { prehash: false, lowS: true });
  const publicKey = secp256k1.getPublicKey(secretKey, false);
  return {
    digest: bytesToHex(digest),
    signature: bytesToHex(signature.toBytes('compact')),
    publicKey: bytesToHex(publicKey),
    address: addressFromPublicKey(publicKey),
  };
}

export function verifyVote(vote: Vote, signature: string, publicKey: string, domain: Domain = LAB_DOMAIN): boolean {
  const pub = hexToBytes(publicKey);
  let digest: Uint8Array;
  try {
    digest = voteDigest({ ...vote, voter: addressFromPublicKey(pub) }, domain);
  } catch {
    return false;
  }
  if (addressFromPublicKey(pub).toLowerCase() !== vote.voter.toLowerCase()) return false;
  const body = signature.startsWith('0x') ? signature.slice(2) : signature;
  if (!/^[0-9a-fA-F]{128}$/.test(body)) return false;
  return secp256k1.verify(hexToBytes(body), digest, pub, { prehash: false, lowS: true });
}

export function snapshotId(balances: readonly Balance[]): bigint {
  const rows = balances
    .map((row) => ({ address: row.address.toLowerCase(), balance: row.balance }))
    .sort((a, b) => (a.address < b.address ? -1 : a.address > b.address ? 1 : 0));
  const canonical = rows.map((row) => `${row.address}:${row.balance.toString(10)}`).join('\n');
  return BigInt(`0x${bytesToHex(keccak_256(utf8ToBytes(canonical)))}`);
}

function isqrt(value: bigint): bigint {
  if (value < 0n) throw new Error('balance is negative');
  if (value < 2n) return value;
  let x0 = value;
  let x1 = (value >> 1n) + 1n;
  while (x1 < x0) {
    x0 = x1;
    x1 = (x0 + value / x0) >> 1n;
  }
  return x0;
}

export function votingPower(strategy: PowerStrategy, address: string, balances: readonly Balance[], allowlist: readonly string[] = []): bigint {
  const key = address.toLowerCase();
  if (strategy === 'allowlist') return allowlist.some((row) => row.toLowerCase() === key) ? 1n : 0n;
  const balance = balances.find((row) => row.address.toLowerCase() === key)?.balance ?? 0n;
  if (strategy === 'token') return balance;
  return isqrt(balance);
}

export class GovernanceBook {
  private readonly seen = new Set<string>();

  constructor(
    private readonly balances: readonly Balance[],
    private readonly strategy: PowerStrategy,
    private readonly allowlist: readonly string[] = [],
    private readonly domain: Domain = LAB_DOMAIN,
  ) {}

  cast(vote: Vote, signature: string, publicKey: string): void {
    if (!verifyVote(vote, signature, publicKey, this.domain)) throw new Error('typed data rejected');
    if (vote.snapshot !== snapshotId(this.balances)) throw new Error('snapshot does not match');
    if (vote.power !== votingPower(this.strategy, vote.voter, this.balances, this.allowlist)) {
      throw new Error('voting power does not match the snapshot');
    }
    const key = `${vote.voter.toLowerCase()}:${vote.nonce.toString(10)}`;
    if (this.seen.has(key)) throw new Error('replayed nonce');
    this.seen.add(key);
  }
}

export function tallyHash(counts: Readonly<Record<string, bigint>>): string {
  const canonical = Object.keys(counts).sort().map((name) => `${name}:${counts[name]!.toString(10)}`).join('\n');
  return bytesToHex(keccak_256(utf8ToBytes(canonical)));
}

function uniqueWinner(counts: Readonly<Record<string, bigint>>): string {
  const rows = Object.entries(counts);
  if (rows.length === 0) throw new Error('unique winner required');
  let best = rows[0]!;
  let tied = 1;
  for (const row of rows.slice(1)) {
    if (row[1] > best[1]) {
      best = row;
      tied = 1;
    } else if (row[1] === best[1]) tied += 1;
  }
  if (tied !== 1 || best[1] <= 0n) throw new Error('unique winner required');
  return best[0];
}

type Proposal = { winner: string; tallyHash: string; windowEnd: bigint; disputed: boolean; executed: boolean };

/** Local logical-time adapter. Not oSnap, not Safe, and not a chain. */
export class LocalSettlement {
  private readonly proposals = new Map<string, Proposal>();

  constructor(private readonly clock: { now: bigint }) {}

  propose(proposalId: string, counts: Readonly<Record<string, bigint>>, windowEnd: bigint): { winner: string; tallyHash: string } {
    if (this.proposals.has(proposalId)) throw new Error('settlement already proposed');
    const winner = uniqueWinner(counts);
    const hash = tallyHash(counts);
    this.proposals.set(proposalId, { winner, tallyHash: hash, windowEnd, disputed: false, executed: false });
    return { winner, tallyHash: hash };
  }

  dispute(proposalId: string, reason: string): void {
    const row = this.proposal(proposalId);
    if (reason.trim() === '') throw new Error('dispute needs a reason');
    if (this.clock.now >= row.windowEnd) throw new Error('dispute window has closed');
    if (row.executed) throw new Error('settlement already executed');
    row.disputed = true;
  }

  execute(proposalId: string, counts: Readonly<Record<string, bigint>>): { winner: string } {
    const row = this.proposal(proposalId);
    if (this.clock.now < row.windowEnd) throw new Error('settlement window is open');
    if (row.disputed) throw new Error('settlement is disputed');
    if (row.executed) throw new Error('settlement already executed');
    if (tallyHash(counts) !== row.tallyHash) throw new Error('tally hash does not match');
    row.executed = true;
    return { winner: row.winner };
  }

  settleFromSignatureOnly(): never {
    throw new Error('a signed vote is not settlement authorization');
  }

  private proposal(proposalId: string): Proposal {
    const row = this.proposals.get(proposalId);
    if (!row) throw new Error('unknown settlement');
    return row;
  }
}
