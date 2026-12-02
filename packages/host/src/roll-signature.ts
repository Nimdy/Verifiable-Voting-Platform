// Canonical frozen-roll signature. The registrar process signs this bytestring.
// Casting accepts a roll only when this signature verifies. The message is not
// a new ballot cipher.

import { ed25519 } from '@noble/curves/ed25519';
import { hexToBytes, utf8ToBytes } from '@noble/hashes/utils';

export interface RollVoter {
  voterId: string;
  credentialPub: string;
}

export function canonicalRoll(voters: RollVoter[]): { pubs: string[]; voters: RollVoter[] } {
  const rows = [...voters].sort((a, b) => (a.voterId < b.voterId ? -1 : a.voterId > b.voterId ? 1 : 0));
  const pubs = rows.map((row) => row.credentialPub).sort();
  return { pubs, voters: rows };
}

export function rollSigningMessage(voters: RollVoter[]): Uint8Array {
  const canon = canonicalRoll(voters);
  const pairs = canon.voters.map((row) => `${row.voterId}:${row.credentialPub}`).join(',');
  return utf8ToBytes(`vvp-roll-v1|${canon.pubs.join(',')}|${pairs}`);
}

export function verifyRoll(voters: RollVoter[], pubs: string[], sigHex: string, registrarPubHex: string): boolean {
  if (!/^[0-9a-f]{128}$/.test(sigHex) || !/^[0-9a-f]{64}$/.test(registrarPubHex)) return false;
  const canon = canonicalRoll(voters);
  if (canon.pubs.join(',') !== [...pubs].sort().join(',')) return false;
  try {
    return ed25519.verify(hexToBytes(sigHex), rollSigningMessage(voters), hexToBytes(registrarPubHex));
  } catch {
    return false;
  }
}
