// Public profile parameters read from the reference group module.
// Loading that module runs its pinned check of Pedersen H. This response does
// not open an election, does not call the browser WASM package, and does not
// make a Ristretto255 transcript ElectionGuard-compatible.

import { FS_DST, G, H, N, PEDERSEN_H_LABEL, pointToHex } from '../../../reference/src/group.ts';
import { MERKLE_LEAF_PREFIX, MERKLE_NODE_PREFIX } from './board.ts';

export function profileParameters(): {
  isolatedFromElections: true;
  formallyVerified: false;
  refinesImplementation: false;
  electionGuardCompatible: false;
  softwareIndependent: false;
  quantumResistantBallots: false;
  novelCipher: false;
  profile: 'vvp-ristretto-1';
  group: 'ristretto255';
  ballotEncryption: 'exponential ElGamal';
  scalarFieldOrderDecimal: string;
  generatorGHex: string;
  pedersenHLabel: string;
  pedersenHHex: string;
  pedersenHCheckedAtImport: true;
  fiatShamir: { hash: 'SHA-512'; domainTag: string };
  merkle: { hash: 'SHA-256'; construction: 'RFC 6962'; leafPrefix: number; nodePrefix: number };
  note: string;
} {
  return {
    isolatedFromElections: true,
    formallyVerified: false,
    refinesImplementation: false,
    electionGuardCompatible: false,
    softwareIndependent: false,
    quantumResistantBallots: false,
    novelCipher: false,
    profile: 'vvp-ristretto-1',
    group: 'ristretto255',
    ballotEncryption: 'exponential ElGamal',
    scalarFieldOrderDecimal: N.toString(),
    generatorGHex: pointToHex(G),
    pedersenHLabel: PEDERSEN_H_LABEL,
    pedersenHHex: pointToHex(H),
    pedersenHCheckedAtImport: true,
    fiatShamir: { hash: 'SHA-512', domainTag: FS_DST },
    merkle: {
      hash: 'SHA-256',
      construction: 'RFC 6962',
      leafPrefix: MERKLE_LEAF_PREFIX,
      nodePrefix: MERKLE_NODE_PREFIX,
    },
    note: 'The reference group module computed these values in this process. That module throws if Pedersen H does not match its pinned hex. This response did not call the Python verifier or the browser WASM package. Ristretto255 transcripts are not ElectionGuard transcripts.',
  };
}
