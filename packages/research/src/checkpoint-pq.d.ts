export function measureCheckpoint(): {
  pass: boolean;
  standard: string;
  publicKeyBytes: number;
  signatureBytes: number;
  ed25519SignatureBytes: number;
  signMs: number;
  verifyMs: number;
  downgradeRejected: boolean;
  quantumResistantBallots: boolean;
};
