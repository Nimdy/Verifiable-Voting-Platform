// Browser entry for research experiments. The imports are the research
// package, not the election host. Nothing here writes an election.

export interface LabReport {
  miller: {
    status: string;
    disagreements: number;
    count: number;
    baselineMs: number;
    candidateMs: number;
    relation: string;
    votingProfileUnchanged: boolean;
    provesGrh: boolean;
  };
  checkpoint: {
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
  compression: {
    rawBytes: number;
    gzipBytes: number;
    exact: boolean;
  };
}

function blobOf(bytes: Uint8Array): Blob {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return new Blob([copy]);
}

async function gzipRoundTrip(bytes: Uint8Array): Promise<{ gzipBytes: number; exact: boolean }> {
  const compressedStream = blobOf(bytes).stream().pipeThrough(new CompressionStream('gzip'));
  const compressed = new Uint8Array(await new Response(compressedStream).arrayBuffer());
  const restoredStream = blobOf(compressed).stream().pipeThrough(new DecompressionStream('gzip'));
  const restored = new Uint8Array(await new Response(restoredStream).arrayBuffer());
  let exact = restored.length === bytes.length;
  for (let i = 0; exact && i < bytes.length; i += 1) exact = restored[i] === bytes[i];
  return { gzipBytes: compressed.length, exact };
}

export async function runLab(): Promise<LabReport> {
  // The research package is JavaScript. Node tests cover it. These imports are typed by the sibling declarations when the toolchain sees them.
  // @ts-expect-error module is authored as .mjs and executed by the research test suite
  const millerMod = await import('../../../packages/research/src/miller-bach.mjs') as typeof import('../../../packages/research/src/miller-bach.d.ts');
  // @ts-expect-error module is authored as .mjs and executed by the research test suite
  const checkpointMod = await import('../../../packages/research/src/checkpoint-pq.mjs') as typeof import('../../../packages/research/src/checkpoint-pq.d.ts');
  // @ts-expect-error module is authored as .mjs and executed by the research test suite
  const fixtureMod = await import('../../../packages/research/src/transcript-fixture.mjs') as typeof import('../../../packages/research/src/transcript-fixture.d.ts');
  const millerRun = millerMod.runMillerBachExperiment();
  const checkpoint = checkpointMod.measureCheckpoint();
  const bytes = fixtureMod.syntheticTranscriptBytes(32);
  const gzip = await gzipRoundTrip(bytes);
  if (!gzip.exact) throw new Error('gzip did not restore the canonical transcript bytes');
  if (checkpoint.quantumResistantBallots !== false) throw new Error('checkpoint result claimed quantum-resistant ballots');
  return {
    miller: {
      status: millerRun.status,
      disagreements: millerRun.result.disagreements,
      count: millerRun.result.count,
      baselineMs: millerRun.result.baselineMs,
      candidateMs: millerRun.result.candidateMs,
      relation: millerRun.result.performance.relation,
      votingProfileUnchanged: millerRun.result.votingProfileUnchanged,
      provesGrh: millerRun.result.provesGrh,
    },
    checkpoint: {
      pass: checkpoint.pass,
      standard: checkpoint.standard,
      publicKeyBytes: checkpoint.publicKeyBytes,
      signatureBytes: checkpoint.signatureBytes,
      ed25519SignatureBytes: checkpoint.ed25519SignatureBytes,
      signMs: checkpoint.signMs,
      verifyMs: checkpoint.verifyMs,
      downgradeRejected: checkpoint.downgradeRejected,
      quantumResistantBallots: checkpoint.quantumResistantBallots,
    },
    compression: { rawBytes: bytes.length, gzipBytes: gzip.gzipBytes, exact: gzip.exact },
  };
}
