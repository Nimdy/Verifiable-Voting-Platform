// Exact-restoration measurement for one synthetic transcript.
// gzip and brotli are ordinary codecs. This is not adaptive-pcm and it is
// not a general election-transcript compression result.

import { brotliCompressSync, brotliDecompressSync, gzipSync, gunzipSync } from 'node:zlib';
import { syntheticTranscriptBytes } from './transcript-fixture.mjs';

function sameBytes(left, right) {
  if (left.length !== right.length) return false;
  for (let i = 0; i < left.length; i += 1) if (left[i] !== right[i]) return false;
  return true;
}

export function measureCompression(count = 32) {
  const raw = syntheticTranscriptBytes(count);
  const gzip = gzipSync(raw);
  const brotli = brotliCompressSync(raw);
  const gzipRestored = gunzipSync(gzip);
  const brotliRestored = brotliDecompressSync(brotli);
  const gzipExact = sameBytes(gzipRestored, raw);
  const brotliExact = sameBytes(brotliRestored, raw);
  return {
    pass: gzipExact && brotliExact,
    count,
    rawBytes: raw.length,
    gzipBytes: gzip.length,
    brotliBytes: brotli.length,
    gzipExact,
    brotliExact,
    assuranceUnchanged: true,
    codec: 'node:zlib gzip and brotli',
    notAdaptivePcm: true,
  };
}
