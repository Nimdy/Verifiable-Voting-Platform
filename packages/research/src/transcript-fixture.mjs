// Deterministic synthetic transcript bytes for compression measurements.
// The fields are not ballots, voter identities, or keys.

function canonical(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'number') return JSON.stringify(value);
  if (typeof value === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((item) => canonical(item)).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
}

export function syntheticTranscriptBytes(count = 32) {
  if (!Number.isInteger(count) || count < 1 || count > 256) {
    throw new RangeError('count must be an integer from 1 to 256');
  }
  const ballots = [];
  for (let i = 0; i < count; i += 1) {
    ballots.push({
      synthetic: true,
      credentialPub: i.toString(16).padStart(64, 'a'),
      ciphertext: i.toString(16).padStart(64, 'b'),
    });
  }
  const text = canonical({
    profile: 'vvp-ristretto-1',
    synthetic: true,
    note: 'synthetic transcript bytes for a compression measurement; not a ballot and not a voter identity',
    ballots,
  });
  return new TextEncoder().encode(text);
}
