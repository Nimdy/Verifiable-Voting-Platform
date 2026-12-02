/** Stable JSON used as the signed bytes of a role command. Key order is sorted. */

export function canonicalJson(value: unknown): string {
  return stable(value);
}

function stable(value: unknown): string {
  if (value === null) return 'null';
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'bigint') throw new Error('canonical json refuses a bare scalar');
  if (Array.isArray(value)) return `[${value.map((item) => stable(item)).join(',')}]`;
  if (typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, item]) => item !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${entries.map(([key, item]) => `${JSON.stringify(key)}:${stable(item)}`).join(',')}}`;
  }
  throw new Error('unsupported canonical value');
}
