export function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

/** Absent keys stay "not in response". Null and empty string are shown as returned. */
export function showField(obj: unknown, key: string): string {
  if (!isRecord(obj) || !(key in obj)) return 'not in response';
  const value = obj[key];
  if (value === null) return 'null';
  if (typeof value === 'string') return value.length > 0 ? value : '""';
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  try {
    return JSON.stringify(value);
  } catch {
    return 'not in response';
  }
}

export function listFrom(data: unknown, keys: string[]): { status: 'list' | 'absent' | 'not-list'; items: unknown[] } {
  if (Array.isArray(data)) return { status: 'list', items: data };
  if (!isRecord(data)) return { status: 'absent', items: [] };
  for (const key of keys) {
    if (!(key in data)) continue;
    const value = data[key];
    if (Array.isArray(value)) return { status: 'list', items: value };
    return { status: 'not-list', items: [] };
  }
  return { status: 'absent', items: [] };
}

export function asElection(data: unknown): Record<string, unknown> | null {
  if (!isRecord(data)) return null;
  if ('id' in data || 'phase' in data || 'contest' in data) return data;
  if (isRecord(data.election)) return data.election;
  return data;
}

export function candidateNames(election: unknown): string[] | null {
  if (!isRecord(election) || !('candidates' in election)) return null;
  if (!Array.isArray(election.candidates)) return null;
  return election.candidates.map((item) => {
    if (typeof item === 'string' || typeof item === 'number') return String(item);
    if (isRecord(item)) {
      for (const key of ['name', 'label', 'id']) {
        if (typeof item[key] === 'string') return item[key] as string;
      }
    }
    return JSON.stringify(item);
  });
}

export interface MagnitudePoint {
  magnitude: number;
  label: string | null;
}

function asPoint(item: unknown): MagnitudePoint | null {
  if (typeof item === 'number' && Number.isFinite(item)) return { magnitude: item, label: null };
  if (!isRecord(item)) return null;
  const magKey = ['magnitude', 'mag', 'abs', 'value'].find((key) => typeof item[key] === 'number');
  if (!magKey || typeof item[magKey] !== 'number') return null;
  const labelKey = ['t', 'height', 'imaginary'].find((key) => typeof item[key] === 'number' || typeof item[key] === 'string');
  const label = labelKey ? String(item[labelKey]) : null;
  return { magnitude: item[magKey] as number, label };
}

/** Magnitudes only. Returns null when the response has no magnitude series. */
export function extractMagnitudes(data: unknown): MagnitudePoint[] | null {
  if (Array.isArray(data)) {
    const points = data.map(asPoint);
    return points.every((p): p is MagnitudePoint => p !== null) ? points : null;
  }
  if (!isRecord(data)) return null;
  if (Array.isArray(data.magnitudes)) {
    if (!data.magnitudes.every((n) => typeof n === 'number' && Number.isFinite(n))) return null;
    const labels = Array.isArray(data.heights) ? data.heights : Array.isArray(data.t) ? data.t : null;
    return data.magnitudes.map((magnitude, i) => ({
      magnitude: magnitude as number,
      label: labels && (typeof labels[i] === 'number' || typeof labels[i] === 'string') ? String(labels[i]) : null,
    }));
  }
  for (const key of ['zeros', 'points']) {
    if (!Array.isArray(data[key])) continue;
    const points = (data[key] as unknown[]).map(asPoint);
    if (points.length > 0 && points.every((p): p is MagnitudePoint => p !== null)) return points;
  }
  return null;
}

export function statementsFrom(data: unknown): { status: 'list' | 'absent' | 'not-list'; items: unknown[] } {
  return listFrom(data, ['statements', 'atlas', 'entries', 'facts']);
}

export function scenarioKey(item: unknown): string | null {
  if (typeof item === 'string' && item.length > 0) return item;
  if (!isRecord(item)) return null;
  for (const key of ['id', 'scenario', 'name']) {
    if (typeof item[key] === 'string' && (item[key] as string).length > 0) return item[key] as string;
  }
  return null;
}

export function hashOf(data: unknown): string {
  if (!isRecord(data)) return 'not in response';
  for (const key of ['hash', 'specSha256', 'sha256', 'recordHash']) {
    if (key in data) return showField(data, key);
  }
  for (const nest of ['record', 'experiment']) {
    if (isRecord(data[nest])) {
      const inner = hashOf(data[nest]);
      if (inner !== 'not in response') return inner;
    }
  }
  return 'not in response';
}

export function passFailOf(data: unknown): string {
  const rec = recordOf(data);
  if (!rec) return 'not in response';
  if ('status' in rec) return showField(rec, 'status');
  if (typeof rec.ok === 'boolean') return rec.ok ? 'pass' : 'fail';
  if (typeof rec.pass === 'boolean') return rec.pass ? 'pass' : 'fail';
  return 'not in response';
}

export function recordOf(data: unknown): Record<string, unknown> | null {
  if (!isRecord(data)) return null;
  if ('status' in data || 'specSha256' in data || 'hash' in data || 'negativeResult' in data) return data;
  if (isRecord(data.record)) return data.record;
  if (isRecord(data.experiment)) return data.experiment;
  return data;
}

export function refusalOf(data: unknown): string | null {
  const rec = recordOf(data);
  if (!rec) return null;
  if (typeof rec.negativeResult === 'string' && rec.negativeResult.length > 0) return rec.negativeResult;
  if (typeof rec.error === 'string' && rec.error.length > 0) return rec.error;
  return null;
}
