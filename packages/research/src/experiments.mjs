import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';

// Lab harness only. A seed is a fixture label, never key material.
// Refusing accessesLiveElection does not implement an election control.

function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function canonicalJson(value) {
  if (value === null) return 'null';
  if (typeof value === 'string' || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('non-finite number');
    return JSON.stringify(value);
  }
  if (typeof value === 'bigint') throw new TypeError('bigint is not JSON');
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  if (isPlainObject(value)) {
    const keys = Object.keys(value).sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`;
  }
  throw new TypeError('spec must be canonical JSON data');
}

function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) deepFreeze(child);
    Object.freeze(value);
  }
  return value;
}

function immutable(value) {
  return deepFreeze(structuredClone(value));
}

export function freezeSpec(spec) {
  const canonical = canonicalJson(spec);
  const digest = bytesToHex(sha256(new TextEncoder().encode(canonical)));
  return immutable({ sha256: digest, canonical });
}

function record(fields) {
  return immutable(fields);
}

export function runExperiment(spec, execute) {
  const startedAt = new Date().toISOString();
  if (!isPlainObject(spec)) {
    return record({
      status: 'fail',
      hypothesis: '',
      seed: null,
      result: null,
      negativeResult: 'refused: spec must be a plain object',
      startedAt,
      specSha256: null,
    });
  }

  let frozen;
  try {
    frozen = freezeSpec(spec);
  } catch (err) {
    return record({
      status: 'fail',
      hypothesis: typeof spec.hypothesis === 'string' ? spec.hypothesis : '',
      seed: null,
      result: null,
      negativeResult: `refused: spec is not canonically hashable (${err.message})`,
      startedAt,
      specSha256: null,
    });
  }

  const hypothesis = typeof spec.hypothesis === 'string' ? spec.hypothesis : '';
  if (hypothesis.length === 0) {
    return record({
      status: 'fail',
      hypothesis: '',
      seed: null,
      result: null,
      negativeResult: 'refused: hypothesis string is required',
      startedAt,
      specSha256: frozen.sha256,
    });
  }

  if (spec.accessesLiveElection === true) {
    return record({
      status: 'fail',
      hypothesis,
      seed: null,
      result: null,
      negativeResult: 'refused: spec.accessesLiveElection is true; this lab cannot touch a live election',
      startedAt,
      specSha256: frozen.sha256,
    });
  }

  if (spec.usesSeedForSecrets === true) {
    return record({
      status: 'fail',
      hypothesis,
      seed: null,
      result: null,
      negativeResult: 'refused: spec.usesSeedForSecrets is true; a seed is a fixture label only and must not be secret material',
      startedAt,
      specSha256: frozen.sha256,
    });
  }

  if (typeof execute !== 'function') {
    return record({
      status: 'fail',
      hypothesis,
      seed: Object.prototype.hasOwnProperty.call(spec, 'seed') ? spec.seed : null,
      result: null,
      negativeResult: 'refused: execute must be a function',
      startedAt,
      specSha256: frozen.sha256,
    });
  }

  try {
    const produced = execute(spec);
    const pass = isPlainObject(produced) && produced.pass === true;
    const negativeResult = pass
      ? ''
      : (isPlainObject(produced) && typeof produced.negativeResult === 'string' && produced.negativeResult.length > 0
        ? produced.negativeResult
        : 'execution reported failure');
    return record({
      status: pass ? 'pass' : 'fail',
      hypothesis,
      seed: Object.prototype.hasOwnProperty.call(spec, 'seed') ? spec.seed : null,
      result: produced === undefined ? null : produced,
      negativeResult,
      startedAt,
      specSha256: frozen.sha256,
    });
  } catch (err) {
    return record({
      status: 'fail',
      hypothesis,
      seed: Object.prototype.hasOwnProperty.call(spec, 'seed') ? spec.seed : null,
      result: null,
      negativeResult: err instanceof Error ? err.message : String(err),
      startedAt,
      specSha256: frozen.sha256,
    });
  }
}

export function compareHeldOut({ hypothesis, metric, baseline, candidate, lowerIsBetter = true } = {}) {
  if (typeof hypothesis !== 'string' || hypothesis.trim().length === 0) {
    throw new TypeError('compareHeldOut requires an explicit hypothesis string');
  }
  if (typeof metric !== 'string' || metric.trim().length === 0) {
    throw new TypeError('compareHeldOut requires a metric name');
  }
  if (typeof baseline !== 'number' || typeof candidate !== 'number' || !Number.isFinite(baseline) || !Number.isFinite(candidate)) {
    throw new TypeError('baseline and candidate must be finite numbers');
  }
  const delta = candidate - baseline;
  let relation;
  if (delta === 0) relation = 'tie';
  else if (lowerIsBetter) relation = delta < 0 ? 'candidate-better' : 'candidate-worse';
  else relation = delta > 0 ? 'candidate-better' : 'candidate-worse';
  let negativeResult = '';
  if (relation === 'candidate-worse') {
    negativeResult = `negative result: candidate did not beat baseline on held-out metric "${metric}"`;
  } else if (relation === 'tie') {
    negativeResult = `negative result: candidate tied baseline on held-out metric "${metric}"; no improvement`;
  }
  return immutable({
    hypothesis,
    metric,
    baseline,
    candidate,
    delta,
    lowerIsBetter: Boolean(lowerIsBetter),
    relation,
    negativeResult,
  });
}
