/**
 * Resource-bounded check of the Lean model.
 * Not part of `npm test`. `lake clean` would make that suite rebuild from scratch.
 * Arguments are fixed. This script does not accept a file path or a shell command.
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import {
  readFormalCatalog,
  runAxiomAudit,
  runCleanLeanBuild,
  runInvalidLeanFixtures,
  unreviewedTheorems,
} from './formal-catalog.ts';

const root = readFileSync(path.resolve(import.meta.dirname, '../../../formal/VvpFoundations/VvpFoundations.lean'), 'utf8');
assert.equal(root.includes('fixtures'), false);
assert.equal(root.includes('audit'), false);
assert.equal(root.includes('PrintAxioms'), false);

const catalog = readFormalCatalog();
assert.equal(catalog.theorems.length, 26);
assert.equal(catalog.sorryCount, 0);
assert.equal(catalog.vacuousCount, 0);
assert.equal(catalog.refinesImplementation, false);
assert.equal(catalog.formallyVerified, false);
assert.equal(catalog.proofClass, 'abstract-model');
assert.equal(catalog.implementationProof, false);
assert.equal(catalog.empiricalTest, false);
assert.equal(catalog.computationalAssumption, false);
assert.deepEqual(unreviewedTheorems(catalog), []);
for (const theorem of catalog.theorems) {
  assert.equal(theorem.kind, 'abstract-model');
  assert.equal(theorem.conformance, 'not-checked');
  assert.equal(theorem.vacuous, false);
  assert.equal(theorem.statement.startsWith('theorem '), true);
  assert.equal(theorem.assumptions.startsWith('no assumption'), false);
}
const byName = new Map(catalog.theorems.map((theorem) => [theorem.name, theorem]));
assert.deepEqual(byName.get('draft_only_registration')?.sourceProofMentions, ['legal_iff']);
assert.deepEqual(byName.get('successor_is_unique')?.sourceProofMentions, ['legal_iff']);
assert.deepEqual(byName.get('different_lists_differ')?.sourceProofMentions, ['length_prefix_injective']);
const narrow = catalog.theorems.filter((theorem) => theorem.narrow).map((theorem) => theorem.name);
console.log(`catalog ${catalog.theorems.length} theorems, ${narrow.length} narrow, vacuous ${catalog.vacuousCount}`);

const invalid = runInvalidLeanFixtures();
console.log(JSON.stringify(invalid, null, 2));
assert.equal(invalid.pass, true);
assert.equal(invalid.refinesImplementation, false);
assert.equal(invalid.userCommandAccepted, false);
const fixture = new Map(invalid.fixtures.map((row) => [row.file, row]));
const oneEqTwo = fixture.get('OneEqTwo.lean');
const sorryHole = fixture.get('SorryHole.lean');
const trueHole = fixture.get('TrueHole.lean');
assert.ok(oneEqTwo && sorryHole && trueHole);
assert.equal(oneEqTwo.leanAccepted, false);
assert.equal(oneEqTwo.rejectedBy, 'lean-error');
assert.equal(sorryHole.sorryInSource, true);
assert.equal(sorryHole.rejectedBy, sorryHole.leanAccepted ? 'sorry-in-source' : 'lean-error');
assert.equal(trueHole.theoremOfTrue, true);
assert.equal(trueHole.rejectedBy, trueHole.leanAccepted ? 'theorem-of-true' : 'lean-error');

const cleaned = runCleanLeanBuild();
console.log(JSON.stringify({
  pass: cleaned.pass,
  exitCode: cleaned.exitCode,
  timedOut: cleaned.timedOut,
  theoremCount: cleaned.theoremCount,
  sorryCount: cleaned.sorryCount,
  refinesImplementation: cleaned.refinesImplementation,
  elapsedMs: cleaned.elapsedMs,
  negativeResult: cleaned.negativeResult,
  stdoutTail: cleaned.stdoutTail,
  stderrTail: cleaned.stderrTail,
}, null, 2));
assert.equal(cleaned.pass, true);
assert.equal(cleaned.exitCode, 0);
assert.equal(cleaned.theoremCount, 26);
assert.equal(cleaned.refinesImplementation, false);

const axioms = runAxiomAudit();
console.log(axioms.lines.join('\n'));
console.log(JSON.stringify({
  pass: axioms.pass,
  exitCode: axioms.exitCode,
  sorryAx: axioms.sorryAx,
  timedOut: axioms.timedOut,
  refinesImplementation: axioms.refinesImplementation,
  userCommandAccepted: axioms.userCommandAccepted,
  negativeResult: axioms.negativeResult,
}, null, 2));
assert.equal(axioms.pass, true);
assert.equal(axioms.sorryAx, false);
assert.equal(axioms.refinesImplementation, false);
assert.equal(axioms.userCommandAccepted, false);
assert.equal(axioms.lines.length >= 26, true);
console.log('formal qualification passed');
