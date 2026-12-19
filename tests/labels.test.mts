/**
 * @file tests/labels.test.mts
 * @description Unit tests for `awesome-os/cap-labels` categorical integrity primitives.
 */
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  auditLabels,
  createRecodeManifest,
  guardRecode,
  pinLabelSchema,
  relabelForensics,
  verifyRecodeManifest,
} from '../src/index.mts';
import { capabilityManifest, createLabelsCapability } from '../src/capability.mts';

test('pinLabelSchema enforces uniqueness and computes deterministic dual digests', () => {
  const s1 = pinLabelSchema('disposition-v1', 'Case Disposition', [
    { code: '1', label: 'VERIFIED', order: 1 },
    { code: '2', label: 'PENDING', order: 2 },
    { code: '3', label: 'REJECTED', order: 3 },
  ]);
  const s2 = pinLabelSchema('disposition-v1', 'Case Disposition', [
    { code: '3', label: 'REJECTED', order: 3 },
    { code: '1', label: 'VERIFIED', order: 1 },
    { code: '2', label: 'PENDING', order: 2 },
  ]);
  assert.deepEqual(s1.digest, s2.digest);
  assert.match(s1.digest.sha256, /^[a-f0-9]{64}$/);
  assert.match(s1.digest.sha3_256, /^[a-f0-9]{64}$/);

  assert.throws(() =>
    pinLabelSchema('bad', 'Bad', [
      { code: '1', label: 'SAME' },
      { code: '2', label: 'SAME' },
    ]),
  );
});

test('guardRecode rejects unmapped values and accidental merges unless opted in', () => {
  const rules = [
    { from: '1', to: 'YES' },
    { from: '2', to: 'NO' },
  ];
  const ok = guardRecode(['1', '2', '1'], rules);
  assert.equal(ok.ok, true);
  assert.deepEqual(ok.values, ['YES', 'NO', 'YES']);
  assert.deepEqual(ok.appliedCounts, { YES: 2, NO: 1 });

  const unmapped = guardRecode(['1', '99'], rules);
  assert.equal(unmapped.ok, false);
  assert.ok(unmapped.errors.some((e) => e.includes('"99"')));

  const merge = guardRecode(['1', '2'], [
    { from: '1', to: 'FLAG' },
    { from: '2', to: 'FLAG' },
  ]);
  assert.equal(merge.ok, false);
  assert.ok(merge.errors.some((e) => e.includes('Accidental merge')));
});

test('auditLabels detects unknown codes, case/whitespace drift, and count mismatches', () => {
  const schema = pinLabelSchema('severity', 'Severity', [
    { code: 'L', label: 'LOW' },
    { code: 'H', label: 'HIGH' },
  ]);
  const report = auditLabels(schema, ['L', ' low ', 'CRITICAL'], { L: 2, H: 1 });
  assert.equal(report.ok, false);
  assert.ok(report.findings.some((f) => f.kind === 'case-or-whitespace-drift'));
  assert.ok(report.findings.some((f) => f.kind === 'unknown-code' && f.key === 'CRITICAL'));
  assert.ok(report.findings.some((f) => f.kind === 'missing-expected-label' && f.key === 'H'));
  assert.ok(report.findings.some((f) => f.kind === 'count-mismatch' && f.key === 'L'));
});

test('relabelForensics detects exact silent category swaps and rotations', () => {
  const swap = relabelForensics({ YES: 742, NO: 128, UNKNOWN: 15 }, { YES: 128, NO: 742, UNKNOWN: 15 });
  assert.equal(swap.suspiciousSwapDetected, true);
  assert.equal(swap.exactMultisetMatch, true);
  assert.ok(swap.cycles.length === 1);
  assert.deepEqual(swap.cycles[0]!.cycle.sort(), ['NO', 'YES']);

  const clean = relabelForensics({ YES: 742, NO: 128 }, { YES: 742, NO: 128 });
  assert.equal(clean.suspiciousSwapDetected, false);
});

test('createRecodeManifest and verifyRecodeManifest detect tampering and support cap-noqtis signer hook', async () => {
  const schema = pinLabelSchema('bin', 'Binary', [
    { code: '0', label: 'FALSE' },
    { code: '1', label: 'TRUE' },
  ]);
  const rules = [
    { from: '0', to: 'FALSE' },
    { from: '1', to: 'TRUE' },
  ];
  const rec = guardRecode(['0', '1', '1'], rules);
  const sealer = {
    sign: async (payload: string, alg = 'ML-DSA-65') => ({
      algorithm: alg,
      keyId: 'test-noqtis-key',
      signature: `sig:${payload.length}`,
    }),
    verify: async (payload: string, sig: string) => sig === `sig:${payload.length}`,
  };

  const manifest = await createRecodeManifest(schema, rules, rec, sealer);
  assert.equal(manifest.signature?.provider, 'io.github.awesome-os.cap-noqtis');
  assert.equal((await verifyRecodeManifest(manifest, sealer)).ok, true);

  const tampered = { ...manifest, appliedCounts: { FALSE: 999, TRUE: 0 } };
  assert.equal((await verifyRecodeManifest(tampered, sealer)).ok, false);

  assert.equal(capabilityManifest.id, 'io.github.awesome-os.cap-labels');
  const cap = createLabelsCapability();
  assert.equal(cap['labels.relabelForensics']({ A: 1, B: 2 }, { A: 2, B: 1 }).suspiciousSwapDetected, true);
});
