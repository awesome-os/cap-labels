/**
 * @file src/capability.mts
 * @description Native Capability entrypoint (`io.github.awesome-os.cap-labels`).
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  auditLabels,
  createRecodeManifest,
  guardRecode,
  pinLabelSchema,
  relabelForensics,
  verifyRecodeManifest,
  type GuardRecodeOptions,
  type GuardRecodeResult,
  type LabelEntry,
  type LabelSealer,
  type PinnedLabelSchema,
  type RecodeManifest,
  type RecodeRule,
} from './index.mts';

export {
  auditLabels,
  createRecodeManifest,
  guardRecode,
  pinLabelSchema,
  relabelForensics,
  verifyRecodeManifest,
  type GuardRecodeOptions,
  type GuardRecodeResult,
  type LabelEntry,
  type LabelSealer,
  type PinnedLabelSchema,
  type RecodeManifest,
  type RecodeRule,
};

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

export const capabilityManifest = JSON.parse(
  readFileSync(join(root, 'manifest.json'), 'utf8'),
) as Record<string, unknown>;

export function createLabelsCapability() {
  return {
    'labels.pinSchema': (id: string, name: string, entries: readonly LabelEntry[]) =>
      pinLabelSchema(id, name, entries),
    'labels.guardRecode': (
      values: readonly string[],
      rules: readonly RecodeRule[],
      options?: GuardRecodeOptions,
    ) => guardRecode(values, rules, options),
    'labels.audit': (
      schema: PinnedLabelSchema,
      observedValues: readonly string[],
      expectedCounts?: Record<string, number>,
    ) => auditLabels(schema, observedValues, expectedCounts),
    'labels.relabelForensics': (
      baselineCounts: Record<string, number>,
      observedCounts: Record<string, number>,
    ) => relabelForensics(baselineCounts, observedCounts),
    'labels.createManifest': (
      schema: PinnedLabelSchema,
      rules: readonly RecodeRule[],
      result: GuardRecodeResult,
      sealer?: LabelSealer,
    ) => createRecodeManifest(schema, rules, result, sealer),
    'labels.verifyManifest': (manifest: RecodeManifest, verifier?: LabelSealer) =>
      verifyRecodeManifest(manifest, verifier),
  };
}
