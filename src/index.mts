/**
 * @file src/index.mts
 * @description Generic Awesome-OS Label & Categorical Integrity Capability
 * (`io.github.awesome-os.cap-labels`).
 *
 * Inspired by categorical-integrity research (schema pinning, strict recoding,
 * import cross-tab verification, relabel/swap/rotation forensics, and signed
 * recode manifests) for both general catalog pipelines and forensic post-mortem
 * analysis. Zero external dependencies, `erasableSyntaxOnly` TypeScript.
 */
import { createHash } from 'node:crypto';

export interface LabelEntry {
  code: string;
  label: string;
  description?: string;
  deprecated?: boolean;
  order?: number;
}

export interface DualDigest {
  sha256: string;
  sha3_256: string;
}

export interface PinnedLabelSchema {
  schemaVersion: 1;
  id: string;
  name: string;
  entries: LabelEntry[];
  codeToLabel: Record<string, string>;
  labelToCode: Record<string, string>;
  digest: DualDigest;
}

export interface RecodeRule {
  from: string;
  to: string;
  reason?: string;
}

export interface GuardRecodeOptions {
  allowMerge?: boolean;
  allowPassThrough?: boolean;
}

export interface GuardRecodeResult {
  ok: boolean;
  values: string[];
  appliedCounts: Record<string, number>;
  inputDigest: DualDigest;
  outputDigest: DualDigest;
  errors: string[];
}

export interface LabelAuditFinding {
  kind:
    | 'unknown-code'
    | 'missing-expected-label'
    | 'count-mismatch'
    | 'case-or-whitespace-drift';
  key: string;
  expected?: string | number;
  observed?: string | number;
  message: string;
}

export interface LabelAuditReport {
  ok: boolean;
  schemaId: string;
  totalObserved: number;
  frequencies: Record<string, number>;
  findings: LabelAuditFinding[];
}

export interface RelabelSwapCycle {
  cycle: string[];
  mapping: Record<string, string>;
  matchedCounts: Record<string, number>;
}

export interface RelabelForensicsReport {
  suspiciousSwapDetected: boolean;
  exactMultisetMatch: boolean;
  unchangedLabels: string[];
  mismatchedLabels: string[];
  cycles: RelabelSwapCycle[];
  summary: string;
}

export interface LabelSealer {
  sign: (payload: string, algorithm?: string) => Promise<{
    algorithm: string;
    keyId?: string;
    signature: string;
  }>;
  verify: (payload: string, signature: string, algorithm?: string) => Promise<boolean>;
}

export interface RecodeManifest {
  schemaVersion: 1;
  kind: 'awesome-os.label-recode-manifest';
  schemaId: string;
  schemaDigest: DualDigest;
  rules: RecodeRule[];
  inputDigest: DualDigest;
  outputDigest: DualDigest;
  appliedCounts: Record<string, number>;
  manifestDigest: DualDigest;
  signature?: {
    provider: string;
    algorithm: string;
    keyId?: string;
    value: string;
  };
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`;
}

export function computeDualDigest(input: string | Uint8Array): DualDigest {
  const buf = typeof input === 'string' ? Buffer.from(input, 'utf8') : input;
  return {
    sha256: createHash('sha256').update(buf).digest('hex'),
    sha3_256: createHash('sha3-256').update(buf).digest('hex'),
  };
}

/**
 * Pins an immutable categorical label schema with bidirectional uniqueness checks
 * and a dual SHA-256 + SHA3-256 digest.
 */
export function pinLabelSchema(
  id: string,
  name: string,
  entries: readonly LabelEntry[],
): PinnedLabelSchema {
  if (!id.trim()) throw new Error('Label schema id must be non-empty.');
  if (entries.length === 0) throw new Error('Label schema must define at least one entry.');

  const codeToLabel: Record<string, string> = {};
  const labelToCode: Record<string, string> = {};
  const normalized: LabelEntry[] = [];

  for (const entry of entries) {
    const code = entry.code;
    const label = entry.label;
    if (!code || !label) {
      throw new Error(`Label entry must have non-empty code and label (got ${JSON.stringify(entry)})`);
    }
    if (Object.hasOwn(codeToLabel, code)) {
      throw new Error(`Duplicate label code "${code}" in schema "${id}".`);
    }
    if (Object.hasOwn(labelToCode, label)) {
      throw new Error(`Duplicate canonical label "${label}" in schema "${id}" (codes "${labelToCode[label]}" and "${code}").`);
    }
    codeToLabel[code] = label;
    labelToCode[label] = code;
    normalized.push({
      code,
      label,
      ...(entry.description !== undefined ? { description: entry.description } : {}),
      ...(entry.deprecated !== undefined ? { deprecated: entry.deprecated } : {}),
      ...(entry.order !== undefined ? { order: entry.order } : {}),
    });
  }

  normalized.sort((a, b) => (a.order ?? Number.MAX_SAFE_INTEGER) - (b.order ?? Number.MAX_SAFE_INTEGER) || a.code.localeCompare(b.code));
  const payload = canonicalJson({ id, name, entries: normalized });
  return {
    schemaVersion: 1,
    id,
    name,
    entries: normalized,
    codeToLabel,
    labelToCode,
    digest: computeDualDigest(payload),
  };
}

/**
 * Strictly recodes categorical values using an explicit rule map.
 * Refuses unmapped values, silent drops, and accidental target merges unless
 * explicitly enabled via `allowMerge: true`.
 */
export function guardRecode(
  values: readonly string[],
  rules: readonly RecodeRule[],
  options: GuardRecodeOptions = {},
): GuardRecodeResult {
  const errors: string[] = [];
  const ruleMap = new Map<string, string>();
  const targetOwners = new Map<string, string[]>();

  for (const r of rules) {
    if (ruleMap.has(r.from)) {
      errors.push(`Duplicate recode rule for source value "${r.from}".`);
      continue;
    }
    ruleMap.set(r.from, r.to);
    const owners = targetOwners.get(r.to) ?? [];
    owners.push(r.from);
    targetOwners.set(r.to, owners);
  }

  if (!options.allowMerge) {
    for (const [target, sources] of targetOwners.entries()) {
      if (sources.length > 1) {
        errors.push(
          `Accidental merge onto "${target}" from [${sources.join(', ')}]; set allowMerge=true if intentional.`,
        );
      }
    }
  }

  const out: string[] = [];
  const appliedCounts: Record<string, number> = {};
  const unmapped = new Set<string>();

  for (const v of values) {
    if (ruleMap.has(v)) {
      const mapped = ruleMap.get(v)!;
      out.push(mapped);
      appliedCounts[mapped] = (appliedCounts[mapped] ?? 0) + 1;
    } else if (options.allowPassThrough) {
      out.push(v);
      appliedCounts[v] = (appliedCounts[v] ?? 0) + 1;
    } else {
      unmapped.add(v);
    }
  }

  for (const u of [...unmapped].sort()) {
    errors.push(`Unmapped categorical value "${u}" refused by guardRecode().`);
  }

  return {
    ok: errors.length === 0,
    values: errors.length === 0 ? out : [],
    appliedCounts,
    inputDigest: computeDualDigest(canonicalJson(values)),
    outputDigest: computeDualDigest(canonicalJson(errors.length === 0 ? out : [])),
    errors,
  };
}

/**
 * Audits observed categorical values (codes or labels) against a pinned schema
 * and optional expected codebook frequency table.
 */
export function auditLabels(
  schema: PinnedLabelSchema,
  observedValues: readonly string[],
  expectedCounts?: Record<string, number>,
): LabelAuditReport {
  const findings: LabelAuditFinding[] = [];
  const frequencies: Record<string, number> = {};
  const normalizedLookup = new Map<string, string>();
  for (const entry of schema.entries) {
    normalizedLookup.set(entry.code.trim().toLowerCase(), entry.code);
    normalizedLookup.set(entry.label.trim().toLowerCase(), entry.code);
  }

  for (const raw of observedValues) {
    frequencies[raw] = (frequencies[raw] ?? 0) + 1;
    if (Object.hasOwn(schema.codeToLabel, raw) || Object.hasOwn(schema.labelToCode, raw)) {
      continue;
    }
    const norm = raw.trim().toLowerCase();
    if (normalizedLookup.has(norm)) {
      const canonicalCode = normalizedLookup.get(norm)!;
      findings.push({
        kind: 'case-or-whitespace-drift',
        key: raw,
        expected: canonicalCode,
        observed: raw,
        message: `Value "${raw}" matches "${canonicalCode}" only after trimming/lowercasing.`,
      });
    } else {
      findings.push({
        kind: 'unknown-code',
        key: raw,
        observed: raw,
        message: `Value "${raw}" is not defined in pinned schema "${schema.id}".`,
      });
    }
  }

  if (expectedCounts) {
    for (const [labelOrCode, expected] of Object.entries(expectedCounts)) {
      const observed = frequencies[labelOrCode] ?? 0;
      if (observed === 0 && expected > 0) {
        findings.push({
          kind: 'missing-expected-label',
          key: labelOrCode,
          expected,
          observed: 0,
          message: `Expected label "${labelOrCode}" (${expected}) is completely missing from observed data.`,
        });
      } else if (observed !== expected) {
        findings.push({
          kind: 'count-mismatch',
          key: labelOrCode,
          expected,
          observed,
          message: `Count mismatch for "${labelOrCode}": expected ${expected}, observed ${observed}.`,
        });
      }
    }
  }

  return {
    ok: findings.length === 0,
    schemaId: schema.id,
    totalObserved: observedValues.length,
    frequencies,
    findings,
  };
}

/**
 * Detects silent category swaps or rotations (e.g. `YES` ↔ `NO` flipped during
 * statistical import or ETL) by comparing baseline vs. observed frequency maps.
 */
export function relabelForensics(
  baselineCounts: Record<string, number>,
  observedCounts: Record<string, number>,
): RelabelForensicsReport {
  const keys = [...new Set([...Object.keys(baselineCounts), ...Object.keys(observedCounts)])].sort();
  const unchangedLabels: string[] = [];
  const mismatchedLabels: string[] = [];

  for (const k of keys) {
    if ((baselineCounts[k] ?? 0) === (observedCounts[k] ?? 0)) {
      unchangedLabels.push(k);
    } else {
      mismatchedLabels.push(k);
    }
  }

  const baseSorted = keys.map((k) => baselineCounts[k] ?? 0).sort((a, b) => a - b);
  const obsSorted = keys.map((k) => observedCounts[k] ?? 0).sort((a, b) => a - b);
  const exactMultisetMatch =
    baseSorted.length === obsSorted.length &&
    baseSorted.every((val, idx) => val === obsSorted[idx]);

  const cycles: RelabelSwapCycle[] = [];
  if (mismatchedLabels.length >= 2 && exactMultisetMatch) {
    // Group mismatched labels by frequency value and pair baseline -> observed uniquely when unambiguous
    const remainingObs = new Set(mismatchedLabels);
    const perm = new Map<string, string>();
    for (const bk of mismatchedLabels) {
      const bVal = baselineCounts[bk] ?? 0;
      const candidates = [...remainingObs].filter(
        (ok) => ok !== bk && (observedCounts[ok] ?? 0) === bVal,
      );
      if (candidates.length >= 1) {
        const chosen = candidates[0]!;
        perm.set(bk, chosen);
        remainingObs.delete(chosen);
      }
    }

    const visited = new Set<string>();
    for (const start of mismatchedLabels) {
      if (visited.has(start) || !perm.has(start)) continue;
      const cycle: string[] = [];
      const mapping: Record<string, string> = {};
      const matchedCounts: Record<string, number> = {};
      let cur: string | undefined = start;
      while (cur && !visited.has(cur)) {
        visited.add(cur);
        cycle.push(cur);
        const next = perm.get(cur);
        if (next) {
          mapping[cur] = next;
          matchedCounts[cur] = baselineCounts[cur] ?? 0;
        }
        cur = next;
      }
      if (cycle.length >= 2) {
        cycles.push({ cycle, mapping, matchedCounts });
      }
    }
  }

  const suspiciousSwapDetected = mismatchedLabels.length >= 2 && exactMultisetMatch;
  const summary = suspiciousSwapDetected
    ? `Detected exact frequency permutation across ${mismatchedLabels.length} labels (${cycles.map((c) => c.cycle.join(' -> ')).join('; ')}) — likely silent relabel/swap!`
    : mismatchedLabels.length === 0
      ? 'No categorical drift detected; baseline and observed frequency maps match identically.'
      : `Frequency drift detected on ${mismatchedLabels.length} labels without an exact permutation match.`;

  return {
    suspiciousSwapDetected,
    exactMultisetMatch,
    unchangedLabels,
    mismatchedLabels,
    cycles,
    summary,
  };
}

/**
 * Builds a canonical dual-hashed recode manifest (`SHA-256` + `SHA3-256`),
 * optionally signed via an injected post-quantum signer (`awesome-os/cap-noqtis`).
 */
export async function createRecodeManifest(
  schema: PinnedLabelSchema,
  rules: readonly RecodeRule[],
  result: GuardRecodeResult,
  sealer?: LabelSealer,
): Promise<RecodeManifest> {
  const core = {
    schemaVersion: 1 as const,
    kind: 'awesome-os.label-recode-manifest' as const,
    schemaId: schema.id,
    schemaDigest: schema.digest,
    rules: [...rules].sort((a, b) => a.from.localeCompare(b.from)),
    inputDigest: result.inputDigest,
    outputDigest: result.outputDigest,
    appliedCounts: result.appliedCounts,
  };
  const payload = canonicalJson(core);
  const manifestDigest = computeDualDigest(payload);
  const manifest: RecodeManifest = {
    ...core,
    manifestDigest,
  };

  if (sealer) {
    const sig = await sealer.sign(payload, 'ML-DSA-65');
    manifest.signature = {
      provider: 'io.github.awesome-os.cap-noqtis',
      algorithm: sig.algorithm,
      ...(sig.keyId ? { keyId: sig.keyId } : {}),
      value: sig.signature,
    };
  }

  return manifest;
}

/**
 * Verifies a recode manifest's canonical dual digest and (if present and a verifier
 * is provided) its post-quantum signature.
 */
export async function verifyRecodeManifest(
  manifest: RecodeManifest,
  verifier?: LabelSealer,
): Promise<{ ok: boolean; reason?: string }> {
  const core = {
    schemaVersion: manifest.schemaVersion,
    kind: manifest.kind,
    schemaId: manifest.schemaId,
    schemaDigest: manifest.schemaDigest,
    rules: manifest.rules,
    inputDigest: manifest.inputDigest,
    outputDigest: manifest.outputDigest,
    appliedCounts: manifest.appliedCounts,
  };
  const payload = canonicalJson(core);
  const expected = computeDualDigest(payload);
  if (
    expected.sha256 !== manifest.manifestDigest.sha256 ||
    expected.sha3_256 !== manifest.manifestDigest.sha3_256
  ) {
    return { ok: false, reason: 'Manifest dual digest mismatch (tampered payload).' };
  }
  if (manifest.signature && verifier) {
    const sigOk = await verifier.verify(
      payload,
      manifest.signature.value,
      manifest.signature.algorithm,
    );
    if (!sigOk) {
      return { ok: false, reason: 'Post-quantum signature verification failed.' };
    }
  }
  return { ok: true };
}
