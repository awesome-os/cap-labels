# Awesome-OS Generic Label & Categorical Integrity Capability (`cap-labels`)

Zero-dependency TypeScript Native Capability (`io.github.awesome-os.cap-labels`) providing **schema pinning, strict recoding guards, relabel/swap/rotation forensics, and dual-hash recode manifests** for both general catalog pipelines and forensic post-mortem analysis (used by [`awesome-os/edition-forensic-lab`](https://github.com/awesome-os/edition-forensic-lab)).

Inspired by the categorical-integrity model in [`rmoriebricklayer`](https://rootcoder007.r-universe.dev/articles/rmoriebricklayer/categorical-integrity.html).

## Capabilities Provided

- `labels.pinSchema(id, name, entries)` — Pin a unique bidirectional `{ code ↔ label }` schema with dual `SHA-256` + `SHA3-256` digests.
- `labels.guardRecode(values, rules, opts)` — Strictly recode values; refuses unmapped inputs and accidental merges unless explicitly allowed.
- `labels.audit(schema, observed, expectedCounts?)` — Detect unknown codes, missing expected labels, count drift, and case/whitespace drift.
- `labels.relabelForensics(baselineCounts, observedCounts)` — Detect exact category swaps/rotations (e.g. `YES ↔ NO` flipped during import) via frequency multiset matching & cycle decomposition.
- `labels.createManifest(schema, rules, result, sealer?)` — Build a canonical dual-hashed recode manifest (optionally post-quantum signed via `awesome-os/cap-noqtis`).
- `labels.verifyManifest(manifest, verifier?)` — Verify canonical dual digests and optional signature.

## Commands

```bash
npm test               # Run categorical integrity test suite
npm run build:prebuilt # Compute SemVer-Triplet & pack OCI-CAS prebuilt
```

## License

Apache 2.0 (`Copyright 2027 AwesomeOs contributors`).
