# FR: Cross-root version proofs (integrity + transition)

Status: SHIPPED locally in 0.3.0 (2026-08-20), with two deviations from the
sketch below that both simplify the on-chain side:

1. **4 public inputs instead of 5.** `allowedMask` and `minChanged` are
   packed into ONE public scalar `comparisonSpec = mask * 2^16 + minChanged`
   and opened in-circuit by bit decomposition. The datum stays
   `[rootA, rootB, spec, 1]`, so the VK-parameterized policy code is
   UNCHANGED (no 6-IC variant, no datum-builder fork); `comparison@v2` is a
   plain registry entry with its own VK/policyId. The spec value is
   self-describing for any verifier (`comparisonSpecToMask`).
2. **Openings at the inner-leaf level, not value level.** Salted leaves are
   incomparable across versions (each version has its own seed), so the
   witness is per slot the PRE-SALT inner leaf (`emptyLeaf` or
   `H(fieldKey, value)`) plus the salt; the roots bind the openings (any
   second opening is a Poseidon collision) and "slot changed" is inner-leaf
   inequality. Values and salt seeds never enter the circuit, which also
   cuts the constraint count roughly in half versus deriving salts from the
   seeds in-circuit.

Surface as sketched otherwise: `buildFieldComparisonPredicateCircuit`
(`src/groth16/predicates/field-comparison.ts`), `proveDaypassComparison`,
sidecar `/prove` op `comparison`, registry entry `comparison@v2`. The
DAYPASS side (`proveVersionIntegrity` over the PassportAnchorVersions
archive) landed in the same round.

---

Original request:
Requested by: DAYPASS (NIGHTPASS parity; NIGHTGATE shipped the Midnight
equivalent, `proveDocumentComparison`, in 0.16.x)

## What

Prove a statement about the RELATION between two anchored versions of the
same passport, without revealing any field value:

1. **Integrity (upper bound):** "outside an allowed slot mask, nothing
   changed between version A and version B". Answers "the specification was
   not touched by this update".
2. **Transition (lower bound):** "at least k slots inside the mask DID
   change". Answers "the telemetry update was a real measurement, not a
   re-timestamp".

Each bound alone is weak (the upper bound is satisfied by a re-timestamp, the
lower bound by noise); together they pin a version bump from both sides:
"spec untouched AND the measurements actually moved". NIGHTPASS proves both
claims in one batch tx on Midnight; DAYPASS should mint the equivalent
predicate token(s) on Cardano.

## Why in DAYZERO

This is a new circuit family plus policy plus registry work. DAYPASS
contributes only the mask vocabulary (field names -> slot indices; the mask
algebra is small and should live in `@odatano/dpp-sdk` so both apps share it).

## Design sketch

### Statement

Public inputs:
- `poseidonRootA` (older version), `poseidonRootB` (current version); the
  (A, B) ORDER is part of the claim,
- `allowedMask` (bitmask over the tree's slots, as a field element),
- `minChanged` (k; 0 for a pure integrity claim),
- `isCompliant` (1).

Private witness: the FULL leaf openings of both trees (2 x 2^depth leaf
values; for depth 4 that is 32 field elements) plus, once salted leaves land,
both salt seeds.

Constraints:
- recompute rootA and rootB from the witnessed leaves (two full-tree Poseidon
  folds, no sibling paths needed since all leaves are witnessed),
- for every slot i with mask bit 0: `leafA[i] == leafB[i]`,
- `sum(mask bit 1 and leafA[i] != leafB[i]) >= minChanged` (inequality via
  the existing comparison gadgets on the count).

### Sizing

Two full depth-4 Poseidon tree folds dominate: 2 x 15 internal hashes plus
16 leaf hashes each, roughly 4-5x the constraint count of the threshold
circuit. This stays FAR below NIGHTGATE's 38.5 MB cross-root prover key
because the tree is Poseidon-native and only depth 4; expect the largest CRS
in the registry but still practical for the sidecar. Measure before
committing to a ceremony.

### Versioned-root availability (DAYPASS side, for context)

The proof needs the OPENING of version A. DAYPASS keeps only the current
payloadCipher today; the DAYPASS upgrade plan adds an anchor-version archive
(old cipher + old poseidon openings travel into the version row), mirroring
NIGHTPASS's `PassportAnchorVersions`. Without that archive the proof is only
possible for (previous, current) while both are reconstructable.

### Surface

- `buildCrossRootComparisonCircuit(config)` in
  `src/groth16/predicates/cross-root.ts`,
- one policy `daypass-comparison-policy` (v2 name binding; datum carries
  rootA, rootB, mask, minChanged),
- sidecar `/prove` op `comparison` taking both value maps (or both openings)
  plus mask + minChanged,
- registry entry; portable verifier learns to check the datum roots against
  the two anchor txs (A's root from its archived anchor metadata, B's from
  the current one, both label 1155).

## Acceptance

- Golden vectors: unchanged-outside-mask true/false cases, k boundary (k
  changed slots pass, k+1 required fails), SWAPPED (A, B) order fails.
- Live preview run mirroring the NIGHTPASS proof of 2026-08-17: telemetry
  tick -> reattest -> one comparison mint proving "specs untouched AND >= 2
  measured slots moved", plus honest negatives.
