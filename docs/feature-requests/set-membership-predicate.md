# FR: Set-membership predicate (`fieldMembership`)

Status: proposed (2026-08-20)
Requested by: DAYPASS (NIGHTPASS parity; NIGHTGATE shipped the Midnight
equivalent, `proveFieldMembership`, in 0.15.0)

## What

A third predicate family next to `lessOrEqual` / `greaterOrEqual`: prove that
a passport field's HIDDEN value is a member of a PUBLISHED allow-list, without
revealing which member. The canonical DAYPASS use case is
`cellChemistry IN (NMC-811, NMC-622, LFP, ...)`: the chemistry stays
confidential, the buyer learns only "it is one of the accepted chemistries".

NIGHTPASS proves this on Midnight against a set root committed on-chain; the
claim key embeds `(fieldKey, setRoot)`. DAYPASS should mint a predicate token
whose Groth16 proof verifies the same statement on Cardano.

## Why in DAYZERO

The circuit, the CRS setup, the Aiken verifier policy and the validator
registry entry are platform capability, exactly like the threshold predicates.
DAYPASS only contributes the preset (which fields are membership-provable and
the published claim-set catalog, which already lives in
`@odatano/dpp-sdk/battery/claim-sets`: id, label, ordered values, max 32
entries).

## Design sketch

### Statement

Public inputs:
- `poseidonRoot` (the passport's anchored field-tree root),
- `fieldKey` (Poseidon field key of the source field),
- `setRoot` (root of the published allow-list),
- `isCompliant` (1).

Private witness:
- `value` (the field's leaf value),
- `siblings` + `pathBits` (inclusion of `(fieldKey, value)` in `poseidonRoot`,
  same gadget as `field-threshold.ts`),
- `setSiblings` + `setPathBits` (inclusion of `value` in `setRoot`).

Constraint: BOTH merkle inclusions hold over the SAME `value` wire. No range
comparison needed.

### Set encoding

- A membership set is a fixed-depth Poseidon tree (suggest depth 5 = 32 slots,
  matching the SDK's `MAX_SET_VALUES`), leaves = Poseidon over the ENCODED set
  value, empty slots = a domain-separated empty leaf.
- String values (cellChemistry) must be mapped into the field: suggest
  `valueScalar = bytesToField(blake2b-256(utf8(value)))` reduced mod p, with
  the SAME encoding used for the passport tree's string leaves (see the open
  question below).
- The set root derivation MUST be published and deterministic so any verifier
  can recompute it from the catalog (NIGHTGATE exports its rule as
  `@odatano/nightgate/set-root`; DAYZERO should export
  `buildMembershipSetRoot(values)` analogously and DAYPASS pins it with golden
  vectors).

### Open question: string leaves in the passport tree

The DAYPASS Poseidon field tree currently holds NUMERIC leaves only
(`parseFieldValue` rejects non-decimal input) and the DAYPASS registry is the
9-slot numeric panel. Membership over `cellChemistry` therefore needs one of:

1. extend the passport tree with string slots (leaf = Poseidon over the
   digest-scalar of the exact string), a breaking tree change that DAYPASS
   must coordinate with a re-anchor round (it can ride the same round as the
   salted-leaves FR), or
2. membership over numeric fields only as a first step (no tree change, but
   misses the flagship chemistry use case).

Recommendation: 1, bundled with `salted-poseidon-leaves.md` so DAYPASS pays
the re-anchor round once.

### Surface

- `buildFieldMembershipPredicateCircuit(config)` in
  `src/groth16/predicates/field-membership.ts` (mirror of field-threshold),
- CRS setup + artifact under `artifacts/` (reuse the ceremony flow;
  registry rebuild reuses committed setups as with the v2 policy rebuild),
- Aiken verifier policy `daypass-membership-policy` (same v2 name binding:
  asset name = blake2b_224 of the serialised datum; datum carries the public
  inputs incl. `setRoot`),
- sidecar: `/prove` accepts `op: 'membership'` with `setId`/`setValues`,
  `/health` lists the operator + scriptHash,
- validator registry entry (`verifier-policies.json`) for the new policyId.

## Acceptance

- Aiken differential test pinning the TS datum encoder against the on-chain
  derivation (as for policy v2).
- Golden vectors: set catalog -> setRoot, proof accepts a member, REJECTS a
  non-member and a member of a DIFFERENT set (setRoot mismatch).
- One live preview mint through the DAYPASS lane (proof token carries
  setRoot; portable verifier extended to recompute the set root from the
  published catalog).
