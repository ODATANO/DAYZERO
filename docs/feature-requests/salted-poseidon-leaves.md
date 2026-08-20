# FR: Salted field-tree leaves (tree v2)

Status: proposed (2026-08-20)
Requested by: DAYPASS (privacy fix; NIGHTGATE shipped the Midnight
equivalent, v4 salted leaves, in 0.16.0)

## Problem

DAYPASS's field trees are UNSALTED, in both layers:

- the blake2b content-root tree (Track A): an inclusion proof handed to a
  partner exposes the SIBLING leaf hashes; field keys are publicly derivable
  (`blake2b256(fieldName)`) and the value domains are small (percentages,
  cycle counts, scaled x1000), so every sibling leaf is dictionary-testable.
  Disclosing ONE field therefore leaks bounded guesses at the others.
- the Poseidon tree (Track B): the zk proof itself reveals nothing, but the
  poseidonRoot is public in the anchor metadata. Anyone can brute-force
  candidate value combinations offline against the root because
  `leaf = H(fieldKey, value)` is deterministic. With 9 slots of small
  domains this is a realistic dictionary attack on the WHOLE panel.

NIGHTGATE 0.16.0 fixed the same leak on Midnight: every leaf carries a
per-slot salt derived from a per-version seed, the seed is the OPENING of the
anchor (stored with the version, never published).

## What

Tree v2 for both layers, derived from ONE per-version 32-byte `saltSeed`:

- `slotSalt(seed, i)`: per-slot salt derivation. Poseidon layer:
  `salt_i = Poseidon(seedScalar, i)`. blake2b layer:
  `salt_i = blake2b256("daypass/slot-salt/v2" || seed || u64be(i))`.
- Poseidon leaf v2: `H(fieldKey, value, salt_i)` (t=4 sponge or two-step
  absorb; pick one and pin it), empty leaf `H(emptyKey, 0, salt_i)` so absent
  slots are salted too.
- blake2b leaf v2: `blake2b256("daypass/leaf/v2" || fieldKey || value_u64be
  || salt_i)`; the generic tree walk in `@odatano/dpp-sdk/merkle` is hasher
  agnostic and needs no change; `FieldMerkleProof` gains a `salt` field
  (64-hex) that the verifier folds in.
- All predicate circuits (threshold, and the proposed membership +
  cross-root) take the salt as PRIVATE witness per opened leaf.

Consequences DAYPASS must honour (mirror of the NIGHTGATE lessons):
- rebuilding a tree for a proof requires the SAME seed the anchor used, so
  the seed is persisted with the passport AND with every archived version
  (losing it makes that version unprovable),
- the seed must never appear in any service projection or response
  (NIGHTPASS excludes it from BOTH service views; verify with a view check),
- a fresh seed per version; reattest mints a new seed.

## Why in DAYZERO

The Poseidon leaf encoding, the salt derivation, the circuit witnesses and
the CRS/policy/registry updates are platform work. DAYPASS contributes
persistence (new `contentSaltSeed` column + per-version columns), the two
proof lanes passing the salt through, and the re-anchor round.

## Breaking / migration

Every root changes. This is a coordinated breaking release:

- new policy generation (v2-salted policyIds) next to the old ones; old
  tokens keep verifying against their historical policies,
- DAYPASS re-anchor round (the checkpointed `scripts/reanchor-v2.mts`
  pattern from the payload-v2 migration applies 1:1),
- bundle with `set-membership-predicate.md`'s string-slot extension so the
  fleet pays ONE re-anchor round for both tree changes.

## Acceptance

- Differential test: TS salt/leaf derivation vs the in-circuit gadget.
- Golden vectors: same values + different seeds -> different roots; proof
  with the wrong seed fails at proving; sibling hashes are not reproducible
  without the seed.
- Live preview run: reattest under v2 tree, threshold proof with salt
  witness verifies, portable verifier extended (salt rides in the exported
  merkle proof, never the seed).
