import { CircuitBuilder, type CircuitWire } from '../circuit-builder';
import type { R1CS } from '../r1cs';
import { invFr, modFr } from '../r1cs';
import { poseidonHashGadget } from '../gadgets/poseidon';
import type { PoseidonParams } from '../../poseidon/poseidon';
import type { FieldThresholdScalar } from './field-threshold';

/**
 * Cross-root version-comparison predicate circuit: prove a statement about
 * the RELATION between two anchored versions of the same passport, without
 * revealing any field value.
 *
 *   Integrity (upper bound):  outside the allowed slot mask, no slot changed
 *                             between version A and version B.
 *   Transition (lower bound): at least minChanged slots DID change.
 *
 * Together they pin a version bump from both sides: "spec untouched AND the
 * measurements actually moved". minChanged = 0 is a pure integrity claim.
 *
 * Statement (public inputs, same COUNT as the threshold circuit so the
 * VK-parameterized on-chain policy code is unchanged):
 *   poseidonRootA   the OLDER version's salted field-tree root (tree v2)
 *   poseidonRootB   the CURRENT version's salted field-tree root
 *   comparisonSpec  the packed claim parameters:
 *                     spec = allowedMask * 2^16 + minChanged
 *                   with allowedMask a bitmask over the 2^depth slots
 *                   (bit i set = slot i MAY change) and minChanged < 2^16.
 *                   The packing is opened in-circuit by bit decomposition,
 *                   so the datum value is self-describing for verifiers.
 *   isCompliant     constrained to 1 (a comparison proof only exists when
 *                   both bounds hold; there is no negative form)
 *
 * The (A, B) ORDER is part of the claim: swapping the roots changes the
 * public inputs and therefore the token commitment.
 *
 * Private witness: the full OPENINGS of both trees at the pre-salt level,
 * i.e. per slot the inner leaf (emptyLeaf or H(fieldKey, value)) and the
 * per-slot salt. Salted leaves themselves cannot be compared across
 * versions (each version has its own salt seed, so even unchanged values
 * produce different leaf hashes), which is why the circuit opens one level
 * below the salt. The roots bind the witnessed openings: any second opening
 * of the same leaf is a Poseidon collision. Values and salt seeds never
 * enter the circuit; "slot i changed" is inner-leaf inequality, which under
 * collision resistance coincides with value inequality.
 */

export const FIELD_COMPARISON_MIN_CHANGED_BITS = 16;

export interface FieldComparisonPredicateConfig {
  params: PoseidonParams;
  treeDepth: number;
  prefix?: string;
}

export interface FieldComparisonWitnessInput {
  poseidonRootA: FieldThresholdScalar;
  poseidonRootB: FieldThresholdScalar;
  allowedMask: bigint;
  minChanged: number;
  innerLeavesA: readonly FieldThresholdScalar[];
  saltsA: readonly FieldThresholdScalar[];
  innerLeavesB: readonly FieldThresholdScalar[];
  saltsB: readonly FieldThresholdScalar[];
}

export interface FieldComparisonPredicateCircuit {
  config: Required<FieldComparisonPredicateConfig>;
  leafCount: number;
  builder: CircuitBuilder;
  r1cs: R1CS;
  publicWires: {
    poseidonRootA: CircuitWire;
    poseidonRootB: CircuitWire;
    comparisonSpec: CircuitWire;
    isCompliant: CircuitWire;
  };
  privateWires: {
    innerLeavesA: CircuitWire[];
    saltsA: CircuitWire[];
    innerLeavesB: CircuitWire[];
    saltsB: CircuitWire[];
  };
  witness(input: FieldComparisonWitnessInput): bigint[];
}

/** Pack (allowedMask, minChanged) into the single public spec scalar. */
export function comparisonSpecFromMask(allowedMask: bigint, minChanged: number, leafCount: number): bigint {
  if (allowedMask < 0n || allowedMask >= 1n << BigInt(leafCount)) {
    throw new Error(`allowedMask must fit ${leafCount} slot bits`);
  }
  if (!Number.isSafeInteger(minChanged) || minChanged < 0 || minChanged >= 1 << FIELD_COMPARISON_MIN_CHANGED_BITS) {
    throw new Error(`minChanged must be an integer in [0, ${(1 << FIELD_COMPARISON_MIN_CHANGED_BITS) - 1}]`);
  }
  return (allowedMask << BigInt(FIELD_COMPARISON_MIN_CHANGED_BITS)) + BigInt(minChanged);
}

/** Open a public spec scalar back into (allowedMask, minChanged). */
export function comparisonSpecToMask(spec: bigint, leafCount: number): { allowedMask: bigint; minChanged: number } {
  const kMod = 1n << BigInt(FIELD_COMPARISON_MIN_CHANGED_BITS);
  if (spec < 0n || spec >= kMod << BigInt(leafCount)) {
    throw new Error(`comparisonSpec out of range for ${leafCount} slots`);
  }
  return { allowedMask: spec >> BigInt(FIELD_COMPARISON_MIN_CHANGED_BITS), minChanged: Number(spec % kMod) };
}

function assertShape(config: FieldComparisonPredicateConfig): Required<FieldComparisonPredicateConfig> {
  if (!Number.isSafeInteger(config.treeDepth) || config.treeDepth < 1 || config.treeDepth > 8) {
    throw new Error(`treeDepth must be a safe integer in [1, 8], got ${config.treeDepth}`);
  }
  return { ...config, prefix: config.prefix ?? 'field_comparison' };
}

/** Fold a full leaf layer to the tree root (all leaves witnessed, no paths). */
function fullTreeRootGadget(
  builder: CircuitBuilder,
  params: PoseidonParams,
  leaves: CircuitWire[],
  prefix: string,
): CircuitWire {
  let level: CircuitWire[] = leaves;
  let depth = 0;
  while (level.length > 1) {
    const next: CircuitWire[] = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(poseidonHashGadget(builder, params, level[i], level[i + 1], {
        prefix: `${prefix}_d${depth}_n${i / 2}`,
      }));
    }
    level = next;
    depth++;
  }
  return level[0];
}

export function buildFieldComparisonPredicateCircuit(
  input: FieldComparisonPredicateConfig,
): FieldComparisonPredicateCircuit {
  const config = assertShape(input);
  const leafCount = 1 << config.treeDepth;
  const builder = new CircuitBuilder();

  const poseidonRootA = builder.publicInput('poseidonRootA');
  const poseidonRootB = builder.publicInput('poseidonRootB');
  const comparisonSpec = builder.publicInput('comparisonSpec');
  const isCompliant = builder.publicInput('isCompliant');

  const innerLeavesA = Array.from({ length: leafCount }, (_, i) => builder.privateInput(`${config.prefix}_inner_a_${i}`));
  const saltsA = Array.from({ length: leafCount }, (_, i) => builder.privateInput(`${config.prefix}_salt_a_${i}`));
  const innerLeavesB = Array.from({ length: leafCount }, (_, i) => builder.privateInput(`${config.prefix}_inner_b_${i}`));
  const saltsB = Array.from({ length: leafCount }, (_, i) => builder.privateInput(`${config.prefix}_salt_b_${i}`));

  // Both roots recomputed from the witnessed openings (full-tree folds).
  const saltedA = innerLeavesA.map((inner, i) => poseidonHashGadget(builder, config.params, inner, saltsA[i], {
    prefix: `${config.prefix}_leaf_a_${i}`,
  }));
  const saltedB = innerLeavesB.map((inner, i) => poseidonHashGadget(builder, config.params, inner, saltsB[i], {
    prefix: `${config.prefix}_leaf_b_${i}`,
  }));
  builder.assertEqual(fullTreeRootGadget(builder, config.params, saltedA, `${config.prefix}_tree_a`), poseidonRootA);
  builder.assertEqual(fullTreeRootGadget(builder, config.params, saltedB, `${config.prefix}_tree_b`), poseidonRootB);

  // Open the packed spec: low 16 bits = minChanged, then one mask bit per slot.
  const specBits = builder.decomposeBits(
    comparisonSpec,
    FIELD_COMPARISON_MIN_CHANGED_BITS + leafCount,
    `${config.prefix}_spec`,
  );
  const maskBits = specBits.slice(FIELD_COMPARISON_MIN_CHANGED_BITS);
  const minChanged = builder.add(
    ...specBits.slice(0, FIELD_COMPARISON_MIN_CHANGED_BITS).map((bit, i) => builder.term(bit, 1n << BigInt(i))),
  );

  // changed_i = 1 iff the inner leaves differ (iszero gadget on the diff).
  const changed: CircuitWire[] = [];
  for (let i = 0; i < leafCount; i++) {
    const diff = builder.sub(innerLeavesA[i], innerLeavesB[i]);
    const inv = builder.computedAux(`${config.prefix}_diff_inv_${i}`, (assignment) => {
      const a = assignment[innerLeavesA[i].id];
      const b = assignment[innerLeavesB[i].id];
      const d = modFr(a - b);
      return d === 0n ? 0n : invFr(d);
    });
    const isChanged = builder.mul(diff, inv, `${config.prefix}_changed_${i}`);
    builder.constraint(diff, builder.sub(1n, isChanged), 0n);
    // Integrity bound: outside the mask nothing changed. This also forces
    // changed_i = maskBit_i * changed_i, so the plain sum below only counts
    // in-mask changes.
    builder.constraint(builder.sub(1n, maskBits[i]), isChanged, 0n);
    changed.push(isChanged);
  }

  // Transition bound: sum of in-mask changes >= minChanged.
  const changedCount = builder.add(...changed);
  const meetsMinimum = builder.isGreaterOrEqualBounded(
    changedCount,
    minChanged,
    FIELD_COMPARISON_MIN_CHANGED_BITS,
    `${config.prefix}_count`,
  );
  builder.assertEqual(meetsMinimum, 1n);

  // A comparison claim has no negative form: the public claim is always 1.
  builder.assertEqual(isCompliant, 1n);

  const r1cs = builder.build();
  return {
    config,
    leafCount,
    builder,
    r1cs,
    publicWires: { poseidonRootA, poseidonRootB, comparisonSpec, isCompliant },
    privateWires: { innerLeavesA, saltsA, innerLeavesB, saltsB },
    witness(witnessInput: FieldComparisonWitnessInput): bigint[] {
      for (const [label, list] of [
        ['innerLeavesA', witnessInput.innerLeavesA],
        ['saltsA', witnessInput.saltsA],
        ['innerLeavesB', witnessInput.innerLeavesB],
        ['saltsB', witnessInput.saltsB],
      ] as const) {
        if (list.length !== leafCount) {
          throw new Error(`expected ${leafCount} ${label}, got ${list.length}`);
        }
      }
      const spec = comparisonSpecFromMask(witnessInput.allowedMask, witnessInput.minChanged, leafCount);
      const values: Record<string, FieldThresholdScalar> = {
        poseidonRootA: witnessInput.poseidonRootA,
        poseidonRootB: witnessInput.poseidonRootB,
        comparisonSpec: spec,
        isCompliant: 1n,
      };
      for (const [i, inner] of witnessInput.innerLeavesA.entries()) values[innerLeavesA[i].name] = inner;
      for (const [i, salt] of witnessInput.saltsA.entries()) values[saltsA[i].name] = salt;
      for (const [i, inner] of witnessInput.innerLeavesB.entries()) values[innerLeavesB[i].name] = inner;
      for (const [i, salt] of witnessInput.saltsB.entries()) values[saltsB[i].name] = salt;
      return builder.witness(values);
    },
  };
}
