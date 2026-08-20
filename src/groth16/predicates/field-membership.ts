import { CircuitBuilder, type CircuitWire } from '../circuit-builder';
import type { R1CS } from '../r1cs';
import { poseidonHashGadget, poseidonMerkleRootGadget } from '../gadgets/poseidon';
import type { PoseidonParams } from '../../poseidon/poseidon';
import type { FieldThresholdScalar } from './field-threshold';

/**
 * Set-membership predicate circuit: prove that a passport field's HIDDEN
 * value is a member of a PUBLISHED allow-list, without revealing which
 * member.
 *
 * Statement (public inputs, same COUNT as the threshold circuit so the
 * VK-parameterized on-chain policy code is unchanged):
 *   poseidonRoot  the passport's anchored salted field-tree root (tree v2)
 *   fieldKey      the source field's id
 *   setRoot       root of the published membership set (membership-set.ts)
 *   isCompliant   constrained to 1 in-circuit (a membership proof exists
 *                 only for members; there is no "provably not a member" here)
 *
 * Private witness: value, per-slot salt (tree v2 is REQUIRED: membership's
 * flagship field cellChemistry is a v2 string slot), the passport-tree
 * inclusion path, and the set-tree inclusion path. Both inclusions constrain
 * the SAME value wire, which is the whole point.
 */

export interface FieldMembershipPredicateConfig {
  params: PoseidonParams;
  treeDepth: number;
  setTreeDepth: number;
  prefix?: string;
}

export interface FieldMembershipWitnessInput {
  poseidonRoot: FieldThresholdScalar;
  fieldKey: FieldThresholdScalar;
  setRoot: FieldThresholdScalar;
  value: FieldThresholdScalar;
  salt: FieldThresholdScalar;
  siblings: readonly FieldThresholdScalar[];
  pathBits: readonly FieldThresholdScalar[];
  setSiblings: readonly FieldThresholdScalar[];
  setPathBits: readonly FieldThresholdScalar[];
}

export interface FieldMembershipPredicateCircuit {
  config: Required<FieldMembershipPredicateConfig>;
  builder: CircuitBuilder;
  r1cs: R1CS;
  publicWires: {
    poseidonRoot: CircuitWire;
    fieldKey: CircuitWire;
    setRoot: CircuitWire;
    isCompliant: CircuitWire;
  };
  privateWires: {
    value: CircuitWire;
    salt: CircuitWire;
    siblings: CircuitWire[];
    pathBits: CircuitWire[];
    setSiblings: CircuitWire[];
    setPathBits: CircuitWire[];
  };
  witness(input: FieldMembershipWitnessInput): bigint[];
}

function assertShape(config: FieldMembershipPredicateConfig): Required<FieldMembershipPredicateConfig> {
  if (!Number.isSafeInteger(config.treeDepth) || config.treeDepth < 1) {
    throw new Error(`treeDepth must be a positive safe integer, got ${config.treeDepth}`);
  }
  if (!Number.isSafeInteger(config.setTreeDepth) || config.setTreeDepth < 1) {
    throw new Error(`setTreeDepth must be a positive safe integer, got ${config.setTreeDepth}`);
  }
  return { ...config, prefix: config.prefix ?? 'field_membership' };
}

export function buildFieldMembershipPredicateCircuit(
  input: FieldMembershipPredicateConfig,
): FieldMembershipPredicateCircuit {
  const config = assertShape(input);
  const builder = new CircuitBuilder();

  const poseidonRoot = builder.publicInput('poseidonRoot');
  const fieldKey = builder.publicInput('fieldKey');
  const setRoot = builder.publicInput('setRoot');
  const isCompliant = builder.publicInput('isCompliant');

  const value = builder.privateInput('value');
  const salt = builder.privateInput(`${config.prefix}_salt`);
  const siblings = Array.from(
    { length: config.treeDepth },
    (_, i) => builder.privateInput(`${config.prefix}_sibling_${i}`),
  );
  const pathBits = Array.from(
    { length: config.treeDepth },
    (_, i) => builder.privateInput(`${config.prefix}_path_bit_${i}`),
  );
  const setSiblings = Array.from(
    { length: config.setTreeDepth },
    (_, i) => builder.privateInput(`${config.prefix}_set_sibling_${i}`),
  );
  const setPathBits = Array.from(
    { length: config.setTreeDepth },
    (_, i) => builder.privateInput(`${config.prefix}_set_path_bit_${i}`),
  );

  // Passport tree (v2 salted leaf): H(H(fieldKey, value), salt) folds to poseidonRoot.
  const innerLeaf = poseidonHashGadget(builder, config.params, fieldKey, value, {
    prefix: `${config.prefix}_leaf`,
  });
  const leaf = poseidonHashGadget(builder, config.params, innerLeaf, salt, {
    prefix: `${config.prefix}_salted_leaf`,
  });
  const computedRoot = poseidonMerkleRootGadget(builder, config.params, leaf, siblings, pathBits, {
    prefix: `${config.prefix}_merkle`,
  });
  builder.assertEqual(computedRoot, poseidonRoot);

  // Set tree: H(value, 0) folds to setRoot over the SAME value wire.
  const setLeaf = poseidonHashGadget(builder, config.params, value, 0n, {
    prefix: `${config.prefix}_set_leaf`,
  });
  const computedSetRoot = poseidonMerkleRootGadget(builder, config.params, setLeaf, setSiblings, setPathBits, {
    prefix: `${config.prefix}_set_merkle`,
  });
  builder.assertEqual(computedSetRoot, setRoot);

  // Membership has no negative form: the public claim is always 1.
  builder.assertEqual(isCompliant, 1n);

  const r1cs = builder.build();
  return {
    config,
    builder,
    r1cs,
    publicWires: { poseidonRoot, fieldKey, setRoot, isCompliant },
    privateWires: { value, salt, siblings, pathBits, setSiblings, setPathBits },
    witness(witnessInput: FieldMembershipWitnessInput): bigint[] {
      if (witnessInput.siblings.length !== config.treeDepth) {
        throw new Error(`expected ${config.treeDepth} siblings, got ${witnessInput.siblings.length}`);
      }
      if (witnessInput.pathBits.length !== config.treeDepth) {
        throw new Error(`expected ${config.treeDepth} path bits, got ${witnessInput.pathBits.length}`);
      }
      if (witnessInput.setSiblings.length !== config.setTreeDepth) {
        throw new Error(`expected ${config.setTreeDepth} set siblings, got ${witnessInput.setSiblings.length}`);
      }
      if (witnessInput.setPathBits.length !== config.setTreeDepth) {
        throw new Error(`expected ${config.setTreeDepth} set path bits, got ${witnessInput.setPathBits.length}`);
      }
      const values: Record<string, FieldThresholdScalar> = {
        poseidonRoot: witnessInput.poseidonRoot,
        fieldKey: witnessInput.fieldKey,
        setRoot: witnessInput.setRoot,
        isCompliant: 1n,
        value: witnessInput.value,
        [salt.name]: witnessInput.salt,
      };
      for (const [i, sibling] of witnessInput.siblings.entries()) values[siblings[i].name] = sibling;
      for (const [i, pathBit] of witnessInput.pathBits.entries()) values[pathBits[i].name] = pathBit;
      for (const [i, sibling] of witnessInput.setSiblings.entries()) values[setSiblings[i].name] = sibling;
      for (const [i, pathBit] of witnessInput.setPathBits.entries()) values[setPathBits[i].name] = pathBit;
      return builder.witness(values);
    },
  };
}
