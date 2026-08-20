import { CircuitBuilder, type CircuitWire } from '../circuit-builder';
import type { R1CS } from '../r1cs';
import { poseidonHashGadget, poseidonMerkleRootGadget } from '../gadgets/poseidon';
import type { PoseidonParams } from '../../poseidon/poseidon';

export type FieldThresholdOperator = 'lessOrEqual' | 'greaterOrEqual';
export type FieldThresholdScalar = bigint | number | string;

export interface FieldThresholdPredicateConfig {
  params: PoseidonParams;
  treeDepth: number;
  valueBits: number;
  op: FieldThresholdOperator;
  prefix?: string;
  /**
   * Salted leaves (tree v2): the leaf becomes H(H(fieldKey, value), salt)
   * with the salt as an additional PRIVATE input. Public inputs stay
   * identical, so the on-chain policy code is unchanged (only the VK, and
   * with it the policyId, differs).
   */
  salted?: boolean;
}

export interface FieldThresholdPredicateWitnessInput {
  poseidonRoot: FieldThresholdScalar;
  fieldKey: FieldThresholdScalar;
  value: FieldThresholdScalar;
  threshold: FieldThresholdScalar;
  isCompliant?: FieldThresholdScalar | boolean;
  siblings: readonly FieldThresholdScalar[];
  pathBits: readonly FieldThresholdScalar[];
  /** Required for salted circuits; rejected otherwise. */
  salt?: FieldThresholdScalar;
}

export interface FieldThresholdPredicateCircuit {
  config: Required<FieldThresholdPredicateConfig>;
  builder: CircuitBuilder;
  r1cs: R1CS;
  publicWires: {
    poseidonRoot: CircuitWire;
    fieldKey: CircuitWire;
    threshold: CircuitWire;
    isCompliant: CircuitWire;
  };
  privateWires: {
    value: CircuitWire;
    siblings: CircuitWire[];
    pathBits: CircuitWire[];
    /** Present on salted (v2) circuits only. */
    salt?: CircuitWire;
  };
  witness(input: FieldThresholdPredicateWitnessInput): bigint[];
}

function parseUnsigned(label: string, raw: FieldThresholdScalar): bigint {
  let value: bigint;
  if (typeof raw === 'bigint') {
    value = raw;
  } else if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw)) throw new Error(`${label} must be a safe integer`);
    value = BigInt(raw);
  } else {
    if (!/^\d+$/.test(raw)) throw new Error(`${label} must be a decimal integer`);
    value = BigInt(raw);
  }
  if (value < 0n) throw new Error(`${label} must be non-negative`);
  return value;
}

function compliantValue(raw: FieldThresholdScalar | boolean | undefined, computed: boolean): bigint {
  if (raw === undefined) return computed ? 1n : 0n;
  if (typeof raw === 'boolean') return raw ? 1n : 0n;
  const value = parseUnsigned('isCompliant', raw);
  if (value !== 0n && value !== 1n) throw new Error('isCompliant must be 0 or 1');
  return value;
}

function assertShape(config: FieldThresholdPredicateConfig): Required<FieldThresholdPredicateConfig> {
  if (!Number.isSafeInteger(config.treeDepth) || config.treeDepth < 0) {
    throw new Error(`treeDepth must be a non-negative safe integer, got ${config.treeDepth}`);
  }
  if (!Number.isSafeInteger(config.valueBits) || config.valueBits < 1) {
    throw new Error(`valueBits must be a positive safe integer, got ${config.valueBits}`);
  }
  if (config.op !== 'lessOrEqual' && config.op !== 'greaterOrEqual') {
    throw new Error(`unsupported threshold operator: ${config.op}`);
  }
  return { ...config, prefix: config.prefix ?? 'field_threshold', salted: config.salted ?? false };
}

export function normalizeFieldThresholdOperator(op: string): FieldThresholdOperator {
  if (op === 'lessOrEqual' || op === 'greaterOrEqual') return op;
  throw new Error(`unsupported threshold operator: ${op}`);
}

export function evaluateFieldThresholdPredicate(
  op: FieldThresholdOperator,
  value: FieldThresholdScalar,
  threshold: FieldThresholdScalar,
): boolean {
  const v = parseUnsigned('value', value);
  const t = parseUnsigned('threshold', threshold);
  return op === 'lessOrEqual' ? v <= t : v >= t;
}

export function buildFieldThresholdPredicateCircuit(
  input: FieldThresholdPredicateConfig,
): FieldThresholdPredicateCircuit {
  const config = assertShape(input);
  const builder = new CircuitBuilder();

  const poseidonRoot = builder.publicInput('poseidonRoot');
  const fieldKey = builder.publicInput('fieldKey');
  const threshold = builder.publicInput('threshold');
  const isCompliant = builder.publicInput('isCompliant');

  const value = builder.privateInput('value');
  const salt = config.salted ? builder.privateInput(`${config.prefix}_salt`) : null;
  const siblings = Array.from(
    { length: config.treeDepth },
    (_, i) => builder.privateInput(`${config.prefix}_sibling_${i}`),
  );
  const pathBits = Array.from(
    { length: config.treeDepth },
    (_, i) => builder.privateInput(`${config.prefix}_path_bit_${i}`),
  );

  const innerLeaf = poseidonHashGadget(builder, config.params, fieldKey, value, {
    prefix: `${config.prefix}_leaf`,
  });
  const leaf = salt
    ? poseidonHashGadget(builder, config.params, innerLeaf, salt, { prefix: `${config.prefix}_salted_leaf` })
    : innerLeaf;
  const computedRoot = poseidonMerkleRootGadget(builder, config.params, leaf, siblings, pathBits, {
    prefix: `${config.prefix}_merkle`,
  });
  builder.assertEqual(computedRoot, poseidonRoot);

  const comparison = config.op === 'lessOrEqual'
    ? builder.isLessOrEqualBounded(value, threshold, config.valueBits, `${config.prefix}_cmp`)
    : builder.isGreaterOrEqualBounded(value, threshold, config.valueBits, `${config.prefix}_cmp`);
  builder.assertEqual(comparison, isCompliant);

  const r1cs = builder.build();
  return {
    config,
    builder,
    r1cs,
    publicWires: { poseidonRoot, fieldKey, threshold, isCompliant },
    privateWires: { value, siblings, pathBits, ...(salt ? { salt } : {}) },
    witness(witnessInput: FieldThresholdPredicateWitnessInput): bigint[] {
      if (witnessInput.siblings.length !== config.treeDepth) {
        throw new Error(`expected ${config.treeDepth} siblings, got ${witnessInput.siblings.length}`);
      }
      if (witnessInput.pathBits.length !== config.treeDepth) {
        throw new Error(`expected ${config.treeDepth} path bits, got ${witnessInput.pathBits.length}`);
      }
      const isCompliantValue = compliantValue(
        witnessInput.isCompliant,
        evaluateFieldThresholdPredicate(config.op, witnessInput.value, witnessInput.threshold),
      );
      const values: Record<string, FieldThresholdScalar> = {
        poseidonRoot: witnessInput.poseidonRoot,
        fieldKey: witnessInput.fieldKey,
        threshold: witnessInput.threshold,
        isCompliant: isCompliantValue,
        value: witnessInput.value,
      };
      if (salt) {
        if (witnessInput.salt == null) throw new Error('salted circuit requires a salt witness');
        values[salt.name] = witnessInput.salt;
      } else if (witnessInput.salt != null) {
        throw new Error('unsalted circuit does not take a salt witness');
      }
      for (const [i, sibling] of witnessInput.siblings.entries()) values[siblings[i].name] = sibling;
      for (const [i, pathBit] of witnessInput.pathBits.entries()) values[pathBits[i].name] = pathBit;
      return builder.witness(values);
    },
  };
}
