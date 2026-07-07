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
}

export interface FieldThresholdPredicateWitnessInput {
  poseidonRoot: FieldThresholdScalar;
  fieldKey: FieldThresholdScalar;
  value: FieldThresholdScalar;
  threshold: FieldThresholdScalar;
  isCompliant?: FieldThresholdScalar | boolean;
  siblings: readonly FieldThresholdScalar[];
  pathBits: readonly FieldThresholdScalar[];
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
  return { ...config, prefix: config.prefix ?? 'field_threshold' };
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
  const siblings = Array.from(
    { length: config.treeDepth },
    (_, i) => builder.privateInput(`${config.prefix}_sibling_${i}`),
  );
  const pathBits = Array.from(
    { length: config.treeDepth },
    (_, i) => builder.privateInput(`${config.prefix}_path_bit_${i}`),
  );

  const leaf = poseidonHashGadget(builder, config.params, fieldKey, value, {
    prefix: `${config.prefix}_leaf`,
  });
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
    privateWires: { value, siblings, pathBits },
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
      for (const [i, sibling] of witnessInput.siblings.entries()) values[siblings[i].name] = sibling;
      for (const [i, pathBit] of witnessInput.pathBits.entries()) values[pathBits[i].name] = pathBit;
      return builder.witness(values);
    },
  };
}
