import { poseidonHash } from './poseidon';
import type { PoseidonParams } from './poseidon';

export type PoseidonFieldTreeValue = bigint | number | string | null | undefined;
export type PoseidonFieldTreeValues<FieldName extends string = string> =
  Partial<Record<FieldName, PoseidonFieldTreeValue>> & Record<string, PoseidonFieldTreeValue>;

export interface PoseidonFieldTreeConfig<FieldName extends string = string> {
  params: PoseidonParams;
  fields: readonly FieldName[];
  depth: number;
  fieldKey: (fieldName: FieldName) => bigint;
  emptyLeaf?: bigint;
  minValue?: bigint;
  maxValue?: bigint;
  maxDepth?: number;
}

export interface PoseidonFieldProof<FieldName extends string = string> {
  fieldName: FieldName;
  leafValue: bigint;
  fieldKey: bigint;
  siblings: bigint[];
  /** Position of the current node at each level: 0 = left, 1 = right. */
  pathBits: number[];
}

export interface PoseidonFieldTree<FieldName extends string = string> {
  root: bigint;
  levels: bigint[][];
  proofFor(fieldName: FieldName | string): PoseidonFieldProof<FieldName> | null;
}

function assertFieldTreeConfig<FieldName extends string>(config: PoseidonFieldTreeConfig<FieldName>): void {
  const maxDepth = config.maxDepth ?? 20;
  if (!Number.isSafeInteger(config.depth) || config.depth < 0 || config.depth > maxDepth) {
    throw new Error(`depth must be a safe integer in [0, ${maxDepth}], got ${config.depth}`);
  }
  const leafCount = 2 ** config.depth;
  if (config.fields.length > leafCount) {
    throw new Error(`too many fields for depth ${config.depth}: ${config.fields.length} > ${leafCount}`);
  }
}

function parseFieldValue(
  fieldName: string,
  raw: PoseidonFieldTreeValue,
  minValue: bigint,
  maxValue: bigint,
): bigint | undefined {
  if (raw == null || raw === '') return undefined;
  let value: bigint;
  if (typeof raw === 'bigint') {
    value = raw;
  } else if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw)) throw new Error(`${fieldName} must be a safe integer`);
    value = BigInt(raw);
  } else {
    if (!/^\d+$/.test(raw)) throw new Error(`${fieldName} must be a decimal integer`);
    value = BigInt(raw);
  }
  if (value < minValue || value > maxValue) {
    throw new Error(`${fieldName} value out of range`);
  }
  return value;
}

export function buildPoseidonFieldTree<FieldName extends string>(
  config: PoseidonFieldTreeConfig<FieldName>,
  values: PoseidonFieldTreeValues<FieldName>,
): PoseidonFieldTree<FieldName> {
  assertFieldTreeConfig(config);
  const leafCount = 2 ** config.depth;
  const fieldSet = new Set<string>(config.fields);
  const minValue = config.minValue ?? 0n;
  const maxValue = config.maxValue ?? config.params.prime - 1n;
  const normalized = new Map<FieldName, bigint>();
  for (const field of config.fields) {
    const value = parseFieldValue(field, values[field], minValue, maxValue);
    if (value !== undefined) normalized.set(field, value);
  }

  const emptyLeaf = config.emptyLeaf ?? poseidonHash(config.params, 0n, 0n);
  const levels: bigint[][] = [[]];
  for (let i = 0; i < leafCount; i++) {
    const field = config.fields[i];
    const value = field === undefined ? undefined : normalized.get(field);
    levels[0].push(value === undefined ? emptyLeaf : poseidonHash(config.params, config.fieldKey(field), value));
  }

  for (let d = 0; d < config.depth; d++) {
    const prev = levels[d];
    const next: bigint[] = [];
    for (let i = 0; i < prev.length; i += 2) {
      next.push(poseidonHash(config.params, prev[i], prev[i + 1]));
    }
    levels.push(next);
  }

  return {
    root: levels[config.depth][0],
    levels,
    proofFor(fieldName: FieldName | string): PoseidonFieldProof<FieldName> | null {
      if (!fieldSet.has(fieldName)) return null;
      const field = fieldName as FieldName;
      const leafValue = normalized.get(field);
      if (leafValue === undefined) return null;
      const siblings: bigint[] = [];
      const pathBits: number[] = [];
      let node = config.fields.indexOf(field);
      for (let d = 0; d < config.depth; d++) {
        const bit = node & 1;
        pathBits.push(bit);
        siblings.push(levels[d][bit === 0 ? node + 1 : node - 1]);
        node = Math.floor(node / 2);
      }
      return { fieldName: field, leafValue, fieldKey: config.fieldKey(field), siblings, pathBits };
    },
  };
}
