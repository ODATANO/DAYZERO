import { blake2b } from '@noble/hashes/blake2';
import {
  buildPoseidonFieldTree,
  type PoseidonFieldProof,
  type PoseidonFieldTree,
  type PoseidonFieldTreeConfig,
  type PoseidonFieldTreeValue,
  type PoseidonFieldTreeValues,
} from '../poseidon/field-tree';
import { POSEIDON_BLS12_381_T3 } from '../poseidon/params-bls12-381-t3';

export const DAYPASS_PROVABLE_FIELDS = [
  'carbonFootprintKgCO2',
  'capacityKwh',
  'recycledContentPct',
  'cycleLife',
  'roundTripEfficiencyPct',
  'leadContentPpm',
  'recycledCoPct',
  'recycledLiPct',
  'recycledNiPct',
] as const;

export type DaypassProvableField = typeof DAYPASS_PROVABLE_FIELDS[number];

export const DAYPASS_POSEIDON_TREE_DEPTH = 4;
export const DAYPASS_POSEIDON_LEAF_COUNT = 1 << DAYPASS_POSEIDON_TREE_DEPTH;
export const DAYPASS_MAX_SCALED_VALUE = 0xffffffffffffffffn;

export type DaypassScaledValue = PoseidonFieldTreeValue;
export type DaypassScaledValues = PoseidonFieldTreeValues<DaypassProvableField>;

export interface DaypassPoseidonProof extends PoseidonFieldProof<DaypassProvableField> {
  /** DAYPASS circuit/public-input name for `fieldKey`. */
  fieldKeyFe: bigint;
}

export interface DaypassPoseidonTree extends Omit<PoseidonFieldTree<DaypassProvableField>, 'proofFor'> {
  proofFor(fieldName: string): DaypassPoseidonProof | null;
}

function bytesToBigIntBE(bytes: Uint8Array): bigint {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) + BigInt(b);
  return n;
}

/** DAYPASS field id: first 31 bytes of blake2b-256(fieldName), unsigned big-endian. */
export function daypassFieldKeyFe(fieldName: string): bigint {
  // noble/hashes utf8-encodes string input itself (identical to TextEncoder).
  const hash = blake2b(fieldName, { dkLen: 32 });
  return bytesToBigIntBE(hash.slice(0, 31));
}

export const DAYPASS_POSEIDON_TREE_CONFIG: PoseidonFieldTreeConfig<DaypassProvableField> = {
  params: POSEIDON_BLS12_381_T3,
  fields: DAYPASS_PROVABLE_FIELDS,
  depth: DAYPASS_POSEIDON_TREE_DEPTH,
  fieldKey: daypassFieldKeyFe,
  maxValue: DAYPASS_MAX_SCALED_VALUE,
};

export function buildDaypassPoseidonTree(values: DaypassScaledValues): DaypassPoseidonTree {
  const tree = buildPoseidonFieldTree(DAYPASS_POSEIDON_TREE_CONFIG, values);
  return {
    root: tree.root,
    levels: tree.levels,
    proofFor(fieldName: string): DaypassPoseidonProof | null {
      const proof = tree.proofFor(fieldName);
      return proof ? { ...proof, fieldKeyFe: proof.fieldKey } : null;
    },
  };
}

export function daypassPoseidonRoot(values: DaypassScaledValues): bigint {
  return buildDaypassPoseidonTree(values).root;
}

export function emptyDaypassPoseidonRoot(): bigint {
  return buildDaypassPoseidonTree({}).root;
}
