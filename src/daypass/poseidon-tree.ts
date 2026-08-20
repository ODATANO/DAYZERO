import { blake2b } from '@noble/hashes/blake2';
import {
  buildPoseidonFieldTree,
  type PoseidonFieldProof,
  type PoseidonFieldTree,
  type PoseidonFieldTreeConfig,
  type PoseidonFieldTreeValue,
  type PoseidonFieldTreeValues,
} from '../poseidon/field-tree';
import { poseidonHash } from '../poseidon/poseidon';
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
    innerLeaves: tree.innerLeaves,
    salts: tree.salts,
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

// --- Tree v2: salted leaves + string slots -----------------------------------
//
// v2 fixes the offline dictionary attack on the public poseidonRoot (leaves
// over small value domains were deterministic) and adds STRING slots so
// set-membership claims (e.g. cellChemistry) become provable. Every leaf,
// including empty slots, is H(H(fieldKey, value), salt_i) with a per-slot
// salt derived from a per-version 32-byte seed. The seed is the OPENING of
// the commitment: it is stored with the anchor, never published, and
// rebuilding the same root requires the same seed. NIGHTGATE shipped the
// Midnight equivalent as v4 salted leaves in 0.16.0.

/** v2 registry: the 9 numeric slots plus cellChemistry as a string slot. */
export const DAYPASS_PROVABLE_FIELDS_V2 = [
  ...DAYPASS_PROVABLE_FIELDS,
  'cellChemistry',
] as const;

export type DaypassProvableFieldV2 = typeof DAYPASS_PROVABLE_FIELDS_V2[number];

export const DAYPASS_STRING_FIELDS_V2 = ['cellChemistry'] as const;

export type DaypassValuesV2 =
  Partial<Record<DaypassProvableFieldV2, PoseidonFieldTreeValue>> & Record<string, PoseidonFieldTreeValue>;

/** String slot value: first 31 bytes of blake2b-256(utf8(value)), unsigned BE
 * (the same 31-byte rule as daypassFieldKeyFe, always below the BLS12-381
 * scalar field prime). */
export function daypassStringValueFe(value: string): bigint {
  const hash = blake2b(value, { dkLen: 32 });
  return bytesToBigIntBE(hash.slice(0, 31));
}

/** Per-version seed scalar from the 32-byte hex saltSeed: first 31 bytes,
 * unsigned BE (same reduction-free 31-byte rule as the field keys). */
export function daypassSeedFe(saltSeedHex: string): bigint {
  const clean = String(saltSeedHex ?? '').replace(/^0x/, '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new Error('saltSeed must be 32 bytes of hex (64 characters)');
  }
  const bytes = new Uint8Array(32);
  for (let i = 0; i < 32; i++) bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return bytesToBigIntBE(bytes.slice(0, 31));
}

/** Per-slot salt: Poseidon(seedFe, slotIndex). */
export function daypassSlotSalt(seedFe: bigint, index: number): bigint {
  if (!Number.isSafeInteger(index) || index < 0) throw new Error(`slot index must be a non-negative integer, got ${index}`);
  return poseidonHash(POSEIDON_BLS12_381_T3, seedFe, BigInt(index));
}

/** Encode a v2 value map: string slots become their digest scalars, numeric
 * slots pass through for the generic tree's decimal parsing. */
export function encodeDaypassValuesV2(values: DaypassValuesV2): Record<string, PoseidonFieldTreeValue> {
  const out: Record<string, PoseidonFieldTreeValue> = { ...values };
  for (const field of DAYPASS_STRING_FIELDS_V2) {
    const raw = out[field];
    if (raw == null || raw === '') {
      delete out[field];
    } else if (typeof raw === 'string' && !/^\d+$/.test(raw)) {
      out[field] = daypassStringValueFe(raw);
    }
    // a decimal string or bigint is taken as an ALREADY-ENCODED digest scalar
  }
  return out;
}

export const DAYPASS_POSEIDON_TREE_CONFIG_V2_BASE: Omit<PoseidonFieldTreeConfig<DaypassProvableFieldV2>, 'slotSalt'> = {
  params: POSEIDON_BLS12_381_T3,
  fields: DAYPASS_PROVABLE_FIELDS_V2,
  depth: DAYPASS_POSEIDON_TREE_DEPTH,
  fieldKey: daypassFieldKeyFe,
  // string digests exceed uint64; the field prime is the only hard bound in v2
  maxValue: POSEIDON_BLS12_381_T3.prime - 1n,
};

export interface DaypassPoseidonProofV2 extends PoseidonFieldProof<DaypassProvableFieldV2> {
  fieldKeyFe: bigint;
  /** Always present in v2: the per-slot salt (private witness). */
  salt: bigint;
}

export interface DaypassPoseidonTreeV2 extends Omit<PoseidonFieldTree<DaypassProvableFieldV2>, 'proofFor'> {
  proofFor(fieldName: string): DaypassPoseidonProofV2 | null;
}

export function buildDaypassPoseidonTreeV2(values: DaypassValuesV2, saltSeedHex: string): DaypassPoseidonTreeV2 {
  const seedFe = daypassSeedFe(saltSeedHex);
  const tree = buildPoseidonFieldTree(
    { ...DAYPASS_POSEIDON_TREE_CONFIG_V2_BASE, slotSalt: (i) => daypassSlotSalt(seedFe, i) },
    encodeDaypassValuesV2(values),
  );
  return {
    root: tree.root,
    levels: tree.levels,
    innerLeaves: tree.innerLeaves,
    salts: tree.salts,
    proofFor(fieldName: string): DaypassPoseidonProofV2 | null {
      const proof = tree.proofFor(fieldName);
      if (!proof || proof.salt === undefined) return null;
      return { ...proof, fieldKeyFe: proof.fieldKey, salt: proof.salt };
    },
  };
}

export function daypassPoseidonRootV2(values: DaypassValuesV2, saltSeedHex: string): bigint {
  return buildDaypassPoseidonTreeV2(values, saltSeedHex).root;
}

/** v2 slot index of a field name, or -1 for names outside the registry. */
export function daypassSlotIndexV2(fieldName: string): number {
  return DAYPASS_PROVABLE_FIELDS_V2.indexOf(fieldName as DaypassProvableFieldV2);
}

/** Allowed-slot bitmask over the v2 registry (bit i set = slot i may change). */
export function daypassAllowedMaskV2(fields: readonly string[]): bigint {
  let mask = 0n;
  for (const field of fields) {
    const index = daypassSlotIndexV2(field);
    if (index < 0) throw new Error(`unknown provable field: ${field}`);
    mask |= 1n << BigInt(index);
  }
  return mask;
}
