import { poseidonHash } from '../poseidon/poseidon';
import { POSEIDON_BLS12_381_T3 } from '../poseidon/params-bls12-381-t3';
import { daypassStringValueFe } from './poseidon-tree';

/**
 * Canonical DAYPASS membership set tree: the published allow-list a
 * set-membership claim proves against ("field value is one of THESE, without
 * revealing which").
 *
 * Encoding rules (all pinned by tests; any change is a breaking claim-key
 * change):
 *   - value scalar: strings (non-decimal) hash via daypassStringValueFe (the
 *     SAME encoding as the passport tree's string slots, so one value wire
 *     satisfies both inclusion proofs in the circuit); decimal strings,
 *     numbers and bigints are taken as already-scaled integers,
 *   - set leaf: Poseidon(valueFe, 0); empty slot: Poseidon(0, 0),
 *   - depth 6 (64 slots, matching the catalog cap), values in CATALOG ORDER
 *     (the publisher's list order is part of the root),
 *   - nodes: Poseidon(left, right).
 *
 * The set is PUBLIC by design: any verifier recomputes the root from the
 * published value list. No salts here; hiding which member matched is the
 * circuit's job (the set path is private witness).
 */

export const DAYPASS_SET_TREE_DEPTH = 6;
export const DAYPASS_SET_MAX_VALUES = 1 << DAYPASS_SET_TREE_DEPTH; // 64

export type DaypassSetValue = string | number | bigint;

export function daypassSetValueFe(value: DaypassSetValue): bigint {
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value) || value < 0) throw new Error('numeric set values must be non-negative safe integers');
    return BigInt(value);
  }
  const s = String(value);
  if (/^\d+$/.test(s)) return BigInt(s);
  return daypassStringValueFe(s);
}

export function daypassSetLeaf(valueFe: bigint): bigint {
  return poseidonHash(POSEIDON_BLS12_381_T3, valueFe, 0n);
}

const EMPTY_SET_LEAF = () => poseidonHash(POSEIDON_BLS12_381_T3, 0n, 0n);

export interface DaypassSetProof {
  valueFe: bigint;
  index: number;
  siblings: bigint[];
  /** Position of the current node at each level: 0 = left, 1 = right. */
  pathBits: number[];
}

export interface DaypassMembershipSet {
  root: bigint;
  valuesFe: bigint[];
  proofForValue(value: DaypassSetValue): DaypassSetProof | null;
}

export function buildDaypassMembershipSet(values: readonly DaypassSetValue[]): DaypassMembershipSet {
  if (!values.length) throw new Error('membership set must not be empty');
  if (values.length > DAYPASS_SET_MAX_VALUES) {
    throw new Error(`membership set exceeds ${DAYPASS_SET_MAX_VALUES} values`);
  }
  const valuesFe = values.map(daypassSetValueFe);
  if (new Set(valuesFe.map(String)).size !== valuesFe.length) {
    throw new Error('membership set values must be distinct (after encoding)');
  }

  const empty = EMPTY_SET_LEAF();
  const levels: bigint[][] = [[]];
  for (let i = 0; i < DAYPASS_SET_MAX_VALUES; i++) {
    levels[0].push(i < valuesFe.length ? daypassSetLeaf(valuesFe[i]) : empty);
  }
  for (let d = 0; d < DAYPASS_SET_TREE_DEPTH; d++) {
    const prev = levels[d];
    const next: bigint[] = [];
    for (let i = 0; i < prev.length; i += 2) {
      next.push(poseidonHash(POSEIDON_BLS12_381_T3, prev[i], prev[i + 1]));
    }
    levels.push(next);
  }

  return {
    root: levels[DAYPASS_SET_TREE_DEPTH][0],
    valuesFe,
    proofForValue(value: DaypassSetValue): DaypassSetProof | null {
      const valueFe = daypassSetValueFe(value);
      const index = valuesFe.findIndex((v) => v === valueFe);
      if (index < 0) return null;
      const siblings: bigint[] = [];
      const pathBits: number[] = [];
      let node = index;
      for (let d = 0; d < DAYPASS_SET_TREE_DEPTH; d++) {
        const bit = node & 1;
        pathBits.push(bit);
        siblings.push(levels[d][bit === 0 ? node + 1 : node - 1]);
        node = Math.floor(node / 2);
      }
      return { valueFe, index, siblings, pathBits };
    },
  };
}

export function daypassSetRoot(values: readonly DaypassSetValue[]): bigint {
  return buildDaypassMembershipSet(values).root;
}
