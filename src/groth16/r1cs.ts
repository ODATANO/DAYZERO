import { FR_ORDER } from './points';

export interface LinearTerm {
  variable: number;
  coefficient: bigint;
}

export type LinearCombination = readonly LinearTerm[];

export interface R1CSConstraint {
  a: LinearCombination;
  b: LinearCombination;
  c: LinearCombination;
}

export interface R1CS {
  /** Includes variable 0, which must be the constant-one wire. */
  variableCount: number;
  /** Public input wires after wire 0. */
  publicInputCount: number;
  constraints: readonly R1CSConstraint[];
}

export function modFr(x: bigint): bigint {
  const r = x % FR_ORDER;
  return r < 0n ? r + FR_ORDER : r;
}

export function invFr(x: bigint): bigint {
  let a = modFr(x);
  if (a === 0n) throw new Error('cannot invert zero in Fr');
  let b = FR_ORDER;
  let u = 1n;
  let v = 0n;
  while (b !== 0n) {
    const q = a / b;
    [a, b] = [b, a - q * b];
    [u, v] = [v, u - q * v];
  }
  return modFr(u);
}

/** Batch modular inversion (Montgomery trick): one invFr for N values. Throws on zero. */
export function batchInvFr(values: readonly bigint[]): bigint[] {
  const n = values.length;
  if (n === 0) return [];
  const prefix = new Array<bigint>(n);
  let acc = 1n;
  for (let i = 0; i < n; i++) {
    const v = modFr(values[i]);
    if (v === 0n) throw new Error(`batchInvFr: value at index ${i} is zero`);
    prefix[i] = acc;
    acc = (acc * v) % FR_ORDER;
  }
  let inv = invFr(acc);
  const out = new Array<bigint>(n);
  for (let i = n - 1; i >= 0; i--) {
    out[i] = (prefix[i] * inv) % FR_ORDER;
    inv = (inv * modFr(values[i])) % FR_ORDER;
  }
  return out;
}

export function evalLinearCombination(lc: LinearCombination, witness: readonly bigint[]): bigint {
  let acc = 0n;
  for (const term of lc) {
    if (!Number.isInteger(term.variable) || term.variable < 0 || term.variable >= witness.length) {
      throw new Error(`linear term references missing variable ${term.variable}`);
    }
    acc = modFr(acc + modFr(term.coefficient) * modFr(witness[term.variable]));
  }
  return acc;
}

export function assertR1CSShape(r1cs: R1CS): void {
  if (!Number.isSafeInteger(r1cs.variableCount) || r1cs.variableCount < 1) {
    throw new Error(`variableCount must be a positive safe integer, got ${r1cs.variableCount}`);
  }
  if (!Number.isSafeInteger(r1cs.publicInputCount) || r1cs.publicInputCount < 0) {
    throw new Error(`publicInputCount must be a non-negative safe integer, got ${r1cs.publicInputCount}`);
  }
  if (r1cs.publicInputCount >= r1cs.variableCount) {
    throw new Error(`publicInputCount ${r1cs.publicInputCount} leaves no private/constant layout in ${r1cs.variableCount} variables`);
  }
  if (r1cs.constraints.length < 1) throw new Error('R1CS must contain at least one constraint');
  for (const [i, constraint] of r1cs.constraints.entries()) {
    for (const lc of [constraint.a, constraint.b, constraint.c]) {
      for (const term of lc) {
        if (!Number.isInteger(term.variable) || term.variable < 0 || term.variable >= r1cs.variableCount) {
          throw new Error(`constraint ${i} references missing variable ${term.variable}`);
        }
      }
    }
  }
}

export function assertSatisfiedR1CS(r1cs: R1CS, witness: readonly bigint[]): void {
  assertR1CSShape(r1cs);
  if (witness.length !== r1cs.variableCount) {
    throw new Error(`expected witness length ${r1cs.variableCount}, got ${witness.length}`);
  }
  if (modFr(witness[0]) !== 1n) throw new Error('witness[0] must be the constant one wire');
  for (const [i, constraint] of r1cs.constraints.entries()) {
    const a = evalLinearCombination(constraint.a, witness);
    const b = evalLinearCombination(constraint.b, witness);
    const c = evalLinearCombination(constraint.c, witness);
    if (modFr(a * b - c) !== 0n) {
      throw new Error(`R1CS constraint ${i} is not satisfied`);
    }
  }
}

export function lagrangeEvaluationsAt(points: readonly bigint[], x: bigint): bigint[] {
  return points.map((xi, i) => {
    let num = 1n;
    let den = 1n;
    for (const [j, xj] of points.entries()) {
      if (i === j) continue;
      num = modFr(num * (x - xj));
      den = modFr(den * (xi - xj));
    }
    return modFr(num * invFr(den));
  });
}
