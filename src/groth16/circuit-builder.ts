import { FR_ORDER } from './points';
import { modFr, type LinearCombination, type R1CS, type R1CSConstraint } from './r1cs';

export type CircuitWireKind = 'one' | 'public' | 'private' | 'aux';

export interface CircuitWire {
  id: number;
  name: string;
  kind: CircuitWireKind;
}

export type LinearInput = CircuitWire | LinearCombination | bigint | number;

const ONE_LC: LinearCombination = [{ variable: 0, coefficient: 1n }];
const ZERO_LC: LinearCombination = [];
const FR_BIT_LENGTH = FR_ORDER.toString(2).length;

function isWire(input: LinearInput): input is CircuitWire {
  return typeof input === 'object' && !Array.isArray(input) && input !== null && 'id' in input;
}

function bigintFrom(input: bigint | number): bigint {
  if (typeof input === 'bigint') return input;
  if (!Number.isSafeInteger(input)) throw new Error(`number coefficient must be a safe integer, got ${input}`);
  return BigInt(input);
}

function normalize(lc: LinearCombination): LinearCombination {
  const terms = new Map<number, bigint>();
  for (const term of lc) {
    const coefficient = modFr(term.coefficient);
    if (coefficient === 0n) continue;
    terms.set(term.variable, modFr((terms.get(term.variable) ?? 0n) + coefficient));
  }
  return [...terms.entries()]
    .filter(([, coefficient]) => coefficient !== 0n)
    .sort(([a], [b]) => a - b)
    .map(([variable, coefficient]) => ({ variable, coefficient }));
}

function assertPositiveBits(bits: number): void {
  if (!Number.isSafeInteger(bits) || bits < 1) throw new Error(`bits must be a positive safe integer, got ${bits}`);
}

function assertFitsInField(bits: number): void {
  assertPositiveBits(bits);
  if (bits >= FR_BIT_LENGTH) {
    throw new Error(`bit decomposition of ${bits} bits is not unique in Fr`);
  }
}

export class CircuitBuilder {
  readonly one: CircuitWire = { id: 0, name: 'one', kind: 'one' };

  private readonly wires: CircuitWire[] = [this.one];
  private readonly constraints: R1CSConstraint[] = [];
  private readonly computeFns = new Map<number, (assignment: readonly bigint[]) => bigint>();
  private readonly names = new Set<string>(['one']);
  private publicCount = 0;
  private publicAllocationClosed = false;

  publicInput(name: string): CircuitWire {
    if (this.publicAllocationClosed) {
      throw new Error('public inputs must be allocated before private or auxiliary wires');
    }
    return this.allocate(name, 'public');
  }

  privateInput(name: string): CircuitWire {
    this.publicAllocationClosed = true;
    return this.allocate(name, 'private');
  }

  aux(name: string): CircuitWire {
    this.publicAllocationClosed = true;
    return this.allocate(name, 'aux');
  }

  computedAux(name: string, compute: (assignment: readonly bigint[]) => bigint): CircuitWire {
    const wire = this.aux(name);
    this.computeFns.set(wire.id, compute);
    return wire;
  }

  linear(input: LinearInput): LinearCombination {
    if (isWire(input)) return [{ variable: input.id, coefficient: 1n }];
    if (typeof input === 'bigint' || typeof input === 'number') {
      return normalize([{ variable: 0, coefficient: bigintFrom(input) }]);
    }
    return normalize(input);
  }

  term(wire: CircuitWire, coefficient: bigint | number = 1n): LinearCombination {
    return normalize([{ variable: wire.id, coefficient: bigintFrom(coefficient) }]);
  }

  add(...inputs: LinearInput[]): LinearCombination {
    return normalize(inputs.flatMap((input) => this.linear(input)));
  }

  sub(left: LinearInput, right: LinearInput): LinearCombination {
    return this.add(left, this.scale(right, -1n));
  }

  scale(input: LinearInput, scalar: bigint | number): LinearCombination {
    const s = bigintFrom(scalar);
    return normalize(this.linear(input).map((term) => ({ ...term, coefficient: term.coefficient * s })));
  }

  constraint(a: LinearInput, b: LinearInput, c: LinearInput): void {
    this.constraints.push({ a: this.linear(a), b: this.linear(b), c: this.linear(c) });
  }

  assertZero(value: LinearInput): void {
    this.constraint(value, ONE_LC, ZERO_LC);
  }

  assertEqual(left: LinearInput, right: LinearInput): void {
    this.assertZero(this.sub(left, right));
  }

  assertMul(left: LinearInput, right: LinearInput, out: LinearInput): void {
    this.constraint(left, right, out);
  }

  mul(left: LinearInput, right: LinearInput, name: string): CircuitWire {
    const out = this.computedAux(name, (assignment) => this.evalAssigned(left, assignment) * this.evalAssigned(right, assignment));
    this.assertMul(left, right, out);
    return out;
  }

  assertBoolean(bit: LinearInput): void {
    this.assertMul(bit, this.sub(bit, 1n), 0n);
  }

  decomposeBits(value: LinearInput, bits: number, prefix: string): CircuitWire[] {
    assertPositiveBits(bits);
    assertFitsInField(bits);
    const bitWires = Array.from({ length: bits }, (_, i) => this.computedAux(`${prefix}_bit_${i}`, (assignment) => {
      const v = this.evalAssigned(value, assignment);
      return (v >> BigInt(i)) & 1n;
    }));
    for (const bit of bitWires) this.assertBoolean(bit);
    const sum = this.add(...bitWires.map((bit, i) => this.term(bit, 1n << BigInt(i))));
    this.assertEqual(value, sum);
    return bitWires;
  }

  rangeCheck(value: LinearInput, bits: number, prefix: string): CircuitWire[] {
    return this.decomposeBits(value, bits, prefix);
  }

  assertLessOrEqual(left: LinearInput, right: LinearInput, bits: number, prefix: string): CircuitWire[] {
    return this.decomposeBits(this.sub(right, left), bits, `${prefix}_diff`);
  }

  assertGreaterOrEqual(left: LinearInput, right: LinearInput, bits: number, prefix: string): CircuitWire[] {
    return this.assertLessOrEqual(right, left, bits, prefix);
  }

  isLessOrEqualBounded(left: LinearInput, right: LinearInput, bits: number, prefix: string): CircuitWire {
    assertPositiveBits(bits);
    assertFitsInField(bits + 1);
    this.rangeCheck(left, bits, `${prefix}_left`);
    this.rangeCheck(right, bits, `${prefix}_right`);
    const biasedDiff = this.add(this.sub(right, left), 1n << BigInt(bits));
    const diffBits = this.decomposeBits(biasedDiff, bits + 1, `${prefix}_biased_diff`);
    return diffBits[bits];
  }

  isGreaterOrEqualBounded(left: LinearInput, right: LinearInput, bits: number, prefix: string): CircuitWire {
    return this.isLessOrEqualBounded(right, left, bits, prefix);
  }

  assertLessOrEqualBounded(left: LinearInput, right: LinearInput, bits: number, prefix: string): CircuitWire {
    const ok = this.isLessOrEqualBounded(left, right, bits, prefix);
    this.assertEqual(ok, 1n);
    return ok;
  }

  assertGreaterOrEqualBounded(left: LinearInput, right: LinearInput, bits: number, prefix: string): CircuitWire {
    const ok = this.isGreaterOrEqualBounded(left, right, bits, prefix);
    this.assertEqual(ok, 1n);
    return ok;
  }

  select(bit: LinearInput, whenFalse: LinearInput, whenTrue: LinearInput, name: string): CircuitWire {
    this.assertBoolean(bit);
    const out = this.computedAux(name, (assignment) => {
      const b = this.evalAssigned(bit, assignment);
      const f = this.evalAssigned(whenFalse, assignment);
      const t = this.evalAssigned(whenTrue, assignment);
      return f + b * (t - f);
    });
    this.assertMul(bit, this.sub(whenTrue, whenFalse), this.sub(out, whenFalse));
    return out;
  }

  conditionalSwap(left: LinearInput, right: LinearInput, swapBit: LinearInput, prefix: string): [CircuitWire, CircuitWire] {
    const outLeft = this.select(swapBit, left, right, `${prefix}_left`);
    const outRight = this.select(swapBit, right, left, `${prefix}_right`);
    return [outLeft, outRight];
  }

  build(): R1CS {
    return {
      variableCount: this.wires.length,
      publicInputCount: this.publicCount,
      constraints: this.constraints.map((constraint) => ({
        a: [...constraint.a],
        b: [...constraint.b],
        c: [...constraint.c],
      })),
    };
  }

  witness(values: Record<string, bigint | number | string>): bigint[] {
    const out: bigint[] = [];
    for (const wire of this.wires) {
      if (wire.id === 0) {
        out.push(1n);
        continue;
      }
      const raw = values[wire.name];
      if (raw != null) {
        out.push(this.parseWitnessValue(wire.name, raw));
        continue;
      }
      const compute = this.computeFns.get(wire.id);
      if (!compute) throw new Error(`missing witness value for ${wire.name}`);
      out.push(modFr(compute(out)));
    }
    return out;
  }

  wireList(): CircuitWire[] {
    return this.wires.map((wire) => ({ ...wire }));
  }

  private allocate(name: string, kind: Exclude<CircuitWireKind, 'one'>): CircuitWire {
    if (!name || this.names.has(name)) throw new Error(`duplicate or empty wire name: ${name}`);
    const wire = { id: this.wires.length, name, kind };
    this.wires.push(wire);
    this.names.add(name);
    if (kind === 'public') this.publicCount++;
    return wire;
  }

  private parseWitnessValue(name: string, raw: bigint | number | string): bigint {
    if (typeof raw === 'bigint') return modFr(raw);
    if (typeof raw === 'number') {
      if (!Number.isSafeInteger(raw)) throw new Error(`witness value for ${name} must be a safe integer`);
      return modFr(BigInt(raw));
    }
    if (!/^-?\d+$/.test(raw)) throw new Error(`witness value for ${name} must be a decimal integer`);
    return modFr(BigInt(raw));
  }

  private evalAssigned(input: LinearInput, assignment: readonly bigint[]): bigint {
    let acc = 0n;
    for (const term of this.linear(input)) {
      const value = assignment[term.variable];
      if (value === undefined) throw new Error(`wire ${term.variable} has not been assigned yet`);
      acc = modFr(acc + term.coefficient * value);
    }
    return acc;
  }
}
