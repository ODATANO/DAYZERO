import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import {
  assertWitnessSatisfies,
  CircuitBuilder,
  proveGroth16Dev,
  setupGroth16Dev,
  verifyGroth16,
} from '../../src';

describe('generic R1CS circuit builder', () => {
  it('builds a multiplication circuit that proves and verifies', () => {
    const c = new CircuitBuilder();
    const out = c.publicInput('out');
    const a = c.privateInput('a');
    const b = c.privateInput('b');
    c.assertMul(a, b, out);

    const r1cs = c.build();
    const witness = c.witness({ out: 15n, a: 3n, b: 5n });
    const setup = setupGroth16Dev(r1cs);
    const { proof, publicInputs } = proveGroth16Dev(setup.provingKey, witness);

    assert.deepEqual(publicInputs, [15n]);
    assert.equal(verifyGroth16(setup.verificationKey, proof, publicInputs), true);
  });

  it('range-checks a value through little-endian bit wires', () => {
    const c = new CircuitBuilder();
    const value = c.publicInput('value');
    c.rangeCheck(value, 4, 'value');
    const witness = c.witness({
      value: 13n,
      value_bit_0: 1n,
      value_bit_1: 0n,
      value_bit_2: 1n,
      value_bit_3: 1n,
    });

    assertWitnessSatisfies(c.build(), witness);
    assert.throws(() => assertWitnessSatisfies(c.build(), c.witness({
      value: 16n,
      value_bit_0: 0n,
      value_bit_1: 0n,
      value_bit_2: 0n,
      value_bit_3: 0n,
    })), /not satisfied/);
  });

  it('auto-computes range-check bit witnesses when omitted', () => {
    const c = new CircuitBuilder();
    const value = c.publicInput('value');
    c.rangeCheck(value, 4, 'value');
    assertWitnessSatisfies(c.build(), c.witness({ value: 13n }));
  });

  it('rejects bit decompositions that are too wide for the scalar field', () => {
    const c = new CircuitBuilder();
    const value = c.publicInput('value');
    assert.throws(() => c.rangeCheck(value, Number.MAX_SAFE_INTEGER, 'wide'), /not unique in Fr/);
  });

  it('asserts less-or-equal using a bounded difference decomposition', () => {
    const c = new CircuitBuilder();
    const left = c.publicInput('left');
    const right = c.publicInput('right');
    c.assertLessOrEqual(left, right, 4, 'lte');

    assertWitnessSatisfies(c.build(), c.witness({
      left: 5n,
      right: 9n,
      lte_diff_bit_0: 0n,
      lte_diff_bit_1: 0n,
      lte_diff_bit_2: 1n,
      lte_diff_bit_3: 0n,
    }));

    assert.throws(() => assertWitnessSatisfies(c.build(), c.witness({
      left: 10n,
      right: 9n,
      lte_diff_bit_0: 1n,
      lte_diff_bit_1: 0n,
      lte_diff_bit_2: 0n,
      lte_diff_bit_3: 0n,
    })), /not satisfied/);
  });

  it('returns a bounded less-or-equal bit for larger values', () => {
    const c = new CircuitBuilder();
    const expected = c.publicInput('expected');
    const left = c.privateInput('left');
    const right = c.privateInput('right');
    const ok = c.isLessOrEqualBounded(left, right, 64, 'cmp');
    c.assertEqual(ok, expected);

    assertWitnessSatisfies(c.build(), c.witness({
      expected: 1n,
      left: (1n << 63n) + 123n,
      right: (1n << 63n) + 456n,
    }));
    assertWitnessSatisfies(c.build(), c.witness({
      expected: 0n,
      left: (1n << 63n) + 456n,
      right: (1n << 63n) + 123n,
    }));
    assert.throws(() => assertWitnessSatisfies(c.build(), c.witness({
      expected: 1n,
      left: (1n << 64n),
      right: (1n << 64n),
    })), /not satisfied/);
  });

  it('proves a bounded comparator output', () => {
    const c = new CircuitBuilder();
    const expected = c.publicInput('expected');
    const left = c.privateInput('left');
    const right = c.privateInput('right');
    c.assertEqual(c.isGreaterOrEqualBounded(left, right, 16, 'gte'), expected);

    const witness = c.witness({ expected: 1n, left: 50000n, right: 40000n });
    const setup = setupGroth16Dev(c.build(), { tau: 999n });
    const { proof, publicInputs } = proveGroth16Dev(setup.provingKey, witness);
    assert.deepEqual(publicInputs, [1n]);
    assert.equal(verifyGroth16(setup.verificationKey, proof, publicInputs), true);
    assert.equal(verifyGroth16(setup.verificationKey, proof, [0n]), false);
  });

  it('selects and conditionally swaps linear values from a boolean bit', () => {
    const c = new CircuitBuilder();
    const swap = c.privateInput('swap');
    const left = c.privateInput('left');
    const right = c.privateInput('right');
    const [outLeft, outRight] = c.conditionalSwap(left, right, swap, 'swap');
    c.assertEqual(outLeft, 22n);
    c.assertEqual(outRight, 11n);

    assertWitnessSatisfies(c.build(), c.witness({
      swap: 1n,
      left: 11n,
      right: 22n,
      swap_left: 22n,
      swap_right: 11n,
    }));
    assert.throws(() => assertWitnessSatisfies(c.build(), c.witness({
      swap: 2n,
      left: 11n,
      right: 22n,
      swap_left: 22n,
      swap_right: 11n,
    })), /not satisfied/);
  });

  it('keeps public inputs contiguous after the constant wire', () => {
    const c = new CircuitBuilder();
    c.publicInput('x');
    c.privateInput('y');
    assert.throws(() => c.publicInput('late'), /public inputs/);
    assert.equal(c.build().publicInputCount, 1);
  });
});
