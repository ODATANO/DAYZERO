import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { cosetEvaluations, fft, FR_GENERATOR, ifft, powFr, rootOfUnity } from '../../src/groth16/fft';
import { FR_ORDER } from '../../src/groth16/points';
import { modFr } from '../../src/groth16/r1cs';

function evalPoly(coefficients: readonly bigint[], x: bigint): bigint {
  let acc = 0n;
  for (let j = coefficients.length - 1; j >= 0; j--) acc = modFr(acc * x + coefficients[j]);
  return acc;
}

describe('Fr radix-2 FFT', () => {
  it('roots of unity are primitive', () => {
    for (const k of [0, 1, 2, 8, 11, 32]) {
      const omega = rootOfUnity(k);
      assert.equal(powFr(omega, 1n << BigInt(k)), 1n, `order 2^${k}`);
      if (k > 0) assert.equal(powFr(omega, 1n << BigInt(k - 1)), FR_ORDER - 1n, `primitive 2^${k}`);
    }
    assert.throws(() => rootOfUnity(33));
  });

  it('fft matches naive evaluation and ifft inverts it', () => {
    const k = 3;
    const n = 1 << k;
    const omega = rootOfUnity(k);
    const coefficients = Array.from({ length: n }, (_, i) => BigInt(i * i + 7));

    const values = fft(coefficients, omega);
    for (let i = 0; i < n; i++) {
      assert.equal(values[i], evalPoly(coefficients, powFr(omega, BigInt(i))), `point ${i}`);
    }
    assert.deepEqual(ifft(values, omega), coefficients.map(modFr));
  });

  it('cosetEvaluations matches naive evaluation on the coset', () => {
    const k = 2;
    const n = 1 << k;
    const omega = rootOfUnity(k);
    const coefficients = [5n, 0n, 3n, 11n];
    const values = fft(coefficients, omega);

    const onCoset = cosetEvaluations(values, omega, FR_GENERATOR);
    for (let i = 0; i < n; i++) {
      const x = modFr(FR_GENERATOR * powFr(omega, BigInt(i)));
      assert.equal(onCoset[i], evalPoly(coefficients, x), `coset point ${i}`);
    }
  });

  it('handles length-1 transforms', () => {
    assert.deepEqual(fft([42n], rootOfUnity(0)), [42n]);
    assert.deepEqual(ifft([42n], rootOfUnity(0)), [42n]);
  });
});
