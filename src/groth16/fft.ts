/**
 * Radix-2 FFT over the BLS12-381 scalar field Fr.
 *
 * Fr has 2-adicity 32 (r - 1 = 2^32 * odd), with 7 as a multiplicative
 * generator — the same constants arkworks and snarkjs use for this curve.
 * Roots of unity are derived at runtime and asserted primitive, so a wrong
 * constant cannot fail silently.
 */
import { FR_ORDER } from './points';
import { invFr, modFr } from './r1cs';

/** Multiplicative generator of Fr (not a 2^32-th power; standard for BLS12-381). */
export const FR_GENERATOR = 7n;

export const FR_TWO_ADICITY = 32;

export function powFr(base: bigint, exponent: bigint): bigint {
  let result = 1n;
  let b = modFr(base);
  let e = exponent;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % FR_ORDER;
    b = (b * b) % FR_ORDER;
    e >>= 1n;
  }
  return result;
}

/** Primitive n-th root of unity for n = 2^k, k <= 32. */
export function rootOfUnity(k: number): bigint {
  if (!Number.isSafeInteger(k) || k < 0 || k > FR_TWO_ADICITY) {
    throw new Error(`k must be in [0, ${FR_TWO_ADICITY}], got ${k}`);
  }
  const maxRoot = powFr(FR_GENERATOR, (FR_ORDER - 1n) >> BigInt(FR_TWO_ADICITY));
  const omega = powFr(maxRoot, 1n << BigInt(FR_TWO_ADICITY - k));
  const n = 1n << BigInt(k);
  if (powFr(omega, n) !== 1n) throw new Error('root of unity has wrong order');
  if (k > 0 && powFr(omega, n >> 1n) !== FR_ORDER - 1n) throw new Error('root of unity is not primitive');
  return omega;
}

function assertPowerOfTwo(n: number): void {
  if (!Number.isSafeInteger(n) || n < 1 || (n & (n - 1)) !== 0) {
    throw new Error(`length must be a power of two, got ${n}`);
  }
}

/**
 * In-place iterative radix-2 DFT: replaces `a` (coefficients) with the
 * evaluations A_k = sum_j a_j * omega^(j*k). Pass the inverse root and scale
 * by 1/n for the inverse transform (see ifft).
 */
export function fftInPlace(a: bigint[], omega: bigint): void {
  const n = a.length;
  assertPowerOfTwo(n);
  if (n === 1) return;

  for (let i = 1, j = 0; i < n; i++) {
    let bit = n >> 1;
    for (; j & bit; bit >>= 1) j ^= bit;
    j ^= bit;
    if (i < j) {
      const t = a[i];
      a[i] = a[j];
      a[j] = t;
    }
  }

  for (let len = 2; len <= n; len <<= 1) {
    const w = powFr(omega, BigInt(n / len));
    const half = len >> 1;
    for (let i = 0; i < n; i += len) {
      let wj = 1n;
      for (let j = 0; j < half; j++) {
        const u = a[i + j];
        const v = (a[i + j + half] * wj) % FR_ORDER;
        a[i + j] = (u + v) % FR_ORDER;
        a[i + j + half] = modFr(u - v);
        wj = (wj * w) % FR_ORDER;
      }
    }
  }
}

/** Evaluations on the omega-domain -> coefficients (inverse DFT). */
export function ifft(values: readonly bigint[], omega: bigint): bigint[] {
  const a = values.map(modFr);
  fftInPlace(a, invFr(omega));
  const invN = invFr(BigInt(a.length));
  for (let i = 0; i < a.length; i++) a[i] = (a[i] * invN) % FR_ORDER;
  return a;
}

/** Coefficients -> evaluations on the omega-domain. */
export function fft(coefficients: readonly bigint[], omega: bigint): bigint[] {
  const a = coefficients.map(modFr);
  fftInPlace(a, omega);
  return a;
}

/**
 * Evaluate the polynomial given by its values on the omega-domain at the
 * COSET points g*omega^k: IFFT to coefficients, scale coefficient j by g^j,
 * FFT back.
 */
export function cosetEvaluations(values: readonly bigint[], omega: bigint, g: bigint): bigint[] {
  const coefficients = ifft(values, omega);
  let gPow = 1n;
  for (let j = 0; j < coefficients.length; j++) {
    coefficients[j] = (coefficients[j] * gPow) % FR_ORDER;
    gPow = (gPow * g) % FR_ORDER;
  }
  fftInPlace(coefficients, omega);
  return coefficients;
}
