/**
 * Insecure, fully deterministic Groth16 instance for testing the verifier.
 *
 * Circuit: one R1CS constraint a * b = c with wires w = (1, c, a, b),
 * public input c, private witness a, b. Over a single-point evaluation
 * domain the wire polynomials are constants, so with a satisfied constraint
 * the quotient h(x) is zero and the whole setup/prove computation collapses
 * to scalar arithmetic with known toxic waste — which is exactly what a test
 * needs: real proofs, no prover.
 *
 * NEVER use anything in this file outside tests: the toxic scalars are public.
 */
import { bls12_381 } from '@noble/curves/bls12-381';
import { G1, G2 } from '../../src/groth16/points';
import type { Proof, VerificationKey } from '../../src/groth16/verify';

const Fr = bls12_381.fields.Fr;

export interface ToyInstance {
  vk: VerificationKey;
  /** Produce a proof for private witness (a, b); the public input is c = a * b. */
  prove(a: bigint, b: bigint, r?: bigint, s?: bigint): { proof: Proof; publicInputs: bigint[] };
}

export function makeToyGroth16(): ToyInstance {
  // Fixed toxic waste (insecure by design, keeps tests deterministic).
  const alpha = Fr.create(0x1234567n);
  const beta = Fr.create(0x89abcdefn);
  const gamma = Fr.create(0xdeadbeef123n);
  const delta = Fr.create(0xcafebabe456n);

  // A = (0,0,1,0), B = (0,0,0,1), C = (0,1,0,0) as constant QAP polynomials.
  // IC[0] = (beta*A0 + alpha*B0 + C0) / gamma = 0  -> identity point
  // IC[1] = (beta*A1 + alpha*B1 + C1) / gamma = 1 / gamma
  const vk: VerificationKey = {
    alpha: G1.BASE.multiply(alpha),
    beta: G2.BASE.multiply(beta),
    gamma: G2.BASE.multiply(gamma),
    delta: G2.BASE.multiply(delta),
    ic: [G1.ZERO, G1.BASE.multiply(Fr.inv(gamma))],
  };

  function prove(aIn: bigint, bIn: bigint, r = 0x1111n, s = 0x2222n) {
    const a = Fr.create(aIn);
    const b = Fr.create(bIn);
    const c = Fr.mul(a, b);
    const rr = Fr.create(r);
    const ss = Fr.create(s);

    // A = alpha + sum(w_i * A_i(tau)) + r*delta = alpha + a + r*delta
    const aScalar = Fr.add(Fr.add(alpha, a), Fr.mul(rr, delta));
    // B = beta + sum(w_i * B_i(tau)) + s*delta = beta + b + s*delta
    const bScalar = Fr.add(Fr.add(beta, b), Fr.mul(ss, delta));
    // C = (sum_priv w_i*(beta*A_i + alpha*B_i + C_i)) / delta + h*t/delta
    //     + s*A + r*B - r*s*delta, with h = 0 on the satisfied constraint:
    //   = (a*beta + b*alpha) / delta + s*A + r*B - r*s*delta
    const privTerm = Fr.mul(Fr.add(Fr.mul(a, beta), Fr.mul(b, alpha)), Fr.inv(delta));
    const cScalar = Fr.sub(
      Fr.add(privTerm, Fr.add(Fr.mul(ss, aScalar), Fr.mul(rr, bScalar))),
      Fr.mul(Fr.mul(rr, ss), delta),
    );

    const proof: Proof = {
      a: G1.BASE.multiply(aScalar),
      b: G2.BASE.multiply(bScalar),
      c: cScalar === 0n ? G1.ZERO : G1.BASE.multiply(cScalar),
    };
    return { proof, publicInputs: [c] };
  }

  return { vk, prove };
}
