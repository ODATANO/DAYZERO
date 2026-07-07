/**
 * Groth16 verification over BLS12-381 — the same pairing check the on-chain
 * validator performs:
 *
 *   e(A, B) == e(alpha, beta) * e(L, gamma) * e(C, delta)
 *   with L = IC[0] + sum(publicInput[i] * IC[i + 1])
 *
 * Implemented as one batched product of Miller loops with a single final
 * exponentiation: e'(-A, B) * e'(alpha, beta) * e'(L, gamma) * e'(C, delta)
 * must final-exponentiate to 1.
 */
import { bls12_381 } from '@noble/curves/bls12-381';
import {
  FR_ORDER,
  G1,
  G2,
  bytesToHex,
  g1Compress,
  g1FromCompressed,
  g2Compress,
  g2FromCompressed,
  type G1Point,
  type G2Point,
} from './points';

export interface VerificationKey {
  alpha: G1Point;
  beta: G2Point;
  gamma: G2Point;
  delta: G2Point;
  /** IC points, length = number of public inputs + 1. */
  ic: G1Point[];
}

export interface Proof {
  a: G1Point;
  b: G2Point;
  c: G1Point;
}

/** Compressed-hex form of a verification key, as served by the prover's /validator endpoint. */
export interface VerificationKeyHex {
  alpha: string;
  beta: string;
  gamma: string;
  delta: string;
  ic: string[];
}

export function verificationKeyFromCompressed(vk: VerificationKeyHex): VerificationKey {
  if (vk.ic.length < 1) throw new Error('vk.ic must contain at least IC[0]');
  return {
    alpha: g1FromCompressed(vk.alpha),
    beta: g2FromCompressed(vk.beta),
    gamma: g2FromCompressed(vk.gamma),
    delta: g2FromCompressed(vk.delta),
    ic: vk.ic.map(g1FromCompressed),
  };
}

export function verificationKeyToCompressed(vk: VerificationKey): VerificationKeyHex {
  return {
    alpha: bytesToHex(g1Compress(vk.alpha)),
    beta: bytesToHex(g2Compress(vk.beta)),
    gamma: bytesToHex(g2Compress(vk.gamma)),
    delta: bytesToHex(g2Compress(vk.delta)),
    ic: vk.ic.map((point) => bytesToHex(g1Compress(point))),
  };
}

/** Compressed-hex proof (piA, piB, piC), the on-chain redeemer layout. */
export interface ProofHex {
  piA: string;
  piB: string;
  piC: string;
}

export function proofFromCompressed(proof: ProofHex): Proof {
  return {
    a: g1FromCompressed(proof.piA),
    b: g2FromCompressed(proof.piB),
    c: g1FromCompressed(proof.piC),
  };
}

export function proofToCompressed(proof: Proof): ProofHex {
  return {
    piA: bytesToHex(g1Compress(proof.a)),
    piB: bytesToHex(g2Compress(proof.b)),
    piC: bytesToHex(g1Compress(proof.c)),
  };
}

function assertNonIdentityG1(point: G1Point, label: string): void {
  point.assertValidity();
  if (point.equals(G1.ZERO)) throw new Error(`${label} must not be identity`);
}

function assertNonIdentityG2(point: G2Point, label: string): void {
  point.assertValidity();
  if (point.equals(G2.ZERO)) throw new Error(`${label} must not be identity`);
}

function assertCanonicalFr(value: bigint, label: string): void {
  if (value < 0n || value >= FR_ORDER) {
    throw new Error(`${label} must be canonical Fr element`);
  }
}

/** L = IC[0] + sum(publicInput[i] * IC[i + 1]), inputs must be canonical Fr elements. */
export function publicInputCommitment(vk: VerificationKey, publicInputs: bigint[]): G1Point {
  if (publicInputs.length !== vk.ic.length - 1) {
    throw new Error(`expected ${vk.ic.length - 1} public inputs, got ${publicInputs.length}`);
  }
  vk.ic[0].assertValidity();
  let acc = vk.ic[0];
  for (let i = 0; i < publicInputs.length; i++) {
    const scalar = publicInputs[i];
    assertCanonicalFr(scalar, `publicInputs[${i}]`);
    vk.ic[i + 1].assertValidity();
    if (scalar === 0n) continue;
    acc = acc.add(vk.ic[i + 1].multiply(scalar));
  }
  return acc;
}

/**
 * Verify a Groth16 proof against a verification key and public inputs.
 * Returns false for invalid proofs; throws only on malformed inputs
 * (wrong public-input count, identity/invalid points where none is allowed).
 */
export function verifyGroth16(vk: VerificationKey, proof: Proof, publicInputs: bigint[]): boolean {
  assertNonIdentityG1(proof.a, 'proof.a');
  assertNonIdentityG2(proof.b, 'proof.b');
  assertNonIdentityG1(proof.c, 'proof.c');
  assertNonIdentityG1(vk.alpha, 'vk.alpha');
  assertNonIdentityG2(vk.beta, 'vk.beta');
  assertNonIdentityG2(vk.gamma, 'vk.gamma');
  assertNonIdentityG2(vk.delta, 'vk.delta');

  const L = publicInputCommitment(vk, publicInputs);
  const { Fp12 } = bls12_381.fields;

  // e(O, Q) = 1, so an identity public-input commitment contributes nothing;
  // noble rejects the identity as a pairing argument, hence the filter.
  const pairs: { g1: G1Point; g2: G2Point }[] = [
    { g1: proof.a.negate(), g2: proof.b },
    { g1: vk.alpha, g2: vk.beta },
    { g1: L, g2: vk.gamma },
    { g1: proof.c, g2: vk.delta },
  ].filter((p) => !p.g1.equals(G1.ZERO));

  const result = bls12_381.pairingBatch(pairs, true);
  return Fp12.eql(result, Fp12.ONE);
}
