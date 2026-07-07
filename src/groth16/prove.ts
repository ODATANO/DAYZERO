import { G1, G2, type G1Point } from './points';
import type { Proof, VerificationKey } from './verify';
import {
  assertR1CSShape,
  assertSatisfiedR1CS,
  evalLinearCombination,
  invFr,
  lagrangeEvaluationsAt,
  modFr,
  type R1CS,
} from './r1cs';

export interface Groth16DevToxicWaste {
  tau: bigint;
  alpha: bigint;
  beta: bigint;
  gamma: bigint;
  delta: bigint;
}

export interface Groth16DevProvingKey {
  r1cs: R1CS;
  toxicWaste: Groth16DevToxicWaste;
  domain: bigint[];
  aTau: bigint[];
  bTau: bigint[];
  cTau: bigint[];
  kTau: bigint[];
}

export interface Groth16DevSetup {
  provingKey: Groth16DevProvingKey;
  verificationKey: VerificationKey;
}

export interface Groth16DevProofResult {
  proof: Proof;
  publicInputs: bigint[];
}

const DEFAULT_TOXIC_WASTE: Groth16DevToxicWaste = {
  tau: 0x12345n,
  alpha: 0x1234567n,
  beta: 0x89abcdefn,
  gamma: 0xdeadbeef123n,
  delta: 0xcafebabe456n,
};

function g1Mul(scalar: bigint): G1Point {
  const s = modFr(scalar);
  return s === 0n ? G1.ZERO : G1.BASE.multiply(s);
}

/** Per-wire QAP polynomial evaluations at the point the lagrange basis was evaluated at. */
export function wireEvaluations(r1cs: R1CS, lagrange: readonly bigint[], selector: 'a' | 'b' | 'c'): bigint[] {
  const out = Array<bigint>(r1cs.variableCount).fill(0n);
  for (const [i, constraint] of r1cs.constraints.entries()) {
    for (const term of constraint[selector]) {
      out[term.variable] = modFr(out[term.variable] + modFr(term.coefficient) * lagrange[i]);
    }
  }
  return out;
}

function assertUsableToxicWaste(r1cs: R1CS, toxicWaste: Groth16DevToxicWaste): Groth16DevToxicWaste {
  const out = {
    tau: modFr(toxicWaste.tau),
    alpha: modFr(toxicWaste.alpha),
    beta: modFr(toxicWaste.beta),
    gamma: modFr(toxicWaste.gamma),
    delta: modFr(toxicWaste.delta),
  };
  if (out.gamma === 0n) throw new Error('gamma must be non-zero');
  if (out.delta === 0n) throw new Error('delta must be non-zero');
  for (let i = 1; i <= r1cs.constraints.length; i++) {
    if (out.tau === BigInt(i)) throw new Error(`tau must not equal domain point ${i}`);
  }
  return out;
}

/**
 * Insecure deterministic setup for development and tests.
 *
 * This keeps the toxic waste in memory and is intentionally not a production
 * trusted setup. It exists so higher-level TypeScript code can exercise the
 * generic Groth16 prover with zero setup cost in tests.
 */
export function setupGroth16Dev(
  r1cs: R1CS,
  toxicWaste: Partial<Groth16DevToxicWaste> = {},
): Groth16DevSetup {
  assertR1CSShape(r1cs);
  const tw = assertUsableToxicWaste(r1cs, { ...DEFAULT_TOXIC_WASTE, ...toxicWaste });
  const domain = Array.from({ length: r1cs.constraints.length }, (_, i) => BigInt(i + 1));
  const lagrange = lagrangeEvaluationsAt(domain, tw.tau);
  const aTau = wireEvaluations(r1cs, lagrange, 'a');
  const bTau = wireEvaluations(r1cs, lagrange, 'b');
  const cTau = wireEvaluations(r1cs, lagrange, 'c');
  const kTau = aTau.map((a, i) => modFr(tw.beta * a + tw.alpha * bTau[i] + cTau[i]));

  const ic: G1Point[] = [];
  for (let i = 0; i <= r1cs.publicInputCount; i++) {
    ic.push(g1Mul(kTau[i] * invFr(tw.gamma)));
  }

  return {
    provingKey: { r1cs, toxicWaste: tw, domain, aTau, bTau, cTau, kTau },
    verificationKey: {
      alpha: g1Mul(tw.alpha),
      beta: G2.BASE.multiply(tw.beta),
      gamma: G2.BASE.multiply(tw.gamma),
      delta: G2.BASE.multiply(tw.delta),
      ic,
    },
  };
}

function dot(values: readonly bigint[], witness: readonly bigint[]): bigint {
  let acc = 0n;
  for (let i = 0; i < values.length; i++) acc = modFr(acc + values[i] * modFr(witness[i]));
  return acc;
}

export function proveGroth16Dev(
  provingKey: Groth16DevProvingKey,
  witnessIn: readonly bigint[],
  randomness: { r?: bigint; s?: bigint } = {},
): Groth16DevProofResult {
  const { r1cs, toxicWaste: tw } = provingKey;
  assertSatisfiedR1CS(r1cs, witnessIn);
  const witness = witnessIn.map(modFr);
  const r = modFr(randomness.r ?? 0x1111n);
  const s = modFr(randomness.s ?? 0x2222n);

  const aWitness = dot(provingKey.aTau, witness);
  const bWitness = dot(provingKey.bTau, witness);
  const cWitness = dot(provingKey.cTau, witness);

  const aScalar = modFr(tw.alpha + aWitness + r * tw.delta);
  const bScalar = modFr(tw.beta + bWitness + s * tw.delta);

  let privateK = 0n;
  for (let i = r1cs.publicInputCount + 1; i < r1cs.variableCount; i++) {
    privateK = modFr(privateK + witness[i] * provingKey.kTau[i]);
  }
  const hTimesZ = modFr(aWitness * bWitness - cWitness);
  const cScalar = modFr(
    (privateK + hTimesZ) * invFr(tw.delta)
    + s * aScalar
    + r * bScalar
    - r * s * tw.delta,
  );

  return {
    proof: {
      a: g1Mul(aScalar),
      b: G2.BASE.multiply(bScalar),
      c: g1Mul(cScalar),
    },
    publicInputs: witness.slice(1, r1cs.publicInputCount + 1),
  };
}

export function publicInputsFromWitness(r1cs: R1CS, witness: readonly bigint[]): bigint[] {
  if (witness.length !== r1cs.variableCount) {
    throw new Error(`expected witness length ${r1cs.variableCount}, got ${witness.length}`);
  }
  return witness.slice(1, r1cs.publicInputCount + 1).map(modFr);
}

export function assertWitnessSatisfies(r1cs: R1CS, witness: readonly bigint[]): void {
  assertSatisfiedR1CS(r1cs, witness);
}

export function evalR1CSConstraint(r1cs: R1CS, witness: readonly bigint[], index: number) {
  const constraint = r1cs.constraints[index];
  if (!constraint) throw new Error(`missing constraint ${index}`);
  return {
    a: evalLinearCombination(constraint.a, witness),
    b: evalLinearCombination(constraint.b, witness),
    c: evalLinearCombination(constraint.c, witness),
  };
}
