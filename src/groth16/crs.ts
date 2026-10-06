/**
 * Point-based Groth16 setup and prover: the production-shaped path.
 *
 * Unlike the dev prover (prove.ts), which computes proofs directly from the
 * setup's secret scalars, this module materializes a real CRS: the setup
 * generates toxic waste, encodes it into G1/G2 points, and DISCARDS it — the
 * proving key contains no secrets, and the prover works purely with
 * multi-scalar multiplications over the CRS points, like any blst-based prover.
 *
 * The evaluation domain is a radix-2 subgroup of Fr (size n = next power of
 * two >= constraint count), so the vanishing polynomial is Z(x) = x^n - 1
 * and the quotient h = (A_w*B_w - C_w) / Z is computed with coset FFTs in
 * O(n log n): the CRS carries the H-query in the Lagrange basis over the
 * coset g*<omega> (g = the field generator 7), where Z is the CONSTANT
 * g^n - 1. This is the same structure snarkjs/arkworks use and lines up with
 * standard powers-of-tau tooling for the later MPC ceremony.
 *
 * What this is NOT yet: a trusted-setup CEREMONY. The toxic waste still
 * exists in one process's memory during setup; production needs an MPC
 * ceremony — see docs/mpc-ceremony-plan.md.
 */
import { randomBytes } from 'node:crypto';
import {
  G1,
  G2,
  g1Compress,
  g2Compress,
  g1FromCompressed,
  g2FromCompressed,
  g1Uncompressed,
  g2Uncompressed,
  g1FromUncompressed,
  g2FromUncompressed,
  bytesToHex,
  type G1Point,
  type G2Point,
} from './points';
import type { Proof, VerificationKey } from './verify';
import {
  assertR1CSShape,
  assertSatisfiedR1CS,
  batchInvFr,
  evalLinearCombination,
  invFr,
  modFr,
  type R1CS,
} from './r1cs';
import { wireEvaluations, type Groth16DevToxicWaste } from './prove';
import { cosetEvaluations, FR_GENERATOR, powFr, rootOfUnity } from './fft';
import { r1csFromJson, r1csToJson, type R1CSJson } from './artifacts';

export interface Groth16ProvingKey {
  r1cs: R1CS;
  /** FFT domain size: next power of two >= constraint count. */
  domainSize: number;
  alphaG1: G1Point;
  betaG1: G1Point;
  deltaG1: G1Point;
  betaG2: G2Point;
  deltaG2: G2Point;
  /** Per wire: [A_i(tau)]_1 (identity where the evaluation is zero). */
  aG1: G1Point[];
  /** Per wire: [B_i(tau)]_1. */
  bG1: G1Point[];
  /** Per wire: [B_i(tau)]_2. */
  bG2: G2Point[];
  /** Per wire: [(beta*A_i + alpha*B_i + C_i)(tau) / delta]_1; identity for public wires. */
  kG1: G1Point[];
  /**
   * H-query: [l_i(tau) * Z(tau) / delta]_1 for the Lagrange basis l_i over
   * the coset g*<omega>; length = domainSize (empty for single-constraint
   * circuits, where h is identically zero).
   */
  hG1: G1Point[];
}

export interface Groth16Setup {
  provingKey: Groth16ProvingKey;
  verificationKey: VerificationKey;
}

export interface Groth16ProofResult {
  proof: Proof;
  publicInputs: bigint[];
}

/** Uniform Fr scalar from 48 bytes of CSPRNG output (negligible mod bias). */
export function randomFr(): bigint {
  return modFr(BigInt('0x' + randomBytes(48).toString('hex')));
}

function randomFrNonZero(): bigint {
  let x = randomFr();
  while (x === 0n) x = randomFr();
  return x;
}

function g1Mul(scalar: bigint): G1Point {
  const s = modFr(scalar);
  return s === 0n ? G1.ZERO : G1.BASE.multiply(s);
}

function g2Mul(scalar: bigint): G2Point {
  const s = modFr(scalar);
  return s === 0n ? G2.ZERO : G2.BASE.multiply(s);
}

function mulOrZeroG1(point: G1Point, scalar: bigint): G1Point {
  const s = modFr(scalar);
  if (s === 0n || point.equals(G1.ZERO)) return G1.ZERO;
  return point.multiply(s);
}

function mulOrZeroG2(point: G2Point, scalar: bigint): G2Point {
  const s = modFr(scalar);
  if (s === 0n || point.equals(G2.ZERO)) return G2.ZERO;
  return point.multiply(s);
}

function msmG1(points: readonly G1Point[], scalars: readonly bigint[]): G1Point {
  const ps: G1Point[] = [];
  const ss: bigint[] = [];
  for (let i = 0; i < scalars.length; i++) {
    const s = modFr(scalars[i]);
    if (s === 0n || points[i].equals(G1.ZERO)) continue;
    ps.push(points[i]);
    ss.push(s);
  }
  if (ps.length === 0) return G1.ZERO;
  return G1.msm(ps, ss);
}

function msmG2(points: readonly G2Point[], scalars: readonly bigint[]): G2Point {
  const ps: G2Point[] = [];
  const ss: bigint[] = [];
  for (let i = 0; i < scalars.length; i++) {
    const s = modFr(scalars[i]);
    if (s === 0n || points[i].equals(G2.ZERO)) continue;
    ps.push(points[i]);
    ss.push(s);
  }
  if (ps.length === 0) return G2.ZERO;
  return G2.msm(ps, ss);
}

function domainSizeFor(constraintCount: number): { n: number; k: number } {
  let n = 1;
  let k = 0;
  while (n < constraintCount) {
    n <<= 1;
    k++;
  }
  return { n, k };
}

/**
 * Generate a Groth16 CRS for the circuit. Toxic waste is drawn from the
 * CSPRNG, used to derive the points, and never stored; pass `toxicWaste`
 * explicitly ONLY in tests (that reintroduces the dev-setup trust level).
 */
export function setupGroth16(
  r1cs: R1CS,
  options: { toxicWaste?: Partial<Groth16DevToxicWaste> } = {},
): Groth16Setup {
  assertR1CSShape(r1cs);
  const m = r1cs.constraints.length;
  const { n, k } = domainSizeFor(m);

  const tw: Groth16DevToxicWaste = {
    tau: modFr(options.toxicWaste?.tau ?? randomFrNonZero()),
    alpha: modFr(options.toxicWaste?.alpha ?? randomFrNonZero()),
    beta: modFr(options.toxicWaste?.beta ?? randomFrNonZero()),
    gamma: modFr(options.toxicWaste?.gamma ?? randomFrNonZero()),
    delta: modFr(options.toxicWaste?.delta ?? randomFrNonZero()),
  };
  if (tw.gamma === 0n || tw.delta === 0n) throw new Error('gamma/delta must be non-zero');

  const omega = rootOfUnity(k);
  const nBig = BigInt(n);
  const invN = invFr(nBig);
  const invDelta = invFr(tw.delta);
  const invGamma = invFr(tw.gamma);

  // Domain points and Lagrange-at-tau over the FFT domain:
  //   l_i(tau) = omega^i * (tau^n - 1) / (n * (tau - omega^i))
  const domainPoints: bigint[] = new Array(n);
  {
    let p = 1n;
    for (let i = 0; i < n; i++) {
      domainPoints[i] = p;
      p = modFr(p * omega);
    }
  }
  const tauPowN = powFr(tw.tau, nBig);
  const zTau = modFr(tauPowN - 1n);
  if (zTau === 0n) throw new Error('tau lies in the evaluation domain; pick different toxic waste');
  const invTauDiffs = batchInvFr(domainPoints.map((p) => modFr(tw.tau - p)));
  const lagrange: bigint[] = new Array(n);
  for (let i = 0; i < n; i++) {
    lagrange[i] = modFr(modFr(domainPoints[i] * zTau) * modFr(invN * invTauDiffs[i]));
  }

  const aTau = wireEvaluations(r1cs, lagrange, 'a');
  const bTau = wireEvaluations(r1cs, lagrange, 'b');
  const cTau = wireEvaluations(r1cs, lagrange, 'c');

  const aG1 = aTau.map(g1Mul);
  const bG1 = bTau.map(g1Mul);
  const bG2 = bTau.map(g2Mul);
  const kG1: G1Point[] = [];
  const ic: G1Point[] = [];
  for (let i = 0; i < r1cs.variableCount; i++) {
    const kVal = modFr(tw.beta * aTau[i] + tw.alpha * bTau[i] + cTau[i]);
    if (i <= r1cs.publicInputCount) {
      ic.push(g1Mul(modFr(kVal * invGamma)));
      kG1.push(G1.ZERO);
    } else {
      kG1.push(g1Mul(modFr(kVal * invDelta)));
    }
  }

  // H-query over the coset g*<omega>: with p_i = g*omega^i,
  //   l_i(tau) = p_i * (tau^n - g^n) / (n * g^n * (tau - p_i))
  // and each entry carries the constant factor Z(tau)/delta.
  const hG1: G1Point[] = [];
  if (m > 1) {
    const gPowN = powFr(FR_GENERATOR, nBig);
    const cosetVanishing = modFr(tauPowN - gPowN);
    if (cosetVanishing === 0n) throw new Error('tau lies in the coset domain; pick different toxic waste');
    const cosetPoints = domainPoints.map((p) => modFr(p * FR_GENERATOR));
    const invCosetDiffs = batchInvFr(cosetPoints.map((p) => modFr(tw.tau - p)));
    const commonFactor = modFr(modFr(cosetVanishing * invN) * modFr(invFr(gPowN) * modFr(zTau * invDelta)));
    for (let i = 0; i < n; i++) {
      hG1.push(g1Mul(modFr(modFr(cosetPoints[i] * invCosetDiffs[i]) * commonFactor)));
    }
  }

  return {
    provingKey: {
      r1cs,
      domainSize: n,
      alphaG1: g1Mul(tw.alpha),
      betaG1: g1Mul(tw.beta),
      deltaG1: g1Mul(tw.delta),
      betaG2: g2Mul(tw.beta),
      deltaG2: g2Mul(tw.delta),
      aG1,
      bG1,
      bG2,
      kG1,
      hG1,
    },
    verificationKey: {
      alpha: g1Mul(tw.alpha),
      beta: g2Mul(tw.beta),
      gamma: g2Mul(tw.gamma),
      delta: g2Mul(tw.delta),
      ic,
    },
  };
}

/**
 * Evaluations of the quotient h = (A_w*B_w - C_w) / Z on the coset
 * g*<omega>, via coset FFTs (O(n log n)). On the coset the vanishing
 * polynomial is the constant Z(g*omega^i) = g^n - 1.
 */
function hCosetEvaluations(r1cs: R1CS, witness: readonly bigint[], n: number, omega: bigint): bigint[] {
  const aV = new Array<bigint>(n).fill(0n);
  const bV = new Array<bigint>(n).fill(0n);
  const cV = new Array<bigint>(n).fill(0n);
  for (const [i, constraint] of r1cs.constraints.entries()) {
    aV[i] = evalLinearCombination(constraint.a, witness);
    bV[i] = evalLinearCombination(constraint.b, witness);
    cV[i] = evalLinearCombination(constraint.c, witness);
  }

  const aC = cosetEvaluations(aV, omega, FR_GENERATOR);
  const bC = cosetEvaluations(bV, omega, FR_GENERATOR);
  const cC = cosetEvaluations(cV, omega, FR_GENERATOR);

  const invZCoset = invFr(modFr(powFr(FR_GENERATOR, BigInt(n)) - 1n));
  const out = new Array<bigint>(n);
  for (let i = 0; i < n; i++) {
    out[i] = modFr(modFr(aC[i] * bC[i] - cC[i]) * invZCoset);
  }
  return out;
}

/**
 * Per-proof scalar preparation shared by the sync and worker provers: the
 * reduced witness, the private-wire mask for the K-query, and the quotient
 * evaluations for the H-query.
 */
export interface Groth16ProverScalars {
  witness: bigint[];
  privateWitness: bigint[];
  h: bigint[];
}

export function proverScalars(provingKey: Groth16ProvingKey, witnessIn: readonly bigint[]): Groth16ProverScalars {
  const { r1cs, domainSize } = provingKey;
  assertSatisfiedR1CS(r1cs, witnessIn);
  const witness = witnessIn.map(modFr);
  const privateWitness = witness.map((value, i) => (i > r1cs.publicInputCount ? value : 0n));
  const h = provingKey.hG1.length > 0
    ? hCosetEvaluations(r1cs, witness, domainSize, rootOfUnity(Math.log2(domainSize)))
    : [];
  return { witness, privateWitness, h };
}

/** The five MSM results a Groth16 proof is assembled from. */
export interface Groth16MsmResults {
  /** sum(witness_i * aG1_i) */
  aW: G1Point;
  /** sum(witness_i * bG1_i) */
  b1W: G1Point;
  /** sum(witness_i * bG2_i) */
  b2W: G2Point;
  /** sum(privateWitness_i * kG1_i) */
  kW: G1Point;
  /** sum(h_i * hG1_i) */
  hW: G1Point;
}

/**
 * Assemble the proof from precomputed MSM results — the single place the
 * Groth16 equations live, shared by the sync and the worker prover so both
 * are byte-identical by construction.
 */
export function assembleGroth16Proof(
  provingKey: Groth16ProvingKey,
  scalars: Groth16ProverScalars,
  r: bigint,
  s: bigint,
  msms: Groth16MsmResults,
): Groth16ProofResult {
  const a = provingKey.alphaG1.add(msms.aW).add(mulOrZeroG1(provingKey.deltaG1, r));
  const b1 = provingKey.betaG1.add(msms.b1W).add(mulOrZeroG1(provingKey.deltaG1, s));
  const b2 = provingKey.betaG2.add(msms.b2W).add(mulOrZeroG2(provingKey.deltaG2, s));

  const c = msms.kW
    .add(msms.hW)
    .add(mulOrZeroG1(a, s))
    .add(mulOrZeroG1(b1, r))
    .subtract(mulOrZeroG1(provingKey.deltaG1, modFr(r * s)));

  return {
    proof: { a, b: b2, c },
    publicInputs: scalars.witness.slice(1, provingKey.r1cs.publicInputCount + 1),
  };
}

export function resolveRandomness(randomness: { r?: bigint; s?: bigint }): { r: bigint; s: bigint } {
  return {
    r: randomness.r !== undefined ? modFr(randomness.r) : randomFr(),
    s: randomness.s !== undefined ? modFr(randomness.s) : randomFr(),
  };
}

/**
 * Prove with the point-based CRS only — no toxic waste involved. Randomness
 * r, s defaults to fresh CSPRNG scalars; pass explicitly only for
 * deterministic tests. Single-threaded; see worker-prover.ts for the
 * multi-core variant.
 */
export function proveGroth16(
  provingKey: Groth16ProvingKey,
  witnessIn: readonly bigint[],
  randomness: { r?: bigint; s?: bigint } = {},
): Groth16ProofResult {
  const scalars = proverScalars(provingKey, witnessIn);
  const { r, s } = resolveRandomness(randomness);
  return assembleGroth16Proof(provingKey, scalars, r, s, {
    aW: msmG1(provingKey.aG1, scalars.witness),
    b1W: msmG1(provingKey.bG1, scalars.witness),
    b2W: msmG2(provingKey.bG2, scalars.witness),
    kW: msmG1(provingKey.kG1, scalars.privateWitness),
    hW: provingKey.hG1.length > 0 ? msmG1(provingKey.hG1, scalars.h) : G1.ZERO,
  });
}

/**
 * Prover handle bound to one proving key. With the FFT domain the
 * per-witness quotient work is O(n log n), so unlike the earlier
 * Lagrange-domain implementation there are no heavy tables to cache — this
 * wrapper exists for API stability and as the place where future
 * MSM precomputation would live. Produces byte-identical proofs to
 * proveGroth16.
 */
export interface Groth16Prover {
  provingKey: Groth16ProvingKey;
  prove(witness: readonly bigint[], randomness?: { r?: bigint; s?: bigint }): Groth16ProofResult;
}

export function createGroth16Prover(provingKey: Groth16ProvingKey): Groth16Prover {
  return {
    provingKey,
    prove(witness, randomness = {}) {
      return proveGroth16(provingKey, witness, randomness);
    },
  };
}

// ---------------------------------------------------------------------------
// Serialization: the proving key carries CRS points only, never toxic waste.
// ---------------------------------------------------------------------------

export interface Groth16ProvingKeyJson {
  kind: 'groth16-proving-key';
  /** Version 2 = radix-2 FFT domain. Version 1 (Lagrange domain {1..m}) is retired. */
  version: 2;
  /** Point encoding; absent = compressed. Uncompressed keys are twice the size but load without square roots. */
  encoding?: Groth16PointEncoding;
  r1cs: R1CSJson;
  domainSize: number;
  alphaG1: string;
  betaG1: string;
  deltaG1: string;
  betaG2: string;
  deltaG2: string;
  aG1: string[];
  bG1: string[];
  bG2: string[];
  kG1: string[];
  hG1: string[];
}

export type Groth16PointEncoding = 'compressed' | 'uncompressed';

export interface ProvingKeyToJsonOptions {
  /** Default 'compressed'. */
  encoding?: Groth16PointEncoding;
}

export interface ProvingKeyFromJsonOptions {
  /**
   * Default false. True skips the prime-order subgroup check on uncompressed
   * points. Only for a key from your own setup: a bad point then yields proofs
   * that fail verification. Compressed keys are always fully checked.
   */
  skipSubgroupCheck?: boolean;
}

export function provingKeyToJson(pk: Groth16ProvingKey, options: ProvingKeyToJsonOptions = {}): Groth16ProvingKeyJson {
  const encoding = options.encoding ?? 'compressed';
  if (encoding !== 'compressed' && encoding !== 'uncompressed') throw new Error(`unknown point encoding: ${encoding}`);
  const uncompressed = encoding === 'uncompressed';
  const h1 = (p: G1Point) => bytesToHex(uncompressed ? g1Uncompressed(p) : g1Compress(p));
  const h2 = (p: G2Point) => bytesToHex(uncompressed ? g2Uncompressed(p) : g2Compress(p));
  return {
    kind: 'groth16-proving-key',
    version: 2,
    ...(uncompressed ? { encoding } : {}),
    r1cs: r1csToJson(pk.r1cs),
    domainSize: pk.domainSize,
    alphaG1: h1(pk.alphaG1),
    betaG1: h1(pk.betaG1),
    deltaG1: h1(pk.deltaG1),
    betaG2: h2(pk.betaG2),
    deltaG2: h2(pk.deltaG2),
    aG1: pk.aG1.map(h1),
    bG1: pk.bG1.map(h1),
    bG2: pk.bG2.map(h2),
    kG1: pk.kG1.map(h1),
    hG1: pk.hG1.map(h1),
  };
}

export function provingKeyFromJson(value: unknown, options: ProvingKeyFromJsonOptions = {}): Groth16ProvingKey {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('proving key must be an object');
  }
  const raw = value as Record<string, unknown>;
  if (raw.kind !== 'groth16-proving-key') throw new Error('kind must be groth16-proving-key');
  if (raw.version === 1) {
    throw new Error(
      'version 1 proving keys (Lagrange domain) are retired; regenerate the setup '
      + '(this changes the VK and the on-chain policyId)',
    );
  }
  if (raw.version !== 2) throw new Error('version must be 2');
  const encoding = raw.encoding ?? 'compressed';
  if (encoding !== 'compressed' && encoding !== 'uncompressed') throw new Error(`unknown point encoding: ${String(encoding)}`);
  const r1cs = r1csFromJson(raw.r1cs);
  const m = r1cs.constraints.length;
  const { n } = domainSizeFor(m);
  if (raw.domainSize !== n) {
    throw new Error(`domainSize must be ${n} for ${m} constraints, got ${raw.domainSize}`);
  }

  const decode = { checkSubgroup: options.skipSubgroupCheck !== true };
  const p1 = (v: unknown, label: string): G1Point => {
    if (typeof v !== 'string') throw new Error(`${label} must be ${encoding} G1 hex`);
    return encoding === 'uncompressed' ? g1FromUncompressed(v, decode) : g1FromCompressed(v);
  };
  const p2 = (v: unknown, label: string): G2Point => {
    if (typeof v !== 'string') throw new Error(`${label} must be ${encoding} G2 hex`);
    return encoding === 'uncompressed' ? g2FromUncompressed(v, decode) : g2FromCompressed(v);
  };
  const arr1 = (v: unknown, label: string, expected: number): G1Point[] => {
    if (!Array.isArray(v) || v.length !== expected) throw new Error(`${label} must be an array of length ${expected}`);
    return v.map((entry, i) => p1(entry, `${label}[${i}]`));
  };
  const arr2 = (v: unknown, label: string, expected: number): G2Point[] => {
    if (!Array.isArray(v) || v.length !== expected) throw new Error(`${label} must be an array of length ${expected}`);
    return v.map((entry, i) => p2(entry, `${label}[${i}]`));
  };

  return {
    r1cs,
    domainSize: n,
    alphaG1: p1(raw.alphaG1, 'alphaG1'),
    betaG1: p1(raw.betaG1, 'betaG1'),
    deltaG1: p1(raw.deltaG1, 'deltaG1'),
    betaG2: p2(raw.betaG2, 'betaG2'),
    deltaG2: p2(raw.deltaG2, 'deltaG2'),
    aG1: arr1(raw.aG1, 'aG1', r1cs.variableCount),
    bG1: arr1(raw.bG1, 'bG1', r1cs.variableCount),
    bG2: arr2(raw.bG2, 'bG2', r1cs.variableCount),
    kG1: arr1(raw.kG1, 'kG1', r1cs.variableCount),
    hG1: arr1(raw.hG1, 'hG1', m > 1 ? n : 0),
  };
}
