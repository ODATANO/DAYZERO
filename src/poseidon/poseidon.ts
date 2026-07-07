/**
 * Off-circuit Poseidon hash, the t=3, alpha=5 two-to-one instantiation from
 * the Poseidon paper (https://eprint.iacr.org/2019/458).
 *
 * Compatibility contract: two Poseidon implementations interoperate if and
 * only if they use equal params (prime, t, alpha, rf, rp, C, M). The
 * BLS12-381 preset in params-bls12-381-t3.ts comes from the paper's
 * Grain-LFSR reference generator (hadeshash) and is pinned by locked
 * regression fixtures.
 */

export interface PoseidonParams {
  /** Scalar field prime the permutation operates over. */
  prime: bigint;
  /** State width. */
  t: number;
  /** S-box exponent. */
  alpha: number;
  /** Number of full rounds. */
  rf: number;
  /** Number of partial rounds. */
  rp: number;
  /** Round constants, length (rf + rp) * t, row-major per round. */
  c: bigint[];
  /** MDS matrix, length t * t, row-major. */
  m: bigint[];
}

function mod(x: bigint, p: bigint): bigint {
  const r = x % p;
  return r < 0n ? r + p : r;
}

function sbox5(x: bigint, p: bigint): bigint {
  const x2 = (x * x) % p;
  const x4 = (x2 * x2) % p;
  return (x4 * x) % p;
}

function assertT3Alpha5(params: PoseidonParams): void {
  if (params.t !== 3 || params.alpha !== 5) {
    throw new Error(`poseidonHash supports only t=3, alpha=5 (got t=${params.t}, alpha=${params.alpha})`);
  }
  if (params.c.length !== (params.rf + params.rp) * params.t) {
    throw new Error(`round constants length must be (rf+rp)*t=${(params.rf + params.rp) * params.t}, got ${params.c.length}`);
  }
  if (params.m.length !== params.t * params.t) {
    throw new Error(`MDS length must be t*t=${params.t * params.t}, got ${params.m.length}`);
  }
}

function assertMerkleDepth(depth: number): void {
  if (!Number.isSafeInteger(depth) || depth < 0) {
    throw new Error(`depth must be a non-negative safe integer, got ${depth}`);
  }
  if (depth > 1024) {
    throw new Error(`depth is too large: ${depth}`);
  }
}

/**
 * Two-to-one Poseidon hash: permute state (0, a, b), return state[0].
 * Inputs are reduced mod prime on entry, so any non-negative bigint is
 * accepted.
 */
export function poseidonHash(params: PoseidonParams, a: bigint, b: bigint): bigint {
  assertT3Alpha5(params);
  const p = params.prime;
  const { rf, rp, c, m } = params;
  const totalRounds = rf + rp;
  const halfRf = rf / 2;

  let s0 = 0n;
  let s1 = mod(a, p);
  let s2 = mod(b, p);

  for (let r = 0; r < totalRounds; r++) {
    // AddRoundConstants
    s0 = (s0 + c[r * 3]) % p;
    s1 = (s1 + c[r * 3 + 1]) % p;
    s2 = (s2 + c[r * 3 + 2]) % p;

    // S-box (x^5): full rounds hit the whole state, partial rounds only s0
    if (r < halfRf || r >= halfRf + rp) {
      s0 = sbox5(s0, p);
      s1 = sbox5(s1, p);
      s2 = sbox5(s2, p);
    } else {
      s0 = sbox5(s0, p);
    }

    // MDS matrix multiplication (t=3)
    const t0 = (m[0] * s0 + m[1] * s1 + m[2] * s2) % p;
    const t1 = (m[3] * s0 + m[4] * s1 + m[5] * s2) % p;
    const t2 = (m[6] * s0 + m[7] * s1 + m[8] * s2) % p;
    s0 = t0;
    s1 = t1;
    s2 = t2;
  }

  return s0;
}

/**
 * Variable-arity left-fold hash: one input hashes as (x, 0) (a DAYZERO
 * convention, not part of the Poseidon spec), N inputs fold as
 * hash(...hash(hash(a, b), c)...).
 */
export function poseidonHashN(params: PoseidonParams, ...inputs: bigint[]): bigint {
  if (inputs.length === 0) throw new Error('inputs must not be empty');
  if (inputs.length === 1) return poseidonHash(params, inputs[0], 0n);
  let acc = poseidonHash(params, inputs[0], inputs[1]);
  for (let i = 2; i < inputs.length; i++) {
    acc = poseidonHash(params, acc, inputs[i]);
  }
  return acc;
}

/**
 * Fixed-depth binary Poseidon Merkle root. Pads the leaf layer to 2^depth
 * with `emptyLeaf` (default: poseidonHash(0, 0), the DAYPASS tree
 * convention), then folds pairs with the two-to-one hash.
 */
export function poseidonMerkleRoot(
  params: PoseidonParams,
  leaves: bigint[],
  depth: number,
  emptyLeaf?: bigint,
): bigint {
  assertMerkleDepth(depth);
  if (depth <= 31) {
    const size = 2 ** depth;
    if (leaves.length > size) {
      throw new Error(`too many leaves for depth ${depth}: ${leaves.length} > ${size}`);
    }
  }

  let defaultNode = emptyLeaf ?? poseidonHash(params, 0n, 0n);
  let layer = [...leaves];
  for (let level = 0; level < depth; level++) {
    const next: bigint[] = [];
    for (let i = 0; i < layer.length; i += 2) {
      next.push(poseidonHash(params, layer[i], i + 1 < layer.length ? layer[i + 1] : defaultNode));
    }
    layer = next;
    defaultNode = poseidonHash(params, defaultNode, defaultNode);
  }
  return layer.length === 0 ? defaultNode : layer[0];
}
