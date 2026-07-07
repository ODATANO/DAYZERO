import { CircuitBuilder, type CircuitWire, type LinearInput } from '../circuit-builder';
import type { PoseidonParams } from '../../poseidon/poseidon';

export interface PoseidonGadgetOptions {
  prefix?: string;
}

function assertT3Alpha5(params: PoseidonParams): void {
  if (params.t !== 3 || params.alpha !== 5) {
    throw new Error(`Poseidon gadget supports only t=3, alpha=5 (got t=${params.t}, alpha=${params.alpha})`);
  }
  if (params.c.length !== (params.rf + params.rp) * params.t) {
    throw new Error(`round constants length must be (rf+rp)*t=${(params.rf + params.rp) * params.t}, got ${params.c.length}`);
  }
  if (params.m.length !== params.t * params.t) {
    throw new Error(`MDS length must be t*t=${params.t * params.t}, got ${params.m.length}`);
  }
}

function sbox5(builder: CircuitBuilder, x: LinearInput, prefix: string): CircuitWire {
  const x2 = builder.mul(x, x, `${prefix}_x2`);
  const x4 = builder.mul(x2, x2, `${prefix}_x4`);
  return builder.mul(x4, x, `${prefix}_x5`);
}

function mdsRow(builder: CircuitBuilder, row: number, state: readonly LinearInput[], params: PoseidonParams) {
  return builder.add(
    builder.scale(state[0], params.m[row * 3]),
    builder.scale(state[1], params.m[row * 3 + 1]),
    builder.scale(state[2], params.m[row * 3 + 2]),
  );
}

/**
 * Constrain the t=3, alpha=5 Poseidon two-to-one hash:
 * state starts as (0, left, right), then the gadget returns state[0].
 */
export function poseidonHashGadget(
  builder: CircuitBuilder,
  params: PoseidonParams,
  left: LinearInput,
  right: LinearInput,
  options: PoseidonGadgetOptions = {},
): CircuitWire {
  assertT3Alpha5(params);
  const prefix = options.prefix ?? 'poseidon';
  const { rf, rp, c } = params;
  const totalRounds = rf + rp;
  const halfRf = rf / 2;

  let state: LinearInput[] = [0n, left, right];
  for (let round = 0; round < totalRounds; round++) {
    state = [
      builder.add(state[0], c[round * 3]),
      builder.add(state[1], c[round * 3 + 1]),
      builder.add(state[2], c[round * 3 + 2]),
    ];

    if (round < halfRf || round >= halfRf + rp) {
      state = state.map((x, i) => sbox5(builder, x, `${prefix}_r${round}_s${i}`));
    } else {
      state = [sbox5(builder, state[0], `${prefix}_r${round}_s0`), state[1], state[2]];
    }

    state = [
      mdsRow(builder, 0, state, params),
      mdsRow(builder, 1, state, params),
      mdsRow(builder, 2, state, params),
    ];
  }

  const out = builder.computedAux(`${prefix}_out`, (assignment) => {
    let acc = 0n;
    for (const term of builder.linear(state[0])) {
      acc += term.coefficient * assignment[term.variable];
    }
    return acc;
  });
  builder.assertEqual(out, state[0]);
  return out;
}

export function poseidonMerkleRootGadget(
  builder: CircuitBuilder,
  params: PoseidonParams,
  leaf: LinearInput,
  siblings: readonly LinearInput[],
  pathBits: readonly LinearInput[],
  options: PoseidonGadgetOptions = {},
): CircuitWire {
  if (siblings.length !== pathBits.length) {
    throw new Error(`siblings/pathBits length mismatch: ${siblings.length} != ${pathBits.length}`);
  }
  const prefix = options.prefix ?? 'poseidon_merkle';
  let node: LinearInput = leaf;
  for (let i = 0; i < siblings.length; i++) {
    const [left, right] = builder.conditionalSwap(node, siblings[i], pathBits[i], `${prefix}_level_${i}_order`);
    node = poseidonHashGadget(builder, params, left, right, { prefix: `${prefix}_level_${i}_hash` });
  }
  if (node && typeof node === 'object' && !Array.isArray(node) && 'id' in node) return node as CircuitWire;
  const out = builder.computedAux(`${prefix}_out`, (assignment) => {
    let acc = 0n;
    for (const term of builder.linear(node)) acc += term.coefficient * assignment[term.variable];
    return acc;
  });
  builder.assertEqual(out, node);
  return out;
}
