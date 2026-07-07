import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { POSEIDON_BLS12_381_T3, BLS12_381_FR } from '../../src/poseidon/params-bls12-381-t3';
import { poseidonHash, poseidonHashN, poseidonMerkleRoot } from '../../src/poseidon/poseidon';

const P = POSEIDON_BLS12_381_T3;

// Locked regression fixtures: outputs of the Grain-LFSR parameter set from
// the Poseidon reference implementation (hadeshash), cross-verified against
// live on-chain anchors. Any divergence here means different poseidonRoots —
// i.e. broken on-chain compatibility.
const LOCKED_FIXTURES: Array<[bigint, bigint, string]> = [
  [0n, 0n, '57c7e6cea4c40c3956e13ae6f8d644edff6f14577a581058eaa651b4675c7156'],
  [1n, 2n, '28ce19420fc246a05553ad1e8c98f5c9d67166be2c18e9e4cb4b4e317dd2a78a'],
  [123n, 456n, '6eadb49364ff22d841d40765ef4ac418f19467e8511541850aebf2936338a0fa'],
];

describe('poseidon BLS12-381 t=3', () => {
  it('matches the locked regression fixtures', () => {
    for (const [a, b, expectedHex] of LOCKED_FIXTURES) {
      assert.equal(poseidonHash(P, a, b), BigInt('0x' + expectedHex), `Poseidon(${a}, ${b})`);
    }
  });

  it('has well-formed params (195 round constants, 3x3 MDS, all in field)', () => {
    assert.equal(P.c.length, (P.rf + P.rp) * P.t);
    assert.equal(P.m.length, P.t * P.t);
    for (const v of [...P.c, ...P.m]) {
      assert.ok(v >= 0n && v < BLS12_381_FR);
    }
  });

  it('reduces inputs mod prime on entry', () => {
    assert.equal(poseidonHash(P, BLS12_381_FR + 1n, BLS12_381_FR + 2n), poseidonHash(P, 1n, 2n));
  });

  it('output is always in [0, prime)', () => {
    for (let i = 0n; i < 8n; i++) {
      const h = poseidonHash(P, i, i * 7919n);
      assert.ok(h >= 0n && h < BLS12_381_FR);
    }
  });

  it('hashN follows the left-fold convention', () => {
    assert.equal(poseidonHashN(P, 7n), poseidonHash(P, 7n, 0n));
    assert.equal(poseidonHashN(P, 7n, 11n), poseidonHash(P, 7n, 11n));
    assert.equal(
      poseidonHashN(P, 7n, 11n, 13n),
      poseidonHash(P, poseidonHash(P, 7n, 11n), 13n),
    );
    assert.throws(() => poseidonHashN(P));
  });

  it('merkle root: depth 4 pads with Poseidon(0,0) like the DAYPASS tree', () => {
    const empty = poseidonHash(P, 0n, 0n);
    const leaves = [1n, 2n, 3n];
    const root = poseidonMerkleRoot(P, leaves, 4);

    // Manual fold of the padded layer.
    let layer = [...leaves, ...Array(13).fill(empty)] as bigint[];
    while (layer.length > 1) {
      const next: bigint[] = [];
      for (let i = 0; i < layer.length; i += 2) next.push(poseidonHash(P, layer[i], layer[i + 1]));
      layer = next;
    }
    assert.equal(root, layer[0]);
    assert.throws(() => poseidonMerkleRoot(P, Array(17).fill(1n), 4));
  });

  it('merkle root handles depth 0 and sparse empty subtrees', () => {
    const empty = poseidonHash(P, 0n, 0n);
    assert.equal(poseidonMerkleRoot(P, [], 0), empty);
    assert.equal(poseidonMerkleRoot(P, [42n], 0), 42n);
    assert.throws(() => poseidonMerkleRoot(P, [1n, 2n], 0));

    let emptyRoot = empty;
    for (let i = 0; i < 64; i++) emptyRoot = poseidonHash(P, emptyRoot, emptyRoot);
    assert.equal(poseidonMerkleRoot(P, [], 64), emptyRoot);
  });

  it('rejects invalid merkle depths', () => {
    for (const depth of [-1, 0.5, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 1025]) {
      assert.throws(() => poseidonMerkleRoot(P, [], depth), `depth ${depth}`);
    }
  });
});
