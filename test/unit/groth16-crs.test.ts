import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { CircuitBuilder } from '../../src/groth16/circuit-builder';
import { poseidonHashGadget } from '../../src/groth16/gadgets/poseidon';
import { createGroth16Prover, provingKeyFromJson, provingKeyToJson, proveGroth16, setupGroth16 } from '../../src/groth16/crs';
import { proveGroth16Dev, setupGroth16Dev } from '../../src/groth16/prove';
import { verifyGroth16 } from '../../src/groth16/verify';
import { bls12_381 } from '@noble/curves/bls12-381';
import {
  G1,
  G2,
  g1Compress,
  g2Compress,
  g1FromUncompressed,
  g2FromUncompressed,
  g1Uncompressed,
  g2Uncompressed,
  bytesToHex,
} from '../../src/groth16/points';
import { POSEIDON_BLS12_381_T3 } from '../../src/poseidon/params-bls12-381-t3';
import { poseidonHash } from '../../src/poseidon/poseidon';

/** x^3 = z with z public: multi-constraint, non-trivial quotient polynomial h. */
function cubeCircuit() {
  const builder = new CircuitBuilder();
  const z = builder.publicInput('z');
  const x = builder.privateInput('x');
  const y = builder.mul(x, x, 'y');
  const cube = builder.mul(y, x, 'cube');
  builder.assertEqual(cube, z);
  return { builder, r1cs: builder.build(), z };
}

const TEST_TOXIC_WASTE = { tau: 0x777n, alpha: 0x111n, beta: 0x222n, gamma: 0x333n, delta: 0x444n };

describe('groth16 CRS setup + point-based prover', () => {
  it('proves and verifies a multi-constraint circuit (h != 0)', () => {
    const { builder, r1cs } = cubeCircuit();
    const witness = builder.witness({ z: 27n, x: 3n });
    const { provingKey, verificationKey } = setupGroth16(r1cs);

    const { proof, publicInputs } = proveGroth16(provingKey, witness);
    assert.deepEqual(publicInputs, [27n]);
    assert.equal(verifyGroth16(verificationKey, proof, publicInputs), true);
    assert.equal(verifyGroth16(verificationKey, proof, [28n]), false);
  });

  it('proving key carries no toxic waste fields', () => {
    const { r1cs } = cubeCircuit();
    const { provingKey } = setupGroth16(r1cs);
    for (const key of ['tau', 'alpha', 'beta', 'gamma', 'delta', 'toxicWaste']) {
      assert.equal(key in (provingKey as unknown as Record<string, unknown>), false, key);
    }
  });

  it('is deterministic under explicit toxic waste; dev setup keeps its own domain', () => {
    const { builder, r1cs } = cubeCircuit();
    const witness = builder.witness({ z: 27n, x: 3n });

    const crs1 = setupGroth16(r1cs, { toxicWaste: TEST_TOXIC_WASTE });
    const crs2 = setupGroth16(r1cs, { toxicWaste: TEST_TOXIC_WASTE });
    // Same toxic waste -> identical CRS VK (setup is deterministic).
    for (let i = 0; i < crs1.verificationKey.ic.length; i++) {
      assert.equal(
        bytesToHex(g1Compress(crs1.verificationKey.ic[i])),
        bytesToHex(g1Compress(crs2.verificationKey.ic[i])),
        `ic[${i}]`,
      );
    }

    // The dev setup lives on the legacy Lagrange domain {1..m}; its VK (and
    // therefore the pinned dev policyIds and the generated Aiken vectors)
    // must NOT change with the FFT-domain CRS. Different domains -> the two
    // setups intentionally produce DIFFERENT keys, and each verifies its own
    // prover's proofs.
    const dev = setupGroth16Dev(r1cs, TEST_TOXIC_WASTE);
    assert.notEqual(
      bytesToHex(g1Compress(crs1.verificationKey.ic[0])),
      bytesToHex(g1Compress(dev.verificationKey.ic[0])),
    );
    const fromCrs = proveGroth16(crs1.provingKey, witness, { r: 0x1111n, s: 0x2222n });
    const fromDev = proveGroth16Dev(dev.provingKey, witness, { r: 0x1111n, s: 0x2222n });
    assert.equal(verifyGroth16(crs1.verificationKey, fromCrs.proof, fromCrs.publicInputs), true);
    assert.equal(verifyGroth16(dev.verificationKey, fromDev.proof, fromDev.publicInputs), true);
    // Cross-domain proofs must NOT verify against the other VK.
    assert.equal(verifyGroth16(dev.verificationKey, fromCrs.proof, fromCrs.publicInputs), false);
  });

  it('domain sizes: power-of-two padding and empty H for single constraints', () => {
    const { r1cs } = cubeCircuit(); // 3 constraints -> domain 4
    const { provingKey } = setupGroth16(r1cs);
    assert.equal(provingKey.domainSize, 4);
    assert.equal(provingKey.hG1.length, 4);
  });

  it('rejects retired version-1 proving key artifacts with a clear error', () => {
    const { r1cs } = cubeCircuit();
    const { provingKey } = setupGroth16(r1cs);
    const json = provingKeyToJson(provingKey) as unknown as Record<string, unknown>;
    json.version = 1;
    assert.throws(() => provingKeyFromJson(json), /version 1 proving keys .* retired/);
  });

  it('handles a single-constraint circuit (empty H-query)', () => {
    const builder = new CircuitBuilder();
    const c = builder.publicInput('c');
    const a = builder.privateInput('a');
    const b = builder.privateInput('b');
    builder.assertMul(a, b, c);
    const r1cs = builder.build();

    const { provingKey, verificationKey } = setupGroth16(r1cs);
    assert.equal(provingKey.hG1.length, 0);
    const witness = builder.witness({ c: 15n, a: 3n, b: 5n });
    const { proof, publicInputs } = proveGroth16(provingKey, witness);
    assert.equal(verifyGroth16(verificationKey, proof, publicInputs), true);
  });

  it('proves a Poseidon preimage circuit (real gadget workload)', () => {
    const builder = new CircuitBuilder();
    const expected = builder.publicInput('expected');
    const a = builder.privateInput('a');
    const b = builder.privateInput('b');
    const out = poseidonHashGadget(builder, POSEIDON_BLS12_381_T3, a, b);
    builder.assertEqual(out, expected);
    const r1cs = builder.build();

    const hash = poseidonHash(POSEIDON_BLS12_381_T3, 7n, 11n);
    const witness = builder.witness({ expected: hash, a: 7n, b: 11n });

    const { provingKey, verificationKey } = setupGroth16(r1cs);
    const { proof, publicInputs } = proveGroth16(provingKey, witness);
    assert.equal(verifyGroth16(verificationKey, proof, publicInputs), true);
    // A different claimed hash must not verify.
    assert.equal(verifyGroth16(verificationKey, proof, [poseidonHash(POSEIDON_BLS12_381_T3, 7n, 12n)]), false);
  });

  it('round-trips the proving key through JSON (points only) and still proves', () => {
    const { builder, r1cs } = cubeCircuit();
    const witness = builder.witness({ z: 27n, x: 3n });
    const { provingKey, verificationKey } = setupGroth16(r1cs);

    const json = provingKeyToJson(provingKey);
    assert.equal(json.kind, 'groth16-proving-key');
    const text = JSON.stringify(json);
    for (const key of ['tau', 'toxicWaste']) assert.equal(text.includes(key), false, key);

    const restored = provingKeyFromJson(JSON.parse(text));
    const { proof, publicInputs } = proveGroth16(restored, witness);
    assert.equal(verifyGroth16(verificationKey, proof, publicInputs), true);
  });

  it('prepared prover (createGroth16Prover) is byte-identical to proveGroth16', () => {
    const { builder, r1cs } = cubeCircuit();
    const witness = builder.witness({ z: 27n, x: 3n });
    const { provingKey, verificationKey } = setupGroth16(r1cs);
    const prover = createGroth16Prover(provingKey);

    const direct = proveGroth16(provingKey, witness, { r: 7n, s: 13n });
    const prepared = prover.prove(witness, { r: 7n, s: 13n });
    assert.equal(bytesToHex(g1Compress(prepared.proof.a)), bytesToHex(g1Compress(direct.proof.a)));
    assert.equal(bytesToHex(g2Compress(prepared.proof.b)), bytesToHex(g2Compress(direct.proof.b)));
    assert.equal(bytesToHex(g1Compress(prepared.proof.c)), bytesToHex(g1Compress(direct.proof.c)));
    assert.equal(verifyGroth16(verificationKey, prepared.proof, prepared.publicInputs), true);

    // A second proof reuses the precompute and stays correct.
    const witness2 = builder.witness({ z: 125n, x: 5n });
    const second = prover.prove(witness2);
    assert.equal(verifyGroth16(verificationKey, second.proof, second.publicInputs), true);
  });

  it('fresh randomness produces distinct proofs for the same witness, both valid', () => {
    const { builder, r1cs } = cubeCircuit();
    const witness = builder.witness({ z: 27n, x: 3n });
    const { provingKey, verificationKey } = setupGroth16(r1cs);

    const p1 = proveGroth16(provingKey, witness);
    const p2 = proveGroth16(provingKey, witness);
    assert.notEqual(bytesToHex(g1Compress(p1.proof.a)), bytesToHex(g1Compress(p2.proof.a)));
    assert.equal(verifyGroth16(verificationKey, p1.proof, p1.publicInputs), true);
    assert.equal(verifyGroth16(verificationKey, p2.proof, p2.publicInputs), true);
  });
});

describe('groth16 proving key: uncompressed encoding', () => {
  it('round-trips an uncompressed key, with and without the subgroup check, and still proves', () => {
    const { builder, r1cs } = cubeCircuit();
    const witness = builder.witness({ z: 27n, x: 3n });
    const { provingKey, verificationKey } = setupGroth16(r1cs);

    const json = provingKeyToJson(provingKey, { encoding: 'uncompressed' });
    assert.equal(json.encoding, 'uncompressed');
    assert.equal(json.alphaG1.length, 192);
    assert.equal(json.betaG2.length, 384);
    const text = JSON.stringify(json);

    for (const skipSubgroupCheck of [false, true]) {
      const restored = provingKeyFromJson(JSON.parse(text), { skipSubgroupCheck });
      // Same points as the compressed form, including identity entries.
      assert.deepEqual(provingKeyToJson(restored), provingKeyToJson(provingKey));
      const { proof, publicInputs } = proveGroth16(restored, witness);
      assert.equal(verifyGroth16(verificationKey, proof, publicInputs), true);
    }
  });

  it('keeps compressed as the default encoding', () => {
    const { r1cs } = cubeCircuit();
    const json = provingKeyToJson(setupGroth16(r1cs).provingKey);
    assert.equal('encoding' in json, false);
    assert.equal(json.alphaG1.length, 96);
  });

  it('rejects unknown encodings and points that do not match the declared encoding', () => {
    const { r1cs } = cubeCircuit();
    const { provingKey } = setupGroth16(r1cs);
    const unknown = { ...provingKeyToJson(provingKey), encoding: 'binary' };
    assert.throws(() => provingKeyFromJson(unknown), /unknown point encoding: binary/);
    const mismatched = { ...provingKeyToJson(provingKey), encoding: 'uncompressed' };
    assert.throws(() => provingKeyFromJson(mismatched), /uncompressed G1 must be 96 bytes/);
  });
});

describe('uncompressed point decoding', () => {
  const Fp = bls12_381.fields.Fp;
  const Fp2 = bls12_381.fields.Fp2;

  // noble's encoder refuses points outside the subgroup, so build the bytes directly.
  const be = (v: bigint) => Uint8Array.from(Buffer.from(v.toString(16).padStart(96, '0'), 'hex'));
  const concat = (...parts: Uint8Array[]) => Uint8Array.from(Buffer.concat(parts));

  /** A point on the G1 curve outside the prime-order subgroup. */
  function g1OffSubgroup(): Uint8Array {
    for (let x = 1n; ; x++) {
      const y = (() => { try { return Fp.sqrt(bls12_381.G1.weierstrassEquation(x)); } catch { return undefined; } })();
      if (y === undefined) continue;
      if (!G1.fromAffine({ x, y }).isTorsionFree()) return concat(be(x), be(y));
    }
  }

  /** A point on the G2 curve outside the prime-order subgroup. */
  function g2OffSubgroup(): Uint8Array {
    for (let c0 = 1n; ; c0++) {
      const x = Fp2.fromBigTuple([c0, 1n]);
      const y = (() => { try { return Fp2.sqrt(bls12_381.G2.weierstrassEquation(x)); } catch { return undefined; } })();
      if (y === undefined || !Fp2.eql(Fp2.sqr(y), bls12_381.G2.weierstrassEquation(x))) continue;
      if (!G2.fromAffine({ x, y }).isTorsionFree()) return concat(be(x.c1), be(x.c0), be(y.c1), be(y.c0));
    }
  }

  it('decodes the same points as noble, including the point at infinity', () => {
    for (const k of [1n, 2n, 0xdeadbeefn]) {
      const p1 = G1.BASE.multiply(k);
      const p2 = G2.BASE.multiply(k);
      assert.equal(g1FromUncompressed(g1Uncompressed(p1)).equals(p1), true);
      assert.equal(g2FromUncompressed(bytesToHex(g2Uncompressed(p2))).equals(p2), true);
      assert.equal(g1FromUncompressed(g1Uncompressed(p1), { checkSubgroup: false }).equals(p1), true);
      assert.equal(g2FromUncompressed(g2Uncompressed(p2), { checkSubgroup: false }).equals(p2), true);
    }
    assert.equal(g1FromUncompressed(g1Uncompressed(G1.ZERO)).equals(G1.ZERO), true);
    assert.equal(g2FromUncompressed(g2Uncompressed(G2.ZERO)).equals(G2.ZERO), true);
  });

  it('always rejects points off the curve, even without the subgroup check', () => {
    const g1 = g1Uncompressed(G1.BASE);
    g1[95] ^= 1;
    assert.throws(() => g1FromUncompressed(g1, { checkSubgroup: false }), /G1: point is not on the curve/);
    const g2 = g2Uncompressed(G2.BASE);
    g2[191] ^= 1;
    assert.throws(() => g2FromUncompressed(g2, { checkSubgroup: false }), /G2: point is not on the curve/);
  });

  it('rejects points outside the subgroup unless the check is skipped', () => {
    const g1 = g1OffSubgroup();
    assert.throws(() => g1FromUncompressed(g1), /G1: point is not in the prime-order subgroup/);
    assert.doesNotThrow(() => g1FromUncompressed(g1, { checkSubgroup: false }));
    const g2 = g2OffSubgroup();
    assert.throws(() => g2FromUncompressed(g2), /G2: point is not in the prime-order subgroup/);
    assert.doesNotThrow(() => g2FromUncompressed(g2, { checkSubgroup: false }));
  });

  it('rejects bad flags, non-field coordinates and a non-empty infinity', () => {
    const compressedFlag = g1Uncompressed(G1.BASE);
    compressedFlag[0] |= 0x80;
    assert.throws(() => g1FromUncompressed(compressedFlag), /compressed flag set/);
    const sortFlag = g1Uncompressed(G1.BASE);
    sortFlag[0] |= 0x20;
    assert.throws(() => g1FromUncompressed(sortFlag), /sort flag set/);
    const infinity = g1Uncompressed(G1.ZERO);
    infinity[95] = 1;
    assert.throws(() => g1FromUncompressed(infinity), /non-zero point at infinity/);
    const tooBig = new Uint8Array(96).fill(0x1f);
    assert.throws(() => g1FromUncompressed(tooBig), /coordinate is not a field element/);
  });
});
