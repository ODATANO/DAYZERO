import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { CircuitBuilder } from '../../src/groth16/circuit-builder';
import { poseidonHashGadget } from '../../src/groth16/gadgets/poseidon';
import { createGroth16Prover, provingKeyFromJson, provingKeyToJson, proveGroth16, setupGroth16 } from '../../src/groth16/crs';
import { proveGroth16Dev, setupGroth16Dev } from '../../src/groth16/prove';
import { verifyGroth16 } from '../../src/groth16/verify';
import { g1Compress, g2Compress, bytesToHex } from '../../src/groth16/points';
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
