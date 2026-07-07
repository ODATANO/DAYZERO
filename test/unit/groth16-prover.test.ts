import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import {
  groth16DevSetupFromJson,
  groth16DevSetupToJson,
  proveGroth16Dev,
  setupGroth16Dev,
  verifyGroth16,
  type R1CS,
} from '../../src';

// Wires: [1, c, a, b]. Public input: c. Constraint: a * b = c.
const MUL_R1CS: R1CS = {
  variableCount: 4,
  publicInputCount: 1,
  constraints: [
    {
      a: [{ variable: 2, coefficient: 1n }],
      b: [{ variable: 3, coefficient: 1n }],
      c: [{ variable: 1, coefficient: 1n }],
    },
  ],
};

describe('generic Groth16 dev prover', () => {
  it('creates a proof that verifies with the generic verifier', () => {
    const setup = setupGroth16Dev(MUL_R1CS);
    const { proof, publicInputs } = proveGroth16Dev(setup.provingKey, [1n, 15n, 3n, 5n]);

    assert.deepEqual(publicInputs, [15n]);
    assert.equal(verifyGroth16(setup.verificationKey, proof, publicInputs), true);
  });

  it('rejects the proof against the wrong public input', () => {
    const setup = setupGroth16Dev(MUL_R1CS);
    const { proof } = proveGroth16Dev(setup.provingKey, [1n, 15n, 3n, 5n]);

    assert.equal(verifyGroth16(setup.verificationKey, proof, [16n]), false);
  });

  it('supports different witnesses and proof randomness', () => {
    const setup = setupGroth16Dev(MUL_R1CS, { tau: 9n });
    for (const [a, b, r, s] of [
      [1n, 1n, 7n, 13n],
      [123456789n, 987654321n, 0x5555n, 0x7777n],
      [2n ** 120n, 3n, 5n, 6n],
    ] as const) {
      const c = a * b;
      const { proof, publicInputs } = proveGroth16Dev(setup.provingKey, [1n, c, a, b], { r, s });
      assert.equal(verifyGroth16(setup.verificationKey, proof, publicInputs), true, `witness ${a} * ${b}`);
    }
  });

  it('round-trips dev setup artifacts through canonical JSON', () => {
    const setup = setupGroth16Dev(MUL_R1CS, { tau: 9n });
    const json = groth16DevSetupToJson(setup);
    const imported = groth16DevSetupFromJson(JSON.parse(JSON.stringify(json)));
    const { proof, publicInputs } = proveGroth16Dev(imported.provingKey, [1n, 42n, 6n, 7n]);

    assert.equal(json.kind, 'groth16-dev-setup');
    assert.equal(json.provingKey.aTau.length, MUL_R1CS.variableCount);
    assert.deepEqual(publicInputs, [42n]);
    assert.equal(verifyGroth16(imported.verificationKey, proof, publicInputs), true);
  });

  it('rejects malformed dev setup artifacts', () => {
    const json = groth16DevSetupToJson(setupGroth16Dev(MUL_R1CS));
    assert.throws(() => groth16DevSetupFromJson({
      ...json,
      provingKey: { ...json.provingKey, aTau: json.provingKey.aTau.slice(1) },
    }), /aTau/);
    assert.throws(() => groth16DevSetupFromJson({
      ...json,
      verificationKey: { ...json.verificationKey, ic: json.verificationKey.ic.slice(1) },
    }), /public input count/);
  });

  it('throws when the witness does not satisfy the R1CS', () => {
    const setup = setupGroth16Dev(MUL_R1CS);
    assert.throws(() => proveGroth16Dev(setup.provingKey, [1n, 16n, 3n, 5n]), /not satisfied/);
  });

  it('rejects unusable setup parameters', () => {
    assert.throws(() => setupGroth16Dev(MUL_R1CS, { tau: 1n }), /domain point/);
    assert.throws(() => setupGroth16Dev(MUL_R1CS, { gamma: 0n }), /gamma/);
    assert.throws(() => setupGroth16Dev(MUL_R1CS, { delta: 0n }), /delta/);
  });
});
