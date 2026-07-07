import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import {
  buildFieldThresholdPredicateCircuit,
  buildPoseidonFieldTree,
  POSEIDON_BLS12_381_T3,
  proofToCompressed,
  proveGroth16Dev,
  setupGroth16Dev,
  verifyGroth16,
} from '../../src';

describe('generic field threshold predicate circuit', () => {
  it('proves a field-bound threshold predicate against a Poseidon field tree', () => {
    const tree = buildPoseidonFieldTree({
      params: POSEIDON_BLS12_381_T3,
      fields: ['alpha', 'beta'] as const,
      depth: 1,
      fieldKey: (field) => field === 'alpha' ? 11n : 22n,
      maxValue: 255n,
    }, { alpha: 7n, beta: 9n });
    const proof = tree.proofFor('beta');
    assert.ok(proof);

    const circuit = buildFieldThresholdPredicateCircuit({
      params: POSEIDON_BLS12_381_T3,
      treeDepth: 1,
      valueBits: 8,
      op: 'lessOrEqual',
      prefix: 'generic_predicate',
    });
    const witness = circuit.witness({
      poseidonRoot: tree.root,
      fieldKey: proof.fieldKey,
      value: proof.leafValue,
      threshold: 10n,
      siblings: proof.siblings,
      pathBits: proof.pathBits,
    });
    const setup = setupGroth16Dev(circuit.r1cs);
    const { proof: groth16Proof, publicInputs } = proveGroth16Dev(setup.provingKey, witness);

    assert.deepEqual(publicInputs, [tree.root, 22n, 10n, 1n]);
    assert.equal(verifyGroth16(setup.verificationKey, groth16Proof, publicInputs), true);
    assert.equal(verifyGroth16(setup.verificationKey, groth16Proof, [tree.root, 22n, 10n, 0n]), false);
    assert.equal(proofToCompressed(groth16Proof).piA.length, 96);
  });

  it('can prove a false predicate result without leaking the private value', () => {
    const tree = buildPoseidonFieldTree({
      params: POSEIDON_BLS12_381_T3,
      fields: ['alpha', 'beta'] as const,
      depth: 1,
      fieldKey: (field) => field === 'alpha' ? 11n : 22n,
      maxValue: 255n,
    }, { alpha: 7n });
    const proof = tree.proofFor('alpha');
    assert.ok(proof);

    const circuit = buildFieldThresholdPredicateCircuit({
      params: POSEIDON_BLS12_381_T3,
      treeDepth: 1,
      valueBits: 8,
      op: 'greaterOrEqual',
      prefix: 'generic_false_predicate',
    });
    const witness = circuit.witness({
      poseidonRoot: tree.root,
      fieldKey: proof.fieldKey,
      value: proof.leafValue,
      threshold: 10n,
      siblings: proof.siblings,
      pathBits: proof.pathBits,
    });
    const setup = setupGroth16Dev(circuit.r1cs);
    const { proof: groth16Proof, publicInputs } = proveGroth16Dev(setup.provingKey, witness);

    assert.deepEqual(publicInputs, [tree.root, 11n, 10n, 0n]);
    assert.equal(verifyGroth16(setup.verificationKey, groth16Proof, publicInputs), true);
  });
});
