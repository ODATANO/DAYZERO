import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import {
  CircuitBuilder,
  POSEIDON_BLS12_381_T3,
  poseidonHash,
  poseidonHashGadget,
  poseidonMerkleRootGadget,
  proveGroth16Dev,
  setupGroth16Dev,
  verifyGroth16,
} from '../../src';

describe('Poseidon R1CS gadgets', () => {
  it('constrains a t=3 two-to-one Poseidon hash and proves it', () => {
    const leftValue = 123n;
    const rightValue = 456n;
    const expected = poseidonHash(POSEIDON_BLS12_381_T3, leftValue, rightValue);

    const c = new CircuitBuilder();
    const hash = c.publicInput('hash');
    const left = c.privateInput('left');
    const right = c.privateInput('right');
    const computed = poseidonHashGadget(c, POSEIDON_BLS12_381_T3, left, right, { prefix: 'hash' });
    c.assertEqual(computed, hash);

    const witness = c.witness({ hash: expected, left: leftValue, right: rightValue });
    const setup = setupGroth16Dev(c.build(), { tau: 777n });
    const { proof, publicInputs } = proveGroth16Dev(setup.provingKey, witness);

    assert.deepEqual(publicInputs, [expected]);
    assert.equal(verifyGroth16(setup.verificationKey, proof, publicInputs), true);
    assert.equal(verifyGroth16(setup.verificationKey, proof, [expected + 1n]), false);
  });

  it('folds a Poseidon Merkle path with conditional hash ordering', () => {
    const leafValue = 11n;
    const siblingValue = 22n;
    const pathBitValue = 1n;
    const expectedRoot = poseidonHash(POSEIDON_BLS12_381_T3, siblingValue, leafValue);

    const c = new CircuitBuilder();
    const root = c.publicInput('root');
    const leaf = c.privateInput('leaf');
    const sibling = c.privateInput('sibling');
    const pathBit = c.privateInput('pathBit');
    const computedRoot = poseidonMerkleRootGadget(
      c,
      POSEIDON_BLS12_381_T3,
      leaf,
      [sibling],
      [pathBit],
      { prefix: 'tree' },
    );
    c.assertEqual(computedRoot, root);

    const witness = c.witness({
      root: expectedRoot,
      leaf: leafValue,
      sibling: siblingValue,
      pathBit: pathBitValue,
    });
    const setup = setupGroth16Dev(c.build(), { tau: 888n });
    const { proof, publicInputs } = proveGroth16Dev(setup.provingKey, witness);

    assert.deepEqual(publicInputs, [expectedRoot]);
    assert.equal(verifyGroth16(setup.verificationKey, proof, publicInputs), true);
    assert.equal(verifyGroth16(setup.verificationKey, proof, [poseidonHash(POSEIDON_BLS12_381_T3, leafValue, siblingValue)]), false);
  });
});
