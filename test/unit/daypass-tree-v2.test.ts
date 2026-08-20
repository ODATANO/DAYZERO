import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildDaypassPoseidonTree,
  buildDaypassPoseidonTreeV2,
  daypassPoseidonRootV2,
  daypassSeedFe,
  daypassSlotSalt,
  daypassStringValueFe,
  DAYPASS_PROVABLE_FIELDS_V2,
  DAYPASS_POSEIDON_TREE_DEPTH,
} from '../../src/daypass/poseidon-tree';
import {
  buildDaypassPredicateCircuit,
  daypassPredicateDevArtifacts,
  daypassTreeVersionOf,
  proveDaypassPredicateDev,
} from '../../src/daypass/predicate';
import { daypassCommit, daypassProve } from '../../src/daypass/sidecar';
import { verifyGroth16, proofFromCompressed } from '../../src/groth16/verify';

const SEED_A = 'a'.repeat(64);
const SEED_B = 'b'.repeat(64);
const VALUES = {
  carbonFootprintKgCO2: '3412750',
  capacityKwh: '75000',
  recycledCoPct: '16500',
};

describe('DAYPASS tree v2 (salted leaves + string slots)', () => {
  it('seed and slot-salt derivation are deterministic and slot-distinct', () => {
    const seed = daypassSeedFe(SEED_A);
    assert.equal(seed, daypassSeedFe('0x' + SEED_A.toUpperCase()));
    assert.notEqual(daypassSlotSalt(seed, 0), daypassSlotSalt(seed, 1));
    assert.equal(daypassSlotSalt(seed, 3), daypassSlotSalt(seed, 3));
    assert.throws(() => daypassSeedFe('abc'), /32 bytes/);
  });

  it('the same values under different seeds yield different roots (no dictionary)', () => {
    const a = daypassPoseidonRootV2(VALUES, SEED_A);
    const b = daypassPoseidonRootV2(VALUES, SEED_B);
    assert.notEqual(a, b);
    assert.equal(a, daypassPoseidonRootV2(VALUES, SEED_A)); // deterministic per seed
  });

  it('v2 differs from v1 even on identical values (salted empty slots included)', () => {
    assert.notEqual(daypassPoseidonRootV2(VALUES, SEED_A), buildDaypassPoseidonTree(VALUES).root);
  });

  it('registers cellChemistry as the string slot and proves its inclusion', () => {
    assert.equal(DAYPASS_PROVABLE_FIELDS_V2[9], 'cellChemistry');
    const withChem = buildDaypassPoseidonTreeV2({ ...VALUES, cellChemistry: 'NMC-811' }, SEED_A);
    const withoutChem = buildDaypassPoseidonTreeV2(VALUES, SEED_A);
    assert.notEqual(withChem.root, withoutChem.root);
    const proof = withChem.proofFor('cellChemistry');
    assert.ok(proof);
    assert.equal(proof!.leafValue, daypassStringValueFe('NMC-811'));
    assert.equal(typeof proof!.salt, 'bigint');
    assert.equal(proof!.siblings.length, DAYPASS_POSEIDON_TREE_DEPTH);
  });

  it('daypassTreeVersionOf keys off the saltSeed', () => {
    assert.equal(daypassTreeVersionOf({}), 1);
    assert.equal(daypassTreeVersionOf({ saltSeed: SEED_A }), 2);
  });

  it('/commit reports the tree version and salts change the root', () => {
    const v1 = daypassCommit({ values: VALUES });
    const v2 = daypassCommit({ values: VALUES, saltSeed: SEED_A });
    assert.equal(v1.treeVersion, 1);
    assert.equal(v2.treeVersion, 2);
    assert.notEqual(v1.poseidonRoot, v2.poseidonRoot);
  });
});

describe('DAYPASS salted predicate circuit (v2)', () => {
  it('is a distinct circuit from v1 with a salt witness requirement', () => {
    const v1 = buildDaypassPredicateCircuit('lessOrEqual', 1);
    const v2 = buildDaypassPredicateCircuit('lessOrEqual', 2);
    assert.equal(v1.privateWires.salt, undefined);
    assert.ok(v2.privateWires.salt);
    assert.ok(v2.r1cs.constraints.length > v1.r1cs.constraints.length);
    assert.throws(() => v2.witness({
      poseidonRoot: 1n, fieldKey: 1n, value: 1n, threshold: 2n,
      siblings: Array(DAYPASS_POSEIDON_TREE_DEPTH).fill(0n),
      pathBits: Array(DAYPASS_POSEIDON_TREE_DEPTH).fill(0n),
    }), /salt witness/);
    assert.throws(() => v1.witness({
      poseidonRoot: 1n, fieldKey: 1n, value: 1n, threshold: 2n, salt: 3n,
      siblings: Array(DAYPASS_POSEIDON_TREE_DEPTH).fill(0n),
      pathBits: Array(DAYPASS_POSEIDON_TREE_DEPTH).fill(0n),
    }), /does not take a salt/);
  });

  it('proves and verifies a v2 threshold end to end (dev setup)', async () => {
    const result = await proveDaypassPredicateDev({
      values: VALUES,
      sourceField: 'capacityKwh',
      threshold: '80000',
      op: 'lessOrEqual',
      saltSeed: SEED_A,
    });
    assert.equal(result.isCompliant, true);
    assert.equal(result.poseidonRoot, daypassPoseidonRootV2(VALUES, SEED_A).toString());

    const { setup } = daypassPredicateDevArtifacts('lessOrEqual', 2);
    const ok = verifyGroth16(
      setup.verificationKey,
      proofFromCompressed(result.proofHex),
      result.publicInputs.map((v) => BigInt(v)),
    );
    assert.equal(ok, true);

    // the same proof can never verify under the v1 VK (different circuit)
    const v1Setup = daypassPredicateDevArtifacts('lessOrEqual', 1).setup;
    assert.equal(verifyGroth16(
      v1Setup.verificationKey,
      proofFromCompressed(result.proofHex),
      result.publicInputs.map((v) => BigInt(v)),
    ), false);
  });

  it('the sidecar prove path takes the saltSeed and binds the v2 root', async () => {
    const result = await daypassProve({
      values: VALUES,
      sourceField: 'recycledCoPct',
      threshold: '16000',
      op: 'greaterOrEqual',
      saltSeed: SEED_B,
    });
    assert.equal(result.isCompliant, true);
    assert.equal((result as any).poseidonRoot, daypassPoseidonRootV2(VALUES, SEED_B).toString());
  });

  it('a wrong seed cannot reproduce the anchored root (proving aborts honestly)', async () => {
    const anchoredRoot = daypassPoseidonRootV2(VALUES, SEED_A).toString();
    const result = await proveDaypassPredicateDev({
      values: VALUES,
      sourceField: 'capacityKwh',
      threshold: '80000',
      op: 'lessOrEqual',
      saltSeed: SEED_B, // NOT the anchored seed
    });
    assert.notEqual(result.poseidonRoot, anchoredRoot);
  });
});
