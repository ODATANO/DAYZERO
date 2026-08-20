import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildDaypassMembershipSet,
  daypassSetRoot,
  daypassSetValueFe,
  DAYPASS_SET_MAX_VALUES,
  DAYPASS_SET_TREE_DEPTH,
} from '../../src/daypass/membership-set';
import { daypassStringValueFe, daypassPoseidonRootV2 } from '../../src/daypass/poseidon-tree';
import {
  buildDaypassMembershipCircuit,
  daypassPredicateDevArtifacts,
  proveDaypassMembershipDev,
} from '../../src/daypass/predicate';
import { daypassProve } from '../../src/daypass/sidecar';
import { verifyGroth16, proofFromCompressed } from '../../src/groth16/verify';

const SEED = 'c'.repeat(64);
const CHEMISTRIES = ['Li-ion LCO', 'Li-ion LFP', 'Li-ion NMC', 'Na-ion', 'Pb'];
const VALUES = {
  capacityKwh: '75000',
  carbonFootprintKgCO2: '3412750',
  cellChemistry: 'Li-ion NMC',
};

describe('DAYPASS membership set tree', () => {
  it('is deterministic and ORDER-sensitive (catalog order is part of the root)', () => {
    const a = daypassSetRoot(CHEMISTRIES);
    assert.equal(a, daypassSetRoot([...CHEMISTRIES]));
    assert.notEqual(a, daypassSetRoot([...CHEMISTRIES].reverse()));
  });

  it('encodes strings via the passport string-slot rule and numerics as integers', () => {
    assert.equal(daypassSetValueFe('Li-ion NMC'), daypassStringValueFe('Li-ion NMC'));
    assert.equal(daypassSetValueFe('75000'), 75000n);
    assert.equal(daypassSetValueFe(42), 42n);
  });

  it('guards: empty, oversized and duplicate sets are rejected', () => {
    assert.throws(() => buildDaypassMembershipSet([]), /must not be empty/);
    assert.throws(() => buildDaypassMembershipSet(Array.from({ length: DAYPASS_SET_MAX_VALUES + 1 }, (_, i) => i)), /exceeds/);
    assert.throws(() => buildDaypassMembershipSet(['Pb', 'Pb']), /distinct/);
  });

  it('membership proofs exist exactly for members', () => {
    const set = buildDaypassMembershipSet(CHEMISTRIES);
    const proof = set.proofForValue('Li-ion NMC');
    assert.ok(proof);
    assert.equal(proof!.siblings.length, DAYPASS_SET_TREE_DEPTH);
    assert.equal(set.proofForValue('Ni-Cd'), null);
  });
});

describe('DAYPASS membership predicate (dev setup)', () => {
  it('is its own circuit with 4 public inputs and salted passport leaves', () => {
    const circuit = buildDaypassMembershipCircuit();
    assert.deepEqual(Object.keys(circuit.publicWires), ['poseidonRoot', 'fieldKey', 'setRoot', 'isCompliant']);
    assert.ok(circuit.privateWires.salt);
    assert.equal(circuit.privateWires.setSiblings.length, DAYPASS_SET_TREE_DEPTH);
  });

  it('proves cellChemistry membership end to end and binds root + setRoot', async () => {
    const result = await proveDaypassMembershipDev({
      values: VALUES,
      sourceField: 'cellChemistry',
      setValues: CHEMISTRIES,
      saltSeed: SEED,
    });
    assert.equal(result.isCompliant, true);
    assert.equal(result.treeVersion, 2);
    assert.equal(result.poseidonRoot, daypassPoseidonRootV2(VALUES, SEED).toString());
    assert.equal(result.setRoot, daypassSetRoot(CHEMISTRIES).toString());
    assert.equal(result.publicInputs[2], result.setRoot);
    assert.equal(result.publicInputs[3], '1');

    const { setup } = daypassPredicateDevArtifacts('membership', 2);
    assert.equal(verifyGroth16(
      setup.verificationKey,
      proofFromCompressed(result.proofHex),
      result.publicInputs.map(BigInt),
    ), true);

    // a membership proof never verifies under a threshold VK
    const thresholdSetup = daypassPredicateDevArtifacts('lessOrEqual', 2).setup;
    assert.equal(verifyGroth16(
      thresholdSetup.verificationKey,
      proofFromCompressed(result.proofHex),
      result.publicInputs.map(BigInt),
    ), false);
  });

  it('proves NUMERIC membership over the same value wire', async () => {
    const result = await proveDaypassMembershipDev({
      values: VALUES,
      sourceField: 'capacityKwh',
      setValues: ['60000', '75000', '120000'],
      saltSeed: SEED,
    });
    assert.equal(result.isCompliant, true);
  });

  it('refuses honestly when the value is not a member', async () => {
    await assert.rejects(proveDaypassMembershipDev({
      values: VALUES,
      sourceField: 'cellChemistry',
      setValues: ['Na-ion', 'Pb'],
      saltSeed: SEED,
    }), /not a member/);
  });

  it('sidecar routes op membership and enforces its requirements', async () => {
    const viaSidecar = await daypassProve({
      values: VALUES,
      sourceField: 'cellChemistry',
      op: 'membership',
      setValues: CHEMISTRIES,
      saltSeed: SEED,
    });
    assert.equal((viaSidecar as any).setRoot, daypassSetRoot(CHEMISTRIES).toString());
    await assert.rejects(async () => daypassProve({
      values: VALUES, sourceField: 'cellChemistry', op: 'membership', saltSeed: SEED,
    }), /setValues/);
    await assert.rejects(async () => daypassProve({
      values: VALUES, sourceField: 'cellChemistry', op: 'membership', setValues: CHEMISTRIES,
    }), /saltSeed/);
  });
});
