import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  comparisonSpecFromMask,
  comparisonSpecToMask,
  FIELD_COMPARISON_MIN_CHANGED_BITS,
} from '../../src/groth16/predicates/field-comparison';
import {
  daypassAllowedMaskV2,
  daypassPoseidonRootV2,
  daypassSlotIndexV2,
} from '../../src/daypass/poseidon-tree';
import {
  buildDaypassComparisonCircuit,
  daypassPredicateDevArtifacts,
  proveDaypassComparisonDev,
} from '../../src/daypass/predicate';
import { daypassProve } from '../../src/daypass/sidecar';
import { verifyGroth16, proofFromCompressed } from '../../src/groth16/verify';

const SEED_A = 'a'.repeat(64);
const SEED_B = 'b'.repeat(64);
const VALUES_A = {
  capacityKwh: '75000',
  carbonFootprintKgCO2: '3412750',
  recycledContentPct: '12000',
  cellChemistry: 'Li-ion NMC',
};
// one measured slot moved, everything else untouched
const VALUES_B = { ...VALUES_A, recycledContentPct: '15000' };

describe('comparison spec packing', () => {
  it('round-trips (mask, minChanged) through the packed scalar', () => {
    const mask = daypassAllowedMaskV2(['recycledContentPct', 'cycleLife']);
    const spec = comparisonSpecFromMask(mask, 2, 16);
    assert.deepEqual(comparisonSpecToMask(spec, 16), { allowedMask: mask, minChanged: 2 });
  });

  it('guards mask and minChanged ranges', () => {
    assert.throws(() => comparisonSpecFromMask(1n << 16n, 0, 16), /allowedMask/);
    assert.throws(() => comparisonSpecFromMask(0n, 1 << FIELD_COMPARISON_MIN_CHANGED_BITS, 16), /minChanged/);
    assert.throws(() => comparisonSpecToMask(1n << 32n, 16), /out of range/);
  });

  it('maps field names to v2 slots and rejects unknown names', () => {
    assert.equal(daypassSlotIndexV2('carbonFootprintKgCO2'), 0);
    assert.equal(daypassSlotIndexV2('cellChemistry'), 9);
    assert.equal(daypassSlotIndexV2('nope'), -1);
    assert.throws(() => daypassAllowedMaskV2(['nope']), /unknown provable field/);
  });
});

describe('DAYPASS cross-root comparison predicate (dev setup)', () => {
  it('is its own circuit with 4 public inputs and full openings of both trees', () => {
    const circuit = buildDaypassComparisonCircuit();
    assert.deepEqual(
      Object.keys(circuit.publicWires),
      ['poseidonRootA', 'poseidonRootB', 'comparisonSpec', 'isCompliant'],
    );
    assert.equal(circuit.privateWires.innerLeavesA.length, 16);
    assert.equal(circuit.privateWires.saltsB.length, 16);
  });

  it('proves both bounds: spec untouched AND >= 1 measured slot moved', async () => {
    const result = await proveDaypassComparisonDev({
      valuesA: VALUES_A,
      saltSeedA: SEED_A,
      valuesB: VALUES_B,
      saltSeedB: SEED_B,
      allowedFields: ['recycledContentPct'],
      minChanged: 1,
    });
    assert.equal(result.isCompliant, true);
    assert.equal(result.treeVersion, 2);
    assert.equal(result.changedCount, 1);
    assert.equal(result.poseidonRootA, daypassPoseidonRootV2(VALUES_A, SEED_A).toString());
    assert.equal(result.poseidonRootB, daypassPoseidonRootV2(VALUES_B, SEED_B).toString());
    const mask = daypassAllowedMaskV2(['recycledContentPct']);
    assert.equal(result.comparisonSpec, comparisonSpecFromMask(mask, 1, 16).toString());
    assert.deepEqual(result.publicInputs, [
      result.poseidonRootA, result.poseidonRootB, result.comparisonSpec, '1',
    ]);

    const { setup } = daypassPredicateDevArtifacts('comparison', 2);
    const proof = proofFromCompressed(result.proofHex);
    const publics = result.publicInputs.map(BigInt);
    assert.equal(verifyGroth16(setup.verificationKey, proof, publics), true);

    // the (A, B) ORDER is part of the claim: swapped roots do not verify
    const swapped = [publics[1], publics[0], publics[2], publics[3]];
    assert.equal(verifyGroth16(setup.verificationKey, proof, swapped), false);

    // a comparison proof never verifies under a threshold VK
    const thresholdSetup = daypassPredicateDevArtifacts('lessOrEqual', 2).setup;
    assert.equal(verifyGroth16(thresholdSetup.verificationKey, proof, publics), false);
  });

  it('proves a pure integrity claim (empty mask, k=0) across a reseed', async () => {
    // same values, fresh salt seed: the roots differ but nothing changed
    const result = await proveDaypassComparisonDev({
      valuesA: VALUES_A,
      saltSeedA: SEED_A,
      valuesB: VALUES_A,
      saltSeedB: SEED_B,
      allowedFields: [],
      minChanged: 0,
    });
    assert.equal(result.changedCount, 0);
    assert.notEqual(result.poseidonRootA, result.poseidonRootB);
  });

  it('refuses honestly when a slot changed outside the mask', async () => {
    await assert.rejects(proveDaypassComparisonDev({
      valuesA: VALUES_A,
      saltSeedA: SEED_A,
      valuesB: VALUES_B,
      saltSeedB: SEED_B,
      allowedFields: ['capacityKwh'],
      minChanged: 0,
    }), /integrity violation: "recycledContentPct"/);
  });

  it('refuses honestly when fewer slots changed than claimed', async () => {
    await assert.rejects(proveDaypassComparisonDev({
      valuesA: VALUES_A,
      saltSeedA: SEED_A,
      valuesB: VALUES_B,
      saltSeedB: SEED_B,
      allowedFields: ['recycledContentPct', 'capacityKwh'],
      minChanged: 2,
    }), /only 1 in-mask slot\(s\) changed/);
  });

  it('sidecar routes op comparison and enforces its requirements', async () => {
    const viaSidecar = await daypassProve({
      valuesA: VALUES_A,
      saltSeedA: SEED_A,
      values: VALUES_B,
      saltSeed: SEED_B,
      op: 'comparison',
      allowedFields: ['recycledContentPct'],
      minChanged: 1,
    });
    assert.equal((viaSidecar as any).changedCount, 1);
    await assert.rejects(async () => daypassProve({
      valuesA: VALUES_A, saltSeedA: SEED_A, values: VALUES_B, saltSeed: SEED_B, op: 'comparison',
    }), /allowedFields/);
    await assert.rejects(async () => daypassProve({
      valuesA: VALUES_A, values: VALUES_B, saltSeed: SEED_B, op: 'comparison', allowedFields: [],
    }), /saltSeedA/);
  });
});
