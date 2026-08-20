import { strict as assert } from 'node:assert';
import { AddressInfo } from 'node:net';
import { after, describe, it } from 'node:test';
import { POSEIDON_BLS12_381_T3 } from '../../src/poseidon/params-bls12-381-t3';
import { poseidonHash } from '../../src/poseidon/poseidon';
import {
  buildPoseidonFieldTree,
  buildDaypassPoseidonTree,
  createDaypassSidecarServer,
  daypassCommit,
  daypassFieldKeyFe,
  daypassPlutusV3ScriptHash,
  daypassPredicateAssetName,
  daypassPredicateDevArtifacts,
  daypassProve,
  daypassValidator,
  daypassValidatorRegistryFromJson,
  emptyDaypassPoseidonRoot,
  type DaypassPredicateProofResponse,
} from '../../src';

const VALUES = {
  carbonFootprintKgCO2: '3412750',
  capacityKwh: '75000',
  recycledContentPct: '16500',
};

describe('generic Poseidon field tree', () => {
  it('builds roots and proofs from caller-supplied fields and keys', () => {
    const tree = buildPoseidonFieldTree({
      params: POSEIDON_BLS12_381_T3,
      fields: ['alpha', 'beta'] as const,
      depth: 1,
      fieldKey: (field) => field === 'alpha' ? 11n : 22n,
      maxValue: 100n,
    }, { alpha: '7', beta: 9n, ignored: '100' });

    const proof = tree.proofFor('beta');
    assert.ok(proof);
    assert.equal(proof.fieldName, 'beta');
    assert.equal(proof.fieldKey, 22n);
    assert.equal(proof.leafValue, 9n);
    assert.deepEqual(proof.pathBits, [1]);

    const alphaLeaf = poseidonHash(POSEIDON_BLS12_381_T3, 11n, 7n);
    const betaLeaf = poseidonHash(POSEIDON_BLS12_381_T3, 22n, 9n);
    assert.equal(tree.root, poseidonHash(POSEIDON_BLS12_381_T3, alphaLeaf, betaLeaf));
  });

  it('rejects configs that cannot fit their field registry', () => {
    assert.throws(() => buildPoseidonFieldTree({
      params: POSEIDON_BLS12_381_T3,
      fields: ['a', 'b', 'c'] as const,
      depth: 1,
      fieldKey: () => 1n,
    }, {}), /too many fields/);
  });
});

describe('DAYPASS Poseidon adapter', () => {
  it('derives fieldKeyFe from the first 31 bytes of blake2b256(fieldName)', () => {
    assert.equal(
      daypassFieldKeyFe('carbonFootprintKgCO2'),
      BigInt('0x964482efc2c71ad3714958074d22608e0b4857bc528dfe588cc40566250c22'),
    );
  });

  it('builds the DAYPASS Poseidon tree and inclusion path', () => {
    const tree = buildDaypassPoseidonTree(VALUES);
    const proof = tree.proofFor('carbonFootprintKgCO2');
    assert.ok(proof);
    assert.equal(proof.leafValue, 3412750n);
    assert.deepEqual(proof.pathBits, [0, 0, 0, 0]);

    let node = poseidonHash(POSEIDON_BLS12_381_T3, proof.fieldKeyFe, proof.leafValue);
    for (let i = 0; i < proof.siblings.length; i++) {
      node = proof.pathBits[i] === 0
        ? poseidonHash(POSEIDON_BLS12_381_T3, node, proof.siblings[i])
        : poseidonHash(POSEIDON_BLS12_381_T3, proof.siblings[i], node);
    }
    assert.equal(node, tree.root);
  });

  it('uses Poseidon(0,0) empty leaves for missing DAYPASS fields', () => {
    assert.equal(buildDaypassPoseidonTree({}).root, emptyDaypassPoseidonRoot());
    assert.equal(buildDaypassPoseidonTree({ notProvable: '123' }).root, emptyDaypassPoseidonRoot());
    assert.equal(buildDaypassPoseidonTree({ capacityKwh: '' }).proofFor('capacityKwh'), null);
  });

  it('rejects unscaled or out-of-range DAYPASS values', () => {
    assert.throws(() => buildDaypassPoseidonTree({ capacityKwh: '75.5' }), /decimal integer/);
    assert.throws(() => buildDaypassPoseidonTree({ capacityKwh: -1 }), /out of range/);
    assert.throws(() => buildDaypassPoseidonTree({ capacityKwh: String(1n << 64n) }), /out of range/);
  });

  it('renders /commit-compatible decimal roots', () => {
    const tree = buildDaypassPoseidonTree(VALUES);
    assert.deepEqual(daypassCommit({ values: VALUES }), { poseidonRoot: tree.root.toString(), treeVersion: 1 });
  });

  it('derives the predicate asset name from the public inputs', async () => {
    const result = await daypassProve({
      values: VALUES,
      sourceField: 'capacityKwh',
      threshold: '60000',
      op: 'greaterOrEqual',
    });
    assert.equal(result.assetNameHex, daypassPredicateAssetName(result.publicInputs.map(BigInt)));
    assert.equal(result.assetNameHex.length, 56); // blake2b-224, fits the 32-byte asset-name limit
    // small ints stay immediate CBOR, Fr-sized ints go through the bignum path
    assert.notEqual(daypassPredicateAssetName([1n, 2n, 3n, 4n]), daypassPredicateAssetName([1n, 2n, 3n, 1n << 200n]));
  });

  it('generates a DAYPASS predicate dev proof response', async () => {
    const tree = buildDaypassPoseidonTree(VALUES);
    const proof = tree.proofFor('capacityKwh');
    assert.ok(proof);

    const result = await daypassProve({
      values: VALUES,
      sourceField: 'capacityKwh',
      threshold: '60000',
      op: 'greaterOrEqual',
    }) as DaypassPredicateProofResponse;

    assert.equal(result.poseidonRoot, tree.root.toString());
    assert.equal(result.fieldKey, proof.fieldKeyFe.toString());
    assert.equal(result.threshold, '60000');
    assert.equal(result.isCompliant, true);
    assert.deepEqual(result.publicInputs, [
      tree.root.toString(),
      proof.fieldKeyFe.toString(),
      '60000',
      '1',
    ]);
    assert.equal(result.proofHex.piA.length, 96);
    assert.equal(result.proofHex.piB.length, 192);
    assert.equal(result.proofHex.piC.length, 96);
    assert.deepEqual(result.datumJson, {
      list: [
        { int: tree.root.toString() },
        { int: proof.fieldKeyFe.toString() },
        { int: '60000' },
        { int: '1' },
      ],
    });
  });
});

describe('DAYPASS sidecar HTTP surface', () => {
  const server = createDaypassSidecarServer();

  after(() => {
    server.close();
  });

  it('serves /health, /commit, /prove and an explicit 501 for the missing validator policy', async () => {
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as AddressInfo;
    const base = `http://127.0.0.1:${port}`;

    const health = await fetch(`${base}/health`);
    assert.equal(health.status, 200);
    const healthJson = await health.json() as any;
    assert.equal(healthJson.implementation, 'dayzero');
    assert.equal(healthJson.endpoints.prove, 'dev-ready');
    assert.equal(healthJson.endpoints.validator, 'not-implemented');

    const commit = await fetch(`${base}/commit`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ values: VALUES }),
    });
    assert.equal(commit.status, 200);
    assert.deepEqual(await commit.json(), daypassCommit({ values: VALUES }));

    const prove = await fetch(`${base}/prove`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ values: VALUES, sourceField: 'capacityKwh', threshold: '1', op: 'greaterOrEqual' }),
    });
    assert.equal(prove.status, 200);
    const proveJson = await prove.json() as any;
    assert.equal(proveJson.isCompliant, true);
    assert.equal(proveJson.threshold, '1');
    assert.equal(proveJson.publicInputs[3], '1');

    const validator = await fetch(`${base}/validator?op=greaterOrEqual`);
    assert.equal(validator.status, 501);
  });

  it('serves /validator from an explicit policy artifact registry', async () => {
    const vk = daypassPredicateDevArtifacts('greaterOrEqual').verificationKeyHex;
    const scriptHash = daypassPlutusV3ScriptHash('deadbeef');
    const registry = daypassValidatorRegistryFromJson({
      validators: [{
        op: 'greaterOrEqual',
        cborHex: 'deadbeef',
        scriptHash,
        vk,
      }],
    });
    assert.deepEqual(daypassValidator({ op: 'greaterOrEqual' }, registry), {
      cborHex: 'deadbeef',
      scriptHash,
      op: 'greaterOrEqual',
      treeVersion: 1,
      vk,
    });

    const artifactServer = createDaypassSidecarServer({ validatorRegistry: registry });
    try {
      await new Promise<void>((resolve) => artifactServer.listen(0, '127.0.0.1', resolve));
      const { port } = artifactServer.address() as AddressInfo;
      const base = `http://127.0.0.1:${port}`;

      const health = await fetch(`${base}/health`);
      assert.equal((await health.json() as any).endpoints.validator, 'artifact-ready');

      const validator = await fetch(`${base}/validator?op=greaterOrEqual`);
      assert.equal(validator.status, 200);
      assert.deepEqual(await validator.json(), {
        cborHex: 'deadbeef',
        scriptHash,
        op: 'greaterOrEqual',
        treeVersion: 1,
        vk,
      });

      const missing = await fetch(`${base}/validator?op=lessOrEqual`);
      assert.equal(missing.status, 501);
    } finally {
      artifactServer.close();
    }
  });
});
