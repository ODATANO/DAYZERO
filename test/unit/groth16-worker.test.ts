import { strict as assert } from 'node:assert';
import { after, describe, it } from 'node:test';
import { CircuitBuilder } from '../../src/groth16/circuit-builder';
import { poseidonHashGadget } from '../../src/groth16/gadgets/poseidon';
import { proveGroth16, setupGroth16 } from '../../src/groth16/crs';
import { createGroth16WorkerProver, type Groth16WorkerProver } from '../../src/groth16/worker-prover';
import { verifyGroth16 } from '../../src/groth16/verify';
import { bytesToHex, g1Compress, g2Compress } from '../../src/groth16/points';
import { POSEIDON_BLS12_381_T3 } from '../../src/poseidon/params-bls12-381-t3';
import { poseidonHash } from '../../src/poseidon/poseidon';

describe('groth16 worker prover (parallel MSM)', () => {
  const provers: Groth16WorkerProver[] = [];
  after(async () => {
    await Promise.all(provers.map((p) => p.destroy()));
  });

  it('is byte-identical to the single-threaded prover on a Poseidon circuit', async () => {
    const builder = new CircuitBuilder();
    const expected = builder.publicInput('expected');
    const a = builder.privateInput('a');
    const b = builder.privateInput('b');
    builder.assertEqual(poseidonHashGadget(builder, POSEIDON_BLS12_381_T3, a, b), expected);
    const r1cs = builder.build();
    const witness = builder.witness({ expected: poseidonHash(POSEIDON_BLS12_381_T3, 7n, 11n), a: 7n, b: 11n });

    const { provingKey, verificationKey } = setupGroth16(r1cs);
    const prover = createGroth16WorkerProver(provingKey, { threads: 3 });
    provers.push(prover);

    const sync = proveGroth16(provingKey, witness, { r: 7n, s: 13n });
    const parallel = await prover.prove(witness, { r: 7n, s: 13n });
    assert.equal(bytesToHex(g1Compress(parallel.proof.a)), bytesToHex(g1Compress(sync.proof.a)));
    assert.equal(bytesToHex(g2Compress(parallel.proof.b)), bytesToHex(g2Compress(sync.proof.b)));
    assert.equal(bytesToHex(g1Compress(parallel.proof.c)), bytesToHex(g1Compress(sync.proof.c)));
    assert.equal(verifyGroth16(verificationKey, parallel.proof, parallel.publicInputs), true);

    // Concurrent proofs on the same pool stay correct.
    const [p1, p2] = await Promise.all([prover.prove(witness), prover.prove(witness)]);
    assert.equal(verifyGroth16(verificationKey, p1.proof, p1.publicInputs), true);
    assert.equal(verifyGroth16(verificationKey, p2.proof, p2.publicInputs), true);
  });

  it('rejects thread counts below 2', () => {
    const builder = new CircuitBuilder();
    const c = builder.publicInput('c');
    const a = builder.privateInput('a');
    const b = builder.privateInput('b');
    builder.assertMul(a, b, c);
    const { provingKey } = setupGroth16(builder.build());
    assert.throws(() => createGroth16WorkerProver(provingKey, { threads: 1 }));
  });
});
