// Times the point-based CRS setup + prover on the real DAYPASS predicate
// circuit and reports proving-key artifact size.
//
// Usage: node --import tsx scripts/bench-crs.mjs
import { buildDaypassPredicateCircuit } from '../src/daypass/predicate';
import { buildDaypassPoseidonTree } from '../src/daypass/poseidon-tree';
import { createGroth16Prover, setupGroth16, proveGroth16, provingKeyToJson } from '../src/groth16/crs';
import { createGroth16WorkerProver } from '../src/groth16/worker-prover';
import { verifyGroth16 } from '../src/groth16/verify';

const circuit = buildDaypassPredicateCircuit('lessOrEqual');
console.log(`circuit: ${circuit.r1cs.constraints.length} constraints, ${circuit.r1cs.variableCount} wires`);

let t = Date.now();
const { provingKey, verificationKey } = setupGroth16(circuit.r1cs);
console.log(`setup:  ${Date.now() - t} ms (toxic waste discarded)`);

const values = { carbonFootprintKgCO2: '3412750', recycledContentPct: '18500' };
const tree = buildDaypassPoseidonTree(values);
const inclusion = tree.proofFor('carbonFootprintKgCO2');
const witness = circuit.witness({
  poseidonRoot: tree.root,
  fieldKey: inclusion.fieldKeyFe,
  value: inclusion.leafValue,
  threshold: 4000000n,
  isCompliant: true,
  siblings: inclusion.siblings,
  pathBits: inclusion.pathBits,
});

t = Date.now();
const { proof, publicInputs } = proveGroth16(provingKey, witness);
console.log(`prove (one-shot):  ${Date.now() - t} ms`);

t = Date.now();
const prover = createGroth16Prover(provingKey);
console.log(`prepare prover:    ${Date.now() - t} ms (once per process)`);
t = Date.now();
prover.prove(witness);
console.log(`prove (prepared):  ${Date.now() - t} ms`);
t = Date.now();
prover.prove(witness);
console.log(`prove (prepared, 2nd): ${Date.now() - t} ms`);

const workerProver = createGroth16WorkerProver(provingKey);
t = Date.now();
await workerProver.prove(witness);
console.log(`prove (workers x${workerProver.threads}, cold): ${Date.now() - t} ms`);
t = Date.now();
await workerProver.prove(witness);
console.log(`prove (workers x${workerProver.threads}, warm): ${Date.now() - t} ms`);
await workerProver.destroy();

t = Date.now();
const ok = verifyGroth16(verificationKey, proof, publicInputs);
console.log(`verify: ${Date.now() - t} ms -> ${ok}`);
if (!ok) throw new Error('proof did not verify');

const json = JSON.stringify(provingKeyToJson(provingKey));
console.log(`proving key artifact: ${(json.length / 1024 / 1024).toFixed(2)} MB JSON`);
