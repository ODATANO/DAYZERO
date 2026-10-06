// Builds the DAYPASS validator registry: the Aiken daypass_predicate
// validator with a verification key applied as script params, one entry per
// operator. The result is what the sidecar's /validator endpoint serves
// (DAYZERO_DAYPASS_VALIDATOR_ARTIFACTS).
//
// Two modes:
//   default  -> dev VK (deterministic, PUBLIC toxic waste, forgeable proofs)
//               -> artifacts/daypass-validator-registry.dev.json
//   --crs    -> runs a FRESH point-based setup per operator (setupGroth16,
//               toxic waste generated and discarded in-process), writes the
//               secret-free proving keys to
//               artifacts/daypass-groth16-setup.<op>.json and the registry to
//               artifacts/daypass-validator-registry.crs.json.
//               EVERY --crs run produces NEW verification keys and therefore
//               NEW on-chain policyIds: treat the generated artifacts like
//               the Java sidecar's data/*.bin (losing or regenerating them
//               silently changes the policy consumers must trust).
//
// Steps per operator:
//   1. obtain the VK (dev artifacts, or fresh setupGroth16 in --crs mode)
//   2. apply alpha/beta/gamma/delta/ic to the blueprint via
//      `aiken blueprint apply` (5 sequential applications)
//   3. read the applied compiledCode + hash, cross-check the hash
//      independently (blake2b-224 over 0x03 || script bytes, the Plutus V3
//      script-hash rule ODATANO's DeriveScriptAddress follows)
//
// Usage: node --import tsx scripts/build-daypass-validator-registry.mjs [--crs]
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { daypassCircuitFor, daypassPredicateDevArtifacts, daypassSetupArtifactPath } from '../src/daypass/predicate';
import { daypassPlutusV3ScriptHash, daypassValidatorRegistryFromJson } from '../src/daypass/validator-artifact';
import { setupGroth16, provingKeyToJson, provingKeyFromJson } from '../src/groth16/crs';
import { verificationKeyToCompressed } from '../src/groth16/verify';

const crsMode = process.argv.includes('--crs');
const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const contractDir = join(root, 'contracts/daypass-predicate-policy');
const artifactsDir = join(root, 'artifacts');
const outPath = join(artifactsDir, `daypass-validator-registry.${crsMode ? 'crs' : 'dev'}.json`);

function aiken(args, cwd = contractDir) {
  return execFileSync('aiken', args, { cwd, encoding: 'utf8' });
}

/** CBOR bytestring (definite length) as PlutusData, hex in/out. */
function cborBytes(hex) {
  const len = hex.length / 2;
  if (len < 24) return (0x40 + len).toString(16).padStart(2, '0') + hex;
  if (len < 256) return '58' + len.toString(16).padStart(2, '0') + hex;
  throw new Error(`bytestring too long: ${len}`);
}

/** CBOR definite-length list of pre-encoded items. */
function cborList(items) {
  if (items.length >= 24) throw new Error('list too long for definite head');
  return (0x80 + items.length).toString(16).padStart(2, '0') + items.join('');
}

console.log('building blueprint...');
aiken(['build']);

mkdirSync(artifactsDir, { recursive: true });

function verificationKeyFor(op, treeVersion = 1) {
  if (!crsMode) return daypassPredicateDevArtifacts(op, treeVersion).verificationKeyHex;
  // An existing setup artifact is REUSED unless --fresh is given: the VK (and
  // with it the proving key) stays stable, only the validator script changes,
  // so a policy-code update yields new policyIds WITHOUT a new trusted setup.
  const existingPath = daypassSetupArtifactPath(artifactsDir, op, treeVersion);
  if (!process.argv.includes('--fresh') && existsSync(existingPath)) {
    const existing = JSON.parse(readFileSync(existingPath, 'utf8'));
    if (existing.kind !== 'daypass-groth16-setup' || !existing.verificationKey) {
      throw new Error(`${existingPath} is not a daypass-groth16-setup artifact`);
    }
    console.log(`${op}@v${treeVersion}: reusing the existing setup ${existingPath} (VK unchanged; pass --fresh for a new one)`);
    // Same points, uncompressed encoding: servers then load the key without square roots.
    if (existing.provingKey?.encoding !== 'uncompressed') {
      console.log(`${op}@v${treeVersion}: re-encoding the proving key uncompressed (one full checked load)...`);
      const provingKey = provingKeyFromJson(existing.provingKey);
      writeFileSync(existingPath, JSON.stringify({ ...existing, provingKey: provingKeyToJson(provingKey, { encoding: 'uncompressed' }) }));
    }
    return existing.verificationKey;
  }
  console.log(`${op}@v${treeVersion}: running fresh CRS setup (this takes ~30-60s)...`);
  const circuit = daypassCircuitFor(op, treeVersion);
  const { provingKey, verificationKey } = setupGroth16(circuit.r1cs);
  const vkHex = verificationKeyToCompressed(verificationKey);
  const setupPath = daypassSetupArtifactPath(artifactsDir, op, treeVersion);
  writeFileSync(setupPath, JSON.stringify({
    kind: 'daypass-groth16-setup',
    version: 1,
    op,
    treeVersion,
    provingKey: provingKeyToJson(provingKey, { encoding: 'uncompressed' }),
    verificationKey: vkHex,
  }));
  console.log(`${op}@v${treeVersion}: wrote ${setupPath} (secret-free proving key)`);
  return vkHex;
}

const validators = [];
// one entry per (operator, tree version): v1 = legacy unsalted, v2 = salted
// leaves + string slots. Same Aiken code for all of them (the policy is
// VK-parameterized only), so a v2 entry is just a new VK application.
const targets = [];
for (const op of ['lessOrEqual', 'greaterOrEqual']) {
  targets.push({ op, treeVersion: 1 }, { op, treeVersion: 2 });
}
// membership is tree-v2-only (string slots + salted leaves)
targets.push({ op: 'membership', treeVersion: 2 });
// cross-root comparison is tree-v2-only (both openings are salted)
targets.push({ op: 'comparison', treeVersion: 2 });
for (const { op, treeVersion } of targets) {
  const vk = verificationKeyFor(op, treeVersion);
  const params = [
    cborBytes(vk.alpha),
    cborBytes(vk.beta),
    cborBytes(vk.gamma),
    cborBytes(vk.delta),
    cborList(vk.ic.map(cborBytes)),
  ];

  let blueprint = join(contractDir, 'plutus.json');
  for (const [i, param] of params.entries()) {
    const next = join(contractDir, `build/apply-${op}-v${treeVersion}-${i}.json`);
    aiken([
      'blueprint', 'apply',
      '-i', blueprint,
      '-o', next,
      '-m', 'daypass_predicate',
      '-v', 'daypass_predicate',
      param,
    ]);
    blueprint = next;
  }

  const applied = JSON.parse(readFileSync(blueprint, 'utf8'));
  const validator = applied.validators.find((v) => v.title === 'daypass_predicate.daypass_predicate.mint');
  if (!validator) throw new Error('applied blueprint is missing the mint validator');
  if (validator.parameters?.length) throw new Error('validator still has unapplied parameters');

  const computedHash = daypassPlutusV3ScriptHash(validator.compiledCode);
  if (computedHash !== validator.hash) {
    throw new Error(`script hash mismatch for ${op}: blueprint ${validator.hash}, computed ${computedHash}`);
  }

  validators.push({
    kind: 'daypass-validator-artifact',
    version: 1,
    op,
    treeVersion,
    cborHex: validator.compiledCode,
    scriptHash: validator.hash,
    vk,
  });
  console.log(`${op}@v${treeVersion}: policyId ${validator.hash} (${validator.compiledCode.length / 2} bytes, hash cross-checked)`);
}

const registry = { kind: 'daypass-validator-registry', version: 1, validators };
daypassValidatorRegistryFromJson(registry); // throws if malformed

mkdirSync(artifactsDir, { recursive: true });
writeFileSync(outPath, JSON.stringify(registry, null, 2) + '\n');
console.log(`wrote ${outPath}`);
