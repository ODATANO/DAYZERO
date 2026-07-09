import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { blake2b } from '@noble/hashes/blake2';
import {
  buildFieldThresholdPredicateCircuit,
  evaluateFieldThresholdPredicate,
  normalizeFieldThresholdOperator,
  type FieldThresholdOperator,
  type FieldThresholdScalar,
  type FieldThresholdPredicateCircuit,
} from '../groth16/predicates/field-threshold';
import { proveGroth16Dev, setupGroth16Dev, type Groth16DevProofResult, type Groth16DevSetup } from '../groth16/prove';
import { proveGroth16, provingKeyFromJson, type Groth16ProvingKeyJson } from '../groth16/crs';
import { createGroth16WorkerProver } from '../groth16/worker-prover';
import { r1csToJson } from '../groth16/artifacts';
import {
  proofToCompressed,
  verificationKeyFromCompressed,
  verificationKeyToCompressed,
  verifyGroth16,
  type ProofHex,
  type VerificationKey,
  type VerificationKeyHex,
} from '../groth16/verify';
import { POSEIDON_BLS12_381_T3 } from '../poseidon/params-bls12-381-t3';
import {
  buildDaypassPoseidonTree,
  DAYPASS_MAX_SCALED_VALUE,
  DAYPASS_POSEIDON_TREE_DEPTH,
  type DaypassPoseidonProof,
  type DaypassScaledValue,
  type DaypassScaledValues,
} from './poseidon-tree';

export type DaypassPredicateOperator = FieldThresholdOperator;

export interface DaypassPredicateInput {
  values?: DaypassScaledValues;
  sourceField: string;
  threshold: FieldThresholdScalar;
  op: DaypassPredicateOperator | string;
}

export interface PlutusDataIntJson {
  int: string;
}

export interface PlutusDataBytesJson {
  bytes: string;
}

export interface PlutusDataListJson {
  list: PlutusDataJson[];
}

export interface PlutusDataConstrJson {
  constructor: number;
  fields: PlutusDataJson[];
}

export type PlutusDataJson =
  | PlutusDataIntJson
  | PlutusDataBytesJson
  | PlutusDataListJson
  | PlutusDataConstrJson;

export interface DaypassPredicateProofResponse {
  poseidonRoot: string;
  fieldKey: string;
  threshold: string;
  isCompliant: boolean;
  proofTimeMs: number;
  redeemerJson: PlutusDataConstrJson;
  datumJson: PlutusDataListJson;
  proofHex: ProofHex;
  publicInputs: string[];
  /** On-chain asset name the predicate policy enforces for this datum. */
  assetNameHex: string;
}

export interface DaypassPredicateDevArtifacts {
  circuit: FieldThresholdPredicateCircuit;
  setup: Groth16DevSetup;
  verificationKeyHex: VerificationKeyHex;
}

const DAYPASS_VALUE_BITS = 64;
const DEV_ARTIFACTS = new Map<DaypassPredicateOperator, DaypassPredicateDevArtifacts>();

function parseDaypassScalar(label: string, raw: FieldThresholdScalar): bigint {
  let value: bigint;
  if (typeof raw === 'bigint') {
    value = raw;
  } else if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw)) throw new Error(`${label} must be a safe integer`);
    value = BigInt(raw);
  } else {
    if (!/^\d+$/.test(raw)) throw new Error(`${label} must be a decimal integer`);
    value = BigInt(raw);
  }
  if (value < 0n || value > DAYPASS_MAX_SCALED_VALUE) {
    throw new Error(`${label} value out of DAYPASS uint64 range`);
  }
  return value;
}

function intJson(value: bigint): PlutusDataIntJson {
  return { int: value.toString() };
}

export function daypassPredicateRedeemerJson(proof: ProofHex): PlutusDataConstrJson {
  return {
    constructor: 0,
    fields: [
      { bytes: proof.piA },
      { bytes: proof.piB },
      { bytes: proof.piC },
    ],
  };
}

export function daypassPredicateDatumJson(publicInputs: readonly bigint[]): PlutusDataListJson {
  if (publicInputs.length !== 4) {
    throw new Error(`DAYPASS predicate datum expects 4 public inputs, got ${publicInputs.length}`);
  }
  return { list: publicInputs.map(intJson) };
}

// Plutus-core Data CBOR for a non-negative integer: immediate below 2^64,
// tag-2 bignum with a minimal big-endian bytestring above (Fr elements are
// at most 32 bytes, so chunking never applies).
function plutusDataIntCbor(value: bigint): number[] {
  if (value < 0n) throw new Error('public inputs must be non-negative');
  if (value < 1n << 64n) return cborHead(0, value);
  let hex = value.toString(16);
  if (hex.length % 2 !== 0) hex = '0' + hex;
  const bytes = hex.match(/../g)!.map((pair) => parseInt(pair, 16));
  if (bytes.length > 64) throw new Error('public input exceeds 64 bytes');
  return [0xc2, ...cborHead(2, BigInt(bytes.length)), ...bytes];
}

function cborHead(major: number, value: bigint): number[] {
  const base = major << 5;
  if (value < 24n) return [base + Number(value)];
  if (value < 1n << 8n) return [base + 24, Number(value)];
  if (value < 1n << 16n) return [base + 25, Number(value >> 8n), Number(value & 0xffn)];
  if (value < 1n << 32n) {
    return [base + 26, Number(value >> 24n & 0xffn), Number(value >> 16n & 0xffn), Number(value >> 8n & 0xffn), Number(value & 0xffn)];
  }
  const out = [base + 27];
  for (let shift = 56n; shift >= 0n; shift -= 8n) out.push(Number(value >> shift & 0xffn));
  return out;
}

/**
 * The predicate token's on-chain asset name: blake2b-224 over the plutus-core
 * `serialiseData` CBOR of the public-input list (plutus encodes non-empty
 * lists indefinite-length). Byte-equal to the Aiken policy's
 * `predicate_token_name`, locked by a generated differential test.
 */
export function daypassPredicateAssetName(publicInputs: readonly bigint[]): string {
  if (publicInputs.length === 0) throw new Error('public inputs must not be empty');
  const cborBytes = [0x9f, ...publicInputs.flatMap(plutusDataIntCbor), 0xff];
  return Array.from(blake2b(Uint8Array.from(cborBytes), { dkLen: 28 }), (b) => b.toString(16).padStart(2, '0')).join('');
}

export function buildDaypassPredicateCircuit(op: DaypassPredicateOperator | string): FieldThresholdPredicateCircuit {
  const normalized = normalizeFieldThresholdOperator(op);
  return buildFieldThresholdPredicateCircuit({
    params: POSEIDON_BLS12_381_T3,
    treeDepth: DAYPASS_POSEIDON_TREE_DEPTH,
    valueBits: DAYPASS_VALUE_BITS,
    op: normalized,
    prefix: `daypass_${normalized}`,
  });
}

export function daypassPredicateDevArtifacts(op: DaypassPredicateOperator | string): DaypassPredicateDevArtifacts {
  const normalized = normalizeFieldThresholdOperator(op);
  const cached = DEV_ARTIFACTS.get(normalized);
  if (cached) return cached;

  const circuit = buildDaypassPredicateCircuit(normalized);
  const setup = setupGroth16Dev(circuit.r1cs);
  const artifacts = {
    circuit,
    setup,
    verificationKeyHex: verificationKeyToCompressed(setup.verificationKey),
  };
  DEV_ARTIFACTS.set(normalized, artifacts);
  return artifacts;
}

function witnessFor(
  circuit: FieldThresholdPredicateCircuit,
  inclusion: DaypassPoseidonProof,
  poseidonRoot: bigint,
  threshold: bigint,
  isCompliant: boolean,
): bigint[] {
  return circuit.witness({
    poseidonRoot,
    fieldKey: inclusion.fieldKeyFe,
    value: inclusion.leafValue,
    threshold,
    isCompliant,
    siblings: inclusion.siblings,
    pathBits: inclusion.pathBits,
  });
}

/** A resolved proving source: dev scalar prover or a loaded CRS proving key. */
export interface DaypassProvingSource {
  kind: 'dev' | 'crs';
  circuit: FieldThresholdPredicateCircuit;
  verificationKey: VerificationKey;
  verificationKeyHex: VerificationKeyHex;
  prove(witness: readonly bigint[]): Promise<Groth16DevProofResult>;
}

/** On-disk CRS setup artifact for one operator: CRS points only, no secrets. */
export interface DaypassGroth16SetupJson {
  kind: 'daypass-groth16-setup';
  version: 1;
  op: DaypassPredicateOperator;
  provingKey: Groth16ProvingKeyJson;
  verificationKey: VerificationKeyHex;
}

// Keyed by resolved artifact directory AND operator: a process that loads
// trust roots from a second directory must not silently reuse the first.
const CRS_SOURCES = new Map<string, DaypassProvingSource>();

export function daypassSetupArtifactPath(dir: string, op: DaypassPredicateOperator | string): string {
  return join(dir, `daypass-groth16-setup.${normalizeFieldThresholdOperator(op)}.json`);
}

/**
 * Load a CRS proving source from a setup artifact directory
 * (`daypass-groth16-setup.<op>.json`, written by
 * scripts/build-daypass-validator-registry.mjs --crs). The artifact's R1CS
 * must match the circuit this build of DAYZERO constructs; a mismatch means
 * the circuit drifted since the setup and the setup must be regenerated
 * (which changes the VK and the on-chain policyId).
 */
export function loadDaypassCrsSource(dir: string, op: DaypassPredicateOperator | string): DaypassProvingSource {
  const normalized = normalizeFieldThresholdOperator(op);
  const cacheKey = `${resolve(dir)}::${normalized}`;
  const cached = CRS_SOURCES.get(cacheKey);
  if (cached) return cached;

  const path = daypassSetupArtifactPath(dir, normalized);
  const raw = JSON.parse(readFileSync(path, 'utf8')) as Partial<DaypassGroth16SetupJson>;
  if (raw.kind !== 'daypass-groth16-setup' || raw.version !== 1) {
    throw new Error(`${path} is not a daypass-groth16-setup v1 artifact`);
  }
  if (raw.op !== normalized) throw new Error(`${path} is for op ${raw.op}, expected ${normalized}`);
  const provingKey = provingKeyFromJson(raw.provingKey);
  const verificationKey = verificationKeyFromCompressed(raw.verificationKey as VerificationKeyHex);

  const circuit = buildDaypassPredicateCircuit(normalized);
  if (JSON.stringify(r1csToJson(provingKey.r1cs)) !== JSON.stringify(r1csToJson(circuit.r1cs))) {
    throw new Error(
      `${path} was generated for a different circuit than this DAYZERO build constructs; `
      + 'regenerate the setup (this changes the VK and the on-chain policyId)',
    );
  }

  // Multi-core MSM prover by default; DAYZERO_PROVER_THREADS=1 (or 0) opts
  // out to the single-threaded reference prover.
  const threadsEnv = Number(process.env.DAYZERO_PROVER_THREADS ?? NaN);
  const useWorkers = Number.isNaN(threadsEnv) || threadsEnv >= 2;
  const prove: DaypassProvingSource['prove'] = useWorkers
    ? createGroth16WorkerProver(provingKey, Number.isNaN(threadsEnv) ? {} : { threads: threadsEnv }).prove
    : async (witness) => proveGroth16(provingKey, witness);

  const source: DaypassProvingSource = {
    kind: 'crs',
    circuit,
    verificationKey,
    verificationKeyHex: verificationKeyToCompressed(verificationKey),
    prove,
  };
  CRS_SOURCES.set(cacheKey, source);
  return source;
}

function devProvingSource(op: DaypassPredicateOperator | string): DaypassProvingSource {
  const { circuit, setup, verificationKeyHex } = daypassPredicateDevArtifacts(op);
  return {
    kind: 'dev',
    circuit,
    verificationKey: setup.verificationKey,
    verificationKeyHex,
    prove: async (witness) => proveGroth16Dev(setup.provingKey, witness),
  };
}

/**
 * Resolve the proving source: the CRS artifacts directory from
 * DAYZERO_DAYPASS_PROVING_KEYS (or the explicit argument) wins; without it,
 * the deterministic insecure dev setup is used.
 */
export function daypassProvingSource(
  op: DaypassPredicateOperator | string,
  crsDir: string | undefined = process.env.DAYZERO_DAYPASS_PROVING_KEYS,
): DaypassProvingSource {
  return crsDir ? loadDaypassCrsSource(crsDir, op) : devProvingSource(op);
}

async function proveDaypassPredicateWith(
  source: DaypassProvingSource,
  input: DaypassPredicateInput,
): Promise<DaypassPredicateProofResponse> {
  const started = Date.now();
  const op = normalizeFieldThresholdOperator(input.op);
  const threshold = parseDaypassScalar('threshold', input.threshold);
  const tree = buildDaypassPoseidonTree(input.values ?? {});
  const inclusion = tree.proofFor(input.sourceField);
  if (!inclusion) {
    throw new Error(`field "${input.sourceField}" is not provable or has no value`);
  }

  const isCompliant = evaluateFieldThresholdPredicate(op, inclusion.leafValue, threshold);
  const witness = witnessFor(source.circuit, inclusion, tree.root, threshold, isCompliant);
  const result = await source.prove(witness);
  if (!verifyGroth16(source.verificationKey, result.proof, result.publicInputs)) {
    throw new Error('generated DAYPASS predicate proof did not verify');
  }

  const proofHex = proofToCompressed(result.proof);
  return {
    poseidonRoot: tree.root.toString(),
    fieldKey: inclusion.fieldKeyFe.toString(),
    threshold: threshold.toString(),
    isCompliant,
    proofTimeMs: Date.now() - started,
    redeemerJson: daypassPredicateRedeemerJson(proofHex),
    datumJson: daypassPredicateDatumJson(result.publicInputs),
    proofHex,
    publicInputs: result.publicInputs.map((value) => value.toString()),
    assetNameHex: daypassPredicateAssetName(result.publicInputs),
  };
}

/** Prove with the deterministic insecure dev setup (tests, vector generation). */
export function proveDaypassPredicateDev(input: DaypassPredicateInput): Promise<DaypassPredicateProofResponse> {
  return proveDaypassPredicateWith(devProvingSource(input.op), input);
}

/** Prove with the configured source: CRS artifacts when set, dev otherwise. */
export function proveDaypassPredicate(input: DaypassPredicateInput): Promise<DaypassPredicateProofResponse> {
  return proveDaypassPredicateWith(daypassProvingSource(input.op), input);
}
