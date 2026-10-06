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
import { proveGroth16, provingKeyFromJson, type Groth16ProvingKeyJson, type ProvingKeyFromJsonOptions } from '../groth16/crs';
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
  buildDaypassPoseidonTreeV2,
  DAYPASS_MAX_SCALED_VALUE,
  DAYPASS_POSEIDON_TREE_DEPTH,
  DAYPASS_PROVABLE_FIELDS_V2,
  daypassAllowedMaskV2,
  type DaypassPoseidonProof,
  type DaypassPoseidonProofV2,
  type DaypassScaledValue,
  type DaypassScaledValues,
  type DaypassValuesV2,
} from './poseidon-tree';
import {
  buildFieldComparisonPredicateCircuit,
  comparisonSpecFromMask,
  type FieldComparisonPredicateCircuit,
} from '../groth16/predicates/field-comparison';
import {
  buildFieldMembershipPredicateCircuit,
  type FieldMembershipPredicateCircuit,
} from '../groth16/predicates/field-membership';
import {
  buildDaypassMembershipSet,
  DAYPASS_SET_TREE_DEPTH,
  type DaypassSetValue,
} from './membership-set';

export type DaypassPredicateOperator = FieldThresholdOperator;

/** All DAYPASS proof operators: the two thresholds, set membership, and the
 * cross-root version comparison. */
export type DaypassOperator = DaypassPredicateOperator | 'membership' | 'comparison';

export function normalizeDaypassOperator(op: string): DaypassOperator {
  if (op === 'membership') return 'membership';
  if (op === 'comparison') return 'comparison';
  return normalizeFieldThresholdOperator(op);
}

/** Poseidon tree generation: 1 = legacy unsalted, 2 = salted + string slots. */
export type DaypassTreeVersion = 1 | 2;

export interface DaypassPredicateInput {
  values?: DaypassScaledValues | DaypassValuesV2;
  sourceField: string;
  threshold: FieldThresholdScalar;
  op: DaypassPredicateOperator | string;
  /** Present -> tree v2 (salted leaves); the per-version 32-byte hex seed. */
  saltSeed?: string;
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
  /** Poseidon tree generation this proof was built against. */
  treeVersion: DaypassTreeVersion;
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
  circuit: DaypassCircuit;
  setup: Groth16DevSetup;
  verificationKeyHex: VerificationKeyHex;
}

const DAYPASS_VALUE_BITS = 64;
const DEV_ARTIFACTS = new Map<string, DaypassPredicateDevArtifacts>();

function normalizeTreeVersion(v: DaypassTreeVersion | number | undefined): DaypassTreeVersion {
  if (v === undefined || v === 1) return 1;
  if (v === 2) return 2;
  throw new Error(`unsupported DAYPASS tree version: ${v}`);
}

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

export function buildDaypassPredicateCircuit(
  op: DaypassPredicateOperator | string,
  treeVersion: DaypassTreeVersion = 1,
): FieldThresholdPredicateCircuit {
  const normalized = normalizeFieldThresholdOperator(op);
  const version = normalizeTreeVersion(treeVersion);
  return buildFieldThresholdPredicateCircuit({
    params: POSEIDON_BLS12_381_T3,
    treeDepth: DAYPASS_POSEIDON_TREE_DEPTH,
    valueBits: DAYPASS_VALUE_BITS,
    op: normalized,
    // v2 keeps the same public inputs; the salted leaf changes the circuit
    // identity, so the prefix (and with it the R1CS variable names) is
    // versioned to make v1/v2 artifacts unmistakable.
    prefix: version === 2 ? `daypass_v2_${normalized}` : `daypass_${normalized}`,
    salted: version === 2,
  });
}

export function buildDaypassMembershipCircuit(): FieldMembershipPredicateCircuit {
  return buildFieldMembershipPredicateCircuit({
    params: POSEIDON_BLS12_381_T3,
    treeDepth: DAYPASS_POSEIDON_TREE_DEPTH,
    setTreeDepth: DAYPASS_SET_TREE_DEPTH,
    prefix: 'daypass_v2_membership',
  });
}

export function buildDaypassComparisonCircuit(): FieldComparisonPredicateCircuit {
  return buildFieldComparisonPredicateCircuit({
    params: POSEIDON_BLS12_381_T3,
    treeDepth: DAYPASS_POSEIDON_TREE_DEPTH,
    prefix: 'daypass_v2_comparison',
  });
}

export type DaypassCircuit =
  | FieldThresholdPredicateCircuit
  | FieldMembershipPredicateCircuit
  | FieldComparisonPredicateCircuit;

/** The circuit behind an (operator, tree version) pair. Membership and the
 * cross-root comparison are v2-only. */
export function daypassCircuitFor(op: DaypassOperator | string, treeVersion: DaypassTreeVersion = 1): DaypassCircuit {
  const normalized = normalizeDaypassOperator(String(op));
  const version = normalizeTreeVersion(treeVersion);
  if (normalized === 'membership') {
    if (version !== 2) throw new Error('membership proofs require tree v2 (salted leaves + string slots)');
    return buildDaypassMembershipCircuit();
  }
  if (normalized === 'comparison') {
    if (version !== 2) throw new Error('comparison proofs require tree v2 (salted leaves)');
    return buildDaypassComparisonCircuit();
  }
  return buildDaypassPredicateCircuit(normalized, version);
}

export function daypassPredicateDevArtifacts(
  op: DaypassOperator | string,
  treeVersion: DaypassTreeVersion = 1,
): DaypassPredicateDevArtifacts {
  const normalized = normalizeDaypassOperator(String(op));
  const version = normalizeTreeVersion(treeVersion);
  const cacheKey = `${normalized}@v${version}`;
  const cached = DEV_ARTIFACTS.get(cacheKey);
  if (cached) return cached;

  const circuit = daypassCircuitFor(normalized, version);
  const setup = setupGroth16Dev(circuit.r1cs);
  const artifacts = {
    circuit,
    setup,
    verificationKeyHex: verificationKeyToCompressed(setup.verificationKey),
  };
  DEV_ARTIFACTS.set(cacheKey, artifacts);
  return artifacts;
}

function witnessFor(
  circuit: FieldThresholdPredicateCircuit,
  inclusion: DaypassPoseidonProof | DaypassPoseidonProofV2,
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
    ...(inclusion.salt !== undefined ? { salt: inclusion.salt } : {}),
  });
}

/** A resolved proving source: dev scalar prover or a loaded CRS proving key. */
export interface DaypassProvingSource {
  kind: 'dev' | 'crs';
  circuit: DaypassCircuit;
  verificationKey: VerificationKey;
  verificationKeyHex: VerificationKeyHex;
  prove(witness: readonly bigint[]): Promise<Groth16DevProofResult>;
}

/** On-disk CRS setup artifact for one operator: CRS points only, no secrets. */
export interface DaypassGroth16SetupJson {
  kind: 'daypass-groth16-setup';
  version: 1;
  op: DaypassOperator;
  /** Poseidon tree generation the circuit hashes (absent = 1, legacy). */
  treeVersion?: DaypassTreeVersion;
  provingKey: Groth16ProvingKeyJson;
  verificationKey: VerificationKeyHex;
}

// Keyed by resolved artifact directory AND operator: a process that loads
// trust roots from a second directory must not silently reuse the first.
const CRS_SOURCES = new Map<string, DaypassProvingSource>();

export function daypassSetupArtifactPath(
  dir: string,
  op: DaypassOperator | string,
  treeVersion: DaypassTreeVersion = 1,
): string {
  const normalized = normalizeDaypassOperator(String(op));
  return join(dir, normalizeTreeVersion(treeVersion) === 2
    ? `daypass-groth16-setup.v2.${normalized}.json`
    : `daypass-groth16-setup.${normalized}.json`);
}

/** DAYZERO_PROVING_KEY_SKIP_SUBGROUP_CHECK=1 loads uncompressed proving keys without the subgroup check. */
function daypassProvingKeyOptionsFromEnv(): ProvingKeyFromJsonOptions {
  return { skipSubgroupCheck: process.env.DAYZERO_PROVING_KEY_SKIP_SUBGROUP_CHECK === '1' };
}

/**
 * Load a CRS proving source from a setup artifact directory
 * (`daypass-groth16-setup.<op>.json`, written by
 * scripts/build-daypass-validator-registry.mjs --crs). The artifact's R1CS
 * must match the circuit this build of DAYZERO constructs; a mismatch means
 * the circuit drifted since the setup and the setup must be regenerated
 * (which changes the VK and the on-chain policyId).
 */
export function loadDaypassCrsSource(
  dir: string,
  op: DaypassOperator | string,
  treeVersion: DaypassTreeVersion = 1,
  options: ProvingKeyFromJsonOptions = daypassProvingKeyOptionsFromEnv(),
): DaypassProvingSource {
  const normalized = normalizeDaypassOperator(String(op));
  const version = normalizeTreeVersion(treeVersion);
  const cacheKey = `${resolve(dir)}::${normalized}@v${version}`;
  const cached = CRS_SOURCES.get(cacheKey);
  if (cached) return cached;

  const path = daypassSetupArtifactPath(dir, normalized, version);
  const raw = JSON.parse(readFileSync(path, 'utf8')) as Partial<DaypassGroth16SetupJson>;
  if (raw.kind !== 'daypass-groth16-setup' || raw.version !== 1) {
    throw new Error(`${path} is not a daypass-groth16-setup v1 artifact`);
  }
  if (raw.op !== normalized) throw new Error(`${path} is for op ${raw.op}, expected ${normalized}`);
  if (normalizeTreeVersion(raw.treeVersion ?? 1) !== version) {
    throw new Error(`${path} is for tree v${raw.treeVersion ?? 1}, expected v${version}`);
  }
  const provingKey = provingKeyFromJson(raw.provingKey, options);
  const verificationKey = verificationKeyFromCompressed(raw.verificationKey as VerificationKeyHex);

  const circuit = daypassCircuitFor(normalized, version);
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

function devProvingSource(op: DaypassOperator | string, treeVersion: DaypassTreeVersion = 1): DaypassProvingSource {
  const { circuit, setup, verificationKeyHex } = daypassPredicateDevArtifacts(op, treeVersion);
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
  op: DaypassOperator | string,
  crsDir: string | undefined = process.env.DAYZERO_DAYPASS_PROVING_KEYS,
  treeVersion: DaypassTreeVersion = 1,
): DaypassProvingSource {
  return crsDir ? loadDaypassCrsSource(crsDir, op, treeVersion) : devProvingSource(op, treeVersion);
}

async function proveDaypassPredicateWith(
  source: DaypassProvingSource,
  input: DaypassPredicateInput,
): Promise<DaypassPredicateProofResponse> {
  const started = Date.now();
  const op = normalizeFieldThresholdOperator(input.op);
  const threshold = parseDaypassScalar('threshold', input.threshold);
  const tree = input.saltSeed
    ? buildDaypassPoseidonTreeV2(input.values ?? {}, input.saltSeed)
    : buildDaypassPoseidonTree((input.values ?? {}) as DaypassScaledValues);
  const inclusion = tree.proofFor(input.sourceField);
  if (!inclusion) {
    throw new Error(`field "${input.sourceField}" is not provable or has no value`);
  }

  const isCompliant = evaluateFieldThresholdPredicate(op, inclusion.leafValue, threshold);
  const witness = witnessFor(source.circuit as FieldThresholdPredicateCircuit, inclusion, tree.root, threshold, isCompliant);
  const result = await source.prove(witness);
  if (!verifyGroth16(source.verificationKey, result.proof, result.publicInputs)) {
    throw new Error('generated DAYPASS predicate proof did not verify');
  }

  const proofHex = proofToCompressed(result.proof);
  return {
    poseidonRoot: tree.root.toString(),
    treeVersion: input.saltSeed ? 2 : 1,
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

/** Tree version implied by the input: a saltSeed selects v2. */
export function daypassTreeVersionOf(input: Pick<DaypassPredicateInput, 'saltSeed'>): DaypassTreeVersion {
  return input.saltSeed ? 2 : 1;
}

// --- Set membership -----------------------------------------------------------

export interface DaypassMembershipInput {
  values?: DaypassValuesV2;
  sourceField: string;
  /** The PUBLISHED allow-list, in catalog order (part of the set root). */
  setValues: readonly DaypassSetValue[];
  /** Tree v2 is REQUIRED for membership (string slots + salted leaves). */
  saltSeed: string;
}

export interface DaypassMembershipProofResponse {
  poseidonRoot: string;
  treeVersion: 2;
  fieldKey: string;
  /** Root of the published set; any verifier recomputes it from the list. */
  setRoot: string;
  isCompliant: true;
  proofTimeMs: number;
  redeemerJson: PlutusDataConstrJson;
  datumJson: PlutusDataListJson;
  proofHex: ProofHex;
  publicInputs: string[];
  assetNameHex: string;
}

async function proveDaypassMembershipWith(
  source: DaypassProvingSource,
  input: DaypassMembershipInput,
): Promise<DaypassMembershipProofResponse> {
  const started = Date.now();
  if (!input.saltSeed) throw new Error('membership proofs require a saltSeed (tree v2)');
  const tree = buildDaypassPoseidonTreeV2(input.values ?? {}, input.saltSeed);
  const inclusion = tree.proofFor(input.sourceField);
  if (!inclusion) {
    throw new Error(`field "${input.sourceField}" is not provable or has no value`);
  }
  const set = buildDaypassMembershipSet(input.setValues);
  // The tree's leafValue for a string slot IS the digest scalar the set
  // leaves hash, so one lookup binds both inclusions to the same value.
  const setProof = set.proofForValue(inclusion.leafValue);
  if (!setProof) {
    throw new Error(`the value of "${input.sourceField}" is not a member of the published set; nothing to prove`);
  }

  const circuit = source.circuit as FieldMembershipPredicateCircuit;
  const witness = circuit.witness({
    poseidonRoot: tree.root,
    fieldKey: inclusion.fieldKeyFe,
    setRoot: set.root,
    value: inclusion.leafValue,
    salt: inclusion.salt,
    siblings: inclusion.siblings,
    pathBits: inclusion.pathBits,
    setSiblings: setProof.siblings,
    setPathBits: setProof.pathBits,
  });
  const result = await source.prove(witness);
  if (!verifyGroth16(source.verificationKey, result.proof, result.publicInputs)) {
    throw new Error('generated DAYPASS membership proof did not verify');
  }

  const proofHex = proofToCompressed(result.proof);
  return {
    poseidonRoot: tree.root.toString(),
    treeVersion: 2,
    fieldKey: inclusion.fieldKeyFe.toString(),
    setRoot: set.root.toString(),
    isCompliant: true,
    proofTimeMs: Date.now() - started,
    redeemerJson: daypassPredicateRedeemerJson(proofHex),
    datumJson: daypassPredicateDatumJson(result.publicInputs),
    proofHex,
    publicInputs: result.publicInputs.map((value) => value.toString()),
    assetNameHex: daypassPredicateAssetName(result.publicInputs),
  };
}

/** Membership with the deterministic insecure dev setup (tests, vectors). */
export function proveDaypassMembershipDev(input: DaypassMembershipInput): Promise<DaypassMembershipProofResponse> {
  return proveDaypassMembershipWith(devProvingSource('membership', 2), input);
}

/** Membership with the configured source: CRS artifacts when set, dev otherwise. */
export function proveDaypassMembership(input: DaypassMembershipInput): Promise<DaypassMembershipProofResponse> {
  return proveDaypassMembershipWith(daypassProvingSource('membership', undefined, 2), input);
}

// --- Cross-root version comparison --------------------------------------------

export interface DaypassComparisonInput {
  /** The OLDER version's value map and salt seed. */
  valuesA?: DaypassValuesV2;
  saltSeedA: string;
  /** The CURRENT version's value map and salt seed. */
  valuesB?: DaypassValuesV2;
  saltSeedB: string;
  /** Field names whose slots MAY change (the allowed mask). */
  allowedFields: readonly string[];
  /** Lower bound: at least this many in-mask slots must have changed
   * (0 = pure integrity claim). */
  minChanged?: number;
}

export interface DaypassComparisonProofResponse {
  poseidonRootA: string;
  poseidonRootB: string;
  /** Packed public claim parameter: allowedMask * 2^16 + minChanged. */
  comparisonSpec: string;
  allowedMask: string;
  allowedFields: string[];
  minChanged: number;
  /** In-mask slots that actually changed (honest measurement, not proven
   * beyond >= minChanged). */
  changedCount: number;
  treeVersion: 2;
  isCompliant: true;
  proofTimeMs: number;
  redeemerJson: PlutusDataConstrJson;
  datumJson: PlutusDataListJson;
  proofHex: ProofHex;
  publicInputs: string[];
  assetNameHex: string;
}

async function proveDaypassComparisonWith(
  source: DaypassProvingSource,
  input: DaypassComparisonInput,
): Promise<DaypassComparisonProofResponse> {
  const started = Date.now();
  if (!input.saltSeedA || !input.saltSeedB) {
    throw new Error('comparison proofs require the salt seeds of BOTH versions (tree v2)');
  }
  const minChanged = input.minChanged ?? 0;
  const allowedFields = [...input.allowedFields];
  const allowedMask = daypassAllowedMaskV2(allowedFields);

  const treeA = buildDaypassPoseidonTreeV2(input.valuesA ?? {}, input.saltSeedA);
  const treeB = buildDaypassPoseidonTreeV2(input.valuesB ?? {}, input.saltSeedB);

  // Honest pre-checks before any proving work: the circuit would simply be
  // unsatisfiable, but the caller deserves the reason.
  let changedCount = 0;
  for (let i = 0; i < treeA.innerLeaves.length; i++) {
    const slotChanged = treeA.innerLeaves[i] !== treeB.innerLeaves[i];
    if (!slotChanged) continue;
    if ((allowedMask >> BigInt(i)) & 1n) {
      changedCount++;
    } else {
      const field = DAYPASS_PROVABLE_FIELDS_V2[i] ?? `slot ${i}`;
      throw new Error(`integrity violation: "${field}" changed outside the allowed mask`);
    }
  }
  if (changedCount < minChanged) {
    throw new Error(`only ${changedCount} in-mask slot(s) changed, claim requires at least ${minChanged}`);
  }

  const circuit = source.circuit as FieldComparisonPredicateCircuit;
  const witness = circuit.witness({
    poseidonRootA: treeA.root,
    poseidonRootB: treeB.root,
    allowedMask,
    minChanged,
    innerLeavesA: treeA.innerLeaves,
    saltsA: treeA.salts.map((salt) => salt ?? 0n),
    innerLeavesB: treeB.innerLeaves,
    saltsB: treeB.salts.map((salt) => salt ?? 0n),
  });
  const result = await source.prove(witness);
  if (!verifyGroth16(source.verificationKey, result.proof, result.publicInputs)) {
    throw new Error('generated DAYPASS comparison proof did not verify');
  }

  const proofHex = proofToCompressed(result.proof);
  return {
    poseidonRootA: treeA.root.toString(),
    poseidonRootB: treeB.root.toString(),
    comparisonSpec: comparisonSpecFromMask(allowedMask, minChanged, circuit.leafCount).toString(),
    allowedMask: allowedMask.toString(),
    allowedFields,
    minChanged,
    changedCount,
    treeVersion: 2,
    isCompliant: true,
    proofTimeMs: Date.now() - started,
    redeemerJson: daypassPredicateRedeemerJson(proofHex),
    datumJson: daypassPredicateDatumJson(result.publicInputs),
    proofHex,
    publicInputs: result.publicInputs.map((value) => value.toString()),
    assetNameHex: daypassPredicateAssetName(result.publicInputs),
  };
}

/** Comparison with the deterministic insecure dev setup (tests, vectors). */
export function proveDaypassComparisonDev(input: DaypassComparisonInput): Promise<DaypassComparisonProofResponse> {
  return proveDaypassComparisonWith(devProvingSource('comparison', 2), input);
}

/** Comparison with the configured source: CRS artifacts when set, dev otherwise. */
export function proveDaypassComparison(input: DaypassComparisonInput): Promise<DaypassComparisonProofResponse> {
  return proveDaypassComparisonWith(daypassProvingSource('comparison', undefined, 2), input);
}

/** Prove with the deterministic insecure dev setup (tests, vector generation). */
export function proveDaypassPredicateDev(input: DaypassPredicateInput): Promise<DaypassPredicateProofResponse> {
  return proveDaypassPredicateWith(devProvingSource(input.op, daypassTreeVersionOf(input)), input);
}

/** Prove with the configured source: CRS artifacts when set, dev otherwise. */
export function proveDaypassPredicate(input: DaypassPredicateInput): Promise<DaypassPredicateProofResponse> {
  return proveDaypassPredicateWith(daypassProvingSource(input.op, undefined, daypassTreeVersionOf(input)), input);
}
