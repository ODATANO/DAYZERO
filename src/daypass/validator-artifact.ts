import { blake2b } from '@noble/hashes/blake2';
import { normalizeDaypassOperator, type DaypassOperator } from './predicate';
import {
  verificationKeyFromCompressed,
  verificationKeyToCompressed,
  type VerificationKeyHex,
} from '../groth16/verify';

export type DaypassValidatorOperator = DaypassOperator;

export interface DaypassValidatorArtifact {
  kind: 'daypass-validator-artifact';
  version: 1;
  op: DaypassValidatorOperator;
  /** Poseidon tree generation the circuit hashes (absent = 1, legacy). */
  treeVersion: 1 | 2;
  cborHex: string;
  scriptHash: string;
  vk: VerificationKeyHex;
}

export interface DaypassValidatorRegistry {
  kind: 'daypass-validator-registry';
  version: 1;
  validators: DaypassValidatorArtifact[];
}

const DAYPASS_PUBLIC_INPUT_COUNT = 4;

/**
 * Plutus V3 script hash: blake2b-224 over 0x03 || CBOR-wrapped script bytes
 * (the rule ODATANO's DeriveScriptAddress and the Cardano ledger follow).
 * For a validator artifact this is the on-chain policyId.
 */
export function daypassPlutusV3ScriptHash(cborHex: string): string {
  const clean = cborHex.toLowerCase().replace(/^0x/, '');
  const input = new Uint8Array(1 + clean.length / 2);
  input[0] = 0x03;
  for (let i = 0; i < clean.length / 2; i++) {
    input[1 + i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return Array.from(blake2b(input, { dkLen: 28 }), (b) => b.toString(16).padStart(2, '0')).join('');
}

function parseObject(value: unknown, label: string): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`${label} must be an object`);
  }
  return value as Record<string, unknown>;
}

function cleanHex(value: unknown, label: string, expectedBytes?: number): string {
  if (typeof value !== 'string') throw new Error(`${label} must be hex`);
  const clean = value.toLowerCase().replace(/^0x/, '');
  if (clean.length % 2 !== 0 || /[^0-9a-f]/.test(clean)) throw new Error(`${label} must be even-length hex`);
  if (expectedBytes !== undefined && clean.length !== expectedBytes * 2) {
    throw new Error(`${label} must be ${expectedBytes} bytes`);
  }
  return clean;
}

function normalizeVk(value: unknown): VerificationKeyHex {
  const raw = parseObject(value, 'validator.vk');
  const vk = verificationKeyFromCompressed({
    alpha: cleanHex(raw.alpha, 'validator.vk.alpha', 48),
    beta: cleanHex(raw.beta, 'validator.vk.beta', 96),
    gamma: cleanHex(raw.gamma, 'validator.vk.gamma', 96),
    delta: cleanHex(raw.delta, 'validator.vk.delta', 96),
    ic: Array.isArray(raw.ic)
      ? raw.ic.map((point, i) => cleanHex(point, `validator.vk.ic[${i}]`, 48))
      : (() => { throw new Error('validator.vk.ic must be an array'); })(),
  });
  if (vk.ic.length !== DAYPASS_PUBLIC_INPUT_COUNT + 1) {
    throw new Error(`validator.vk.ic must contain ${DAYPASS_PUBLIC_INPUT_COUNT + 1} points`);
  }
  return verificationKeyToCompressed(vk);
}

export function normalizeDaypassValidatorArtifact(
  value: unknown,
  expectedOp?: DaypassValidatorOperator | string,
): DaypassValidatorArtifact {
  const raw = parseObject(value, 'validator');
  if (raw.kind !== undefined && raw.kind !== 'daypass-validator-artifact') {
    throw new Error('validator.kind must be daypass-validator-artifact');
  }
  if (raw.version !== undefined && raw.version !== 1) {
    throw new Error('validator.version must be 1');
  }
  const op = normalizeDaypassOperator(String(raw.op ?? expectedOp ?? ''));
  if (expectedOp !== undefined && op !== normalizeDaypassOperator(String(expectedOp))) {
    throw new Error(`validator op ${op} does not match expected ${expectedOp}`);
  }
  const treeVersionRaw = raw.treeVersion ?? 1;
  if (treeVersionRaw !== 1 && treeVersionRaw !== 2) {
    throw new Error(`validator.treeVersion must be 1 or 2, got ${String(treeVersionRaw)}`);
  }
  const cborHex = cleanHex(raw.cborHex, 'validator.cborHex');
  const scriptHash = cleanHex(raw.scriptHash, 'validator.scriptHash', 28);
  const computedHash = daypassPlutusV3ScriptHash(cborHex);
  if (computedHash !== scriptHash) {
    throw new Error(
      `validator.scriptHash for ${op} is ${scriptHash} but blake2b-224(0x03 || cborHex) is ${computedHash} — `
      + 'the registry pairs a script with a foreign hash; refusing to serve inconsistent trust roots',
    );
  }
  return {
    kind: 'daypass-validator-artifact',
    version: 1,
    op,
    treeVersion: treeVersionRaw,
    cborHex,
    scriptHash,
    vk: normalizeVk(raw.vk),
  };
}

export function daypassValidatorRegistryFromJson(value: unknown): DaypassValidatorRegistry {
  const raw = parseObject(value, 'validatorRegistry');
  if (raw.kind !== undefined && raw.kind !== 'daypass-validator-registry') {
    throw new Error('validatorRegistry.kind must be daypass-validator-registry');
  }
  if (raw.version !== undefined && raw.version !== 1) {
    throw new Error('validatorRegistry.version must be 1');
  }
  if (!Array.isArray(raw.validators)) throw new Error('validatorRegistry.validators must be an array');
  const validators = raw.validators.map((validator, i) => normalizeDaypassValidatorArtifact(validator, undefined));
  const seen = new Set<string>();
  for (const validator of validators) {
    const key = `${validator.op}@v${validator.treeVersion}`;
    if (seen.has(key)) throw new Error(`duplicate validator artifact for ${key}`);
    seen.add(key);
  }
  if (validators.length < 1) throw new Error('validatorRegistry.validators must not be empty');
  return { kind: 'daypass-validator-registry', version: 1, validators };
}

export function daypassValidatorFromRegistry(
  registry: DaypassValidatorRegistry | null | undefined,
  op: DaypassValidatorOperator | string,
  treeVersion: 1 | 2 = 1,
): DaypassValidatorArtifact | null {
  if (!registry) return null;
  const normalized = normalizeDaypassOperator(String(op));
  return registry.validators.find(
    (validator) => validator.op === normalized && validator.treeVersion === treeVersion,
  ) ?? null;
}
