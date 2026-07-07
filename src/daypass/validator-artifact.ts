import { normalizeFieldThresholdOperator, type FieldThresholdOperator } from '../groth16/predicates/field-threshold';
import {
  verificationKeyFromCompressed,
  verificationKeyToCompressed,
  type VerificationKeyHex,
} from '../groth16/verify';

export type DaypassValidatorOperator = FieldThresholdOperator;

export interface DaypassValidatorArtifact {
  kind: 'daypass-validator-artifact';
  version: 1;
  op: DaypassValidatorOperator;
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
  const op = normalizeFieldThresholdOperator(String(raw.op ?? expectedOp ?? ''));
  if (expectedOp !== undefined && op !== normalizeFieldThresholdOperator(expectedOp)) {
    throw new Error(`validator op ${op} does not match expected ${expectedOp}`);
  }
  return {
    kind: 'daypass-validator-artifact',
    version: 1,
    op,
    cborHex: cleanHex(raw.cborHex, 'validator.cborHex'),
    scriptHash: cleanHex(raw.scriptHash, 'validator.scriptHash', 28),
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
  const seen = new Set<DaypassValidatorOperator>();
  for (const validator of validators) {
    if (seen.has(validator.op)) throw new Error(`duplicate validator artifact for ${validator.op}`);
    seen.add(validator.op);
  }
  if (validators.length < 1) throw new Error('validatorRegistry.validators must not be empty');
  return { kind: 'daypass-validator-registry', version: 1, validators };
}

export function daypassValidatorFromRegistry(
  registry: DaypassValidatorRegistry | null | undefined,
  op: DaypassValidatorOperator | string,
): DaypassValidatorArtifact | null {
  if (!registry) return null;
  const normalized = normalizeFieldThresholdOperator(op);
  return registry.validators.find((validator) => validator.op === normalized) ?? null;
}
