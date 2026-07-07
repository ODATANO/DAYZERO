import { FR_ORDER } from './points';
import {
  assertR1CSShape,
  modFr,
  type LinearTerm,
  type R1CS,
  type R1CSConstraint,
} from './r1cs';
import type { Groth16DevProvingKey, Groth16DevSetup, Groth16DevToxicWaste } from './prove';
import {
  verificationKeyFromCompressed,
  verificationKeyToCompressed,
  type VerificationKeyHex,
} from './verify';

export type DecimalString = string;

export interface LinearTermJson {
  variable: number;
  coefficient: DecimalString;
}

export interface R1CSConstraintJson {
  a: LinearTermJson[];
  b: LinearTermJson[];
  c: LinearTermJson[];
}

export interface R1CSJson {
  variableCount: number;
  publicInputCount: number;
  constraints: R1CSConstraintJson[];
}

export interface Groth16DevToxicWasteJson {
  tau: DecimalString;
  alpha: DecimalString;
  beta: DecimalString;
  gamma: DecimalString;
  delta: DecimalString;
}

export interface Groth16DevProvingKeyJson {
  kind: 'groth16-dev-proving-key';
  version: 1;
  curve: 'BLS12-381';
  r1cs: R1CSJson;
  toxicWaste: Groth16DevToxicWasteJson;
  domain: DecimalString[];
  aTau: DecimalString[];
  bTau: DecimalString[];
  cTau: DecimalString[];
  kTau: DecimalString[];
}

export interface Groth16DevSetupJson {
  kind: 'groth16-dev-setup';
  version: 1;
  curve: 'BLS12-381';
  provingKey: Groth16DevProvingKeyJson;
  verificationKey: VerificationKeyHex;
}

function frToDecimal(value: bigint): DecimalString {
  return modFr(value).toString();
}

function parseObject(value: unknown, label: string): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`${label} must be an object`);
  }
  return value as Record<string, unknown>;
}

function parseArray(value: unknown, label: string): unknown[] {
  if (!Array.isArray(value)) throw new Error(`${label} must be an array`);
  return value;
}

function parseSafeInteger(value: unknown, label: string): number {
  if (!Number.isSafeInteger(value)) throw new Error(`${label} must be a safe integer`);
  return value as number;
}

function parseFr(value: unknown, label: string): bigint {
  if (typeof value !== 'string' || !/^\d+$/.test(value)) {
    throw new Error(`${label} must be a canonical decimal Fr string`);
  }
  const out = BigInt(value);
  if (out < 0n || out >= FR_ORDER) throw new Error(`${label} must be a canonical Fr element`);
  return out;
}

function parseHex(value: unknown, label: string, expectedBytes: number): string {
  if (typeof value !== 'string') throw new Error(`${label} must be hex`);
  const clean = value.toLowerCase().replace(/^0x/, '');
  if (clean.length !== expectedBytes * 2 || /[^0-9a-f]/.test(clean)) {
    throw new Error(`${label} must be ${expectedBytes} bytes of hex`);
  }
  return clean;
}

function verificationKeyHexFromJson(value: unknown): VerificationKeyHex {
  const raw = parseObject(value, 'setup.verificationKey');
  return {
    alpha: parseHex(raw.alpha, 'setup.verificationKey.alpha', 48),
    beta: parseHex(raw.beta, 'setup.verificationKey.beta', 96),
    gamma: parseHex(raw.gamma, 'setup.verificationKey.gamma', 96),
    delta: parseHex(raw.delta, 'setup.verificationKey.delta', 96),
    ic: parseArray(raw.ic, 'setup.verificationKey.ic')
      .map((point, i) => parseHex(point, `setup.verificationKey.ic[${i}]`, 48)),
  };
}

function linearToJson(lc: readonly LinearTerm[]): LinearTermJson[] {
  return lc.map((term) => ({ variable: term.variable, coefficient: frToDecimal(term.coefficient) }));
}

function linearFromJson(value: unknown, label: string): LinearTerm[] {
  return parseArray(value, label).map((raw, i) => {
    const term = parseObject(raw, `${label}[${i}]`);
    return {
      variable: parseSafeInteger(term.variable, `${label}[${i}].variable`),
      coefficient: parseFr(term.coefficient, `${label}[${i}].coefficient`),
    };
  });
}

function frArrayToJson(values: readonly bigint[]): DecimalString[] {
  return values.map(frToDecimal);
}

function frArrayFromJson(value: unknown, label: string): bigint[] {
  return parseArray(value, label).map((raw, i) => parseFr(raw, `${label}[${i}]`));
}

export function r1csToJson(r1cs: R1CS): R1CSJson {
  assertR1CSShape(r1cs);
  return {
    variableCount: r1cs.variableCount,
    publicInputCount: r1cs.publicInputCount,
    constraints: r1cs.constraints.map((constraint) => ({
      a: linearToJson(constraint.a),
      b: linearToJson(constraint.b),
      c: linearToJson(constraint.c),
    })),
  };
}

export function r1csFromJson(value: unknown): R1CS {
  const raw = parseObject(value, 'r1cs');
  const constraints: R1CSConstraint[] = parseArray(raw.constraints, 'r1cs.constraints').map((constraintRaw, i) => {
    const constraint = parseObject(constraintRaw, `r1cs.constraints[${i}]`);
    return {
      a: linearFromJson(constraint.a, `r1cs.constraints[${i}].a`),
      b: linearFromJson(constraint.b, `r1cs.constraints[${i}].b`),
      c: linearFromJson(constraint.c, `r1cs.constraints[${i}].c`),
    };
  });
  const r1cs: R1CS = {
    variableCount: parseSafeInteger(raw.variableCount, 'r1cs.variableCount'),
    publicInputCount: parseSafeInteger(raw.publicInputCount, 'r1cs.publicInputCount'),
    constraints,
  };
  assertR1CSShape(r1cs);
  return r1cs;
}

function toxicWasteToJson(toxicWaste: Groth16DevToxicWaste): Groth16DevToxicWasteJson {
  return {
    tau: frToDecimal(toxicWaste.tau),
    alpha: frToDecimal(toxicWaste.alpha),
    beta: frToDecimal(toxicWaste.beta),
    gamma: frToDecimal(toxicWaste.gamma),
    delta: frToDecimal(toxicWaste.delta),
  };
}

function toxicWasteFromJson(value: unknown): Groth16DevToxicWaste {
  const raw = parseObject(value, 'toxicWaste');
  const out = {
    tau: parseFr(raw.tau, 'toxicWaste.tau'),
    alpha: parseFr(raw.alpha, 'toxicWaste.alpha'),
    beta: parseFr(raw.beta, 'toxicWaste.beta'),
    gamma: parseFr(raw.gamma, 'toxicWaste.gamma'),
    delta: parseFr(raw.delta, 'toxicWaste.delta'),
  };
  if (out.gamma === 0n) throw new Error('toxicWaste.gamma must be non-zero');
  if (out.delta === 0n) throw new Error('toxicWaste.delta must be non-zero');
  return out;
}

function assertKeyArrayShape(label: string, values: readonly bigint[], expectedLength: number): void {
  if (values.length !== expectedLength) {
    throw new Error(`${label} length ${values.length} does not match variableCount ${expectedLength}`);
  }
}

export function groth16DevProvingKeyToJson(provingKey: Groth16DevProvingKey): Groth16DevProvingKeyJson {
  assertR1CSShape(provingKey.r1cs);
  const variableCount = provingKey.r1cs.variableCount;
  assertKeyArrayShape('aTau', provingKey.aTau, variableCount);
  assertKeyArrayShape('bTau', provingKey.bTau, variableCount);
  assertKeyArrayShape('cTau', provingKey.cTau, variableCount);
  assertKeyArrayShape('kTau', provingKey.kTau, variableCount);
  if (provingKey.domain.length !== provingKey.r1cs.constraints.length) {
    throw new Error('domain length must match constraint count');
  }
  return {
    kind: 'groth16-dev-proving-key',
    version: 1,
    curve: 'BLS12-381',
    r1cs: r1csToJson(provingKey.r1cs),
    toxicWaste: toxicWasteToJson(provingKey.toxicWaste),
    domain: frArrayToJson(provingKey.domain),
    aTau: frArrayToJson(provingKey.aTau),
    bTau: frArrayToJson(provingKey.bTau),
    cTau: frArrayToJson(provingKey.cTau),
    kTau: frArrayToJson(provingKey.kTau),
  };
}

export function groth16DevProvingKeyFromJson(value: unknown): Groth16DevProvingKey {
  const raw = parseObject(value, 'provingKey');
  if (raw.kind !== 'groth16-dev-proving-key') throw new Error('provingKey.kind must be groth16-dev-proving-key');
  if (raw.version !== 1) throw new Error('provingKey.version must be 1');
  if (raw.curve !== 'BLS12-381') throw new Error('provingKey.curve must be BLS12-381');

  const r1cs = r1csFromJson(raw.r1cs);
  const variableCount = r1cs.variableCount;
  const provingKey = {
    r1cs,
    toxicWaste: toxicWasteFromJson(raw.toxicWaste),
    domain: frArrayFromJson(raw.domain, 'provingKey.domain'),
    aTau: frArrayFromJson(raw.aTau, 'provingKey.aTau'),
    bTau: frArrayFromJson(raw.bTau, 'provingKey.bTau'),
    cTau: frArrayFromJson(raw.cTau, 'provingKey.cTau'),
    kTau: frArrayFromJson(raw.kTau, 'provingKey.kTau'),
  };
  if (provingKey.domain.length !== r1cs.constraints.length) {
    throw new Error('provingKey.domain length must match constraint count');
  }
  assertKeyArrayShape('provingKey.aTau', provingKey.aTau, variableCount);
  assertKeyArrayShape('provingKey.bTau', provingKey.bTau, variableCount);
  assertKeyArrayShape('provingKey.cTau', provingKey.cTau, variableCount);
  assertKeyArrayShape('provingKey.kTau', provingKey.kTau, variableCount);
  return provingKey;
}

export function groth16DevSetupToJson(setup: Groth16DevSetup): Groth16DevSetupJson {
  return {
    kind: 'groth16-dev-setup',
    version: 1,
    curve: 'BLS12-381',
    provingKey: groth16DevProvingKeyToJson(setup.provingKey),
    verificationKey: verificationKeyToCompressed(setup.verificationKey),
  };
}

export function groth16DevSetupFromJson(value: unknown): Groth16DevSetup {
  const raw = parseObject(value, 'setup');
  if (raw.kind !== 'groth16-dev-setup') throw new Error('setup.kind must be groth16-dev-setup');
  if (raw.version !== 1) throw new Error('setup.version must be 1');
  if (raw.curve !== 'BLS12-381') throw new Error('setup.curve must be BLS12-381');
  const provingKey = groth16DevProvingKeyFromJson(raw.provingKey);
  const verificationKey = verificationKeyFromCompressed(verificationKeyHexFromJson(raw.verificationKey));
  if (verificationKey.ic.length !== provingKey.r1cs.publicInputCount + 1) {
    throw new Error('verificationKey.ic length must match public input count');
  }
  return { provingKey, verificationKey };
}
