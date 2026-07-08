import { readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { verificationKeyFromCompressed, verificationKeyToCompressed, type VerificationKeyHex } from '../groth16/verify';
import { buildDaypassPoseidonTree, type DaypassScaledValues } from './poseidon-tree';
import { daypassSetupArtifactPath, proveDaypassPredicate, type DaypassPredicateProofResponse } from './predicate';
import {
  daypassValidatorFromRegistry,
  daypassValidatorRegistryFromJson,
  type DaypassValidatorArtifact,
  type DaypassValidatorRegistry,
} from './validator-artifact';

export interface DaypassCommitRequest {
  values?: DaypassScaledValues;
}

export interface DaypassCommitResponse {
  poseidonRoot: string;
}

export interface DaypassHealthResponse {
  status: 'ok';
  implementation: 'dayzero';
  endpoints: {
    commit: 'ready';
    prove: 'dev-ready' | 'crs-ready';
    validator: 'artifact-ready' | 'not-implemented';
  };
  pathBitConvention: 'direct';
  prover: 'groth16-dev' | 'groth16-crs';
  /** Operators served by /validator with their on-chain policyIds. */
  operators: Array<Pick<DaypassValidatorArtifact, 'op' | 'scriptHash'>>;
}

export interface DaypassProveRequest {
  values?: DaypassScaledValues;
  sourceField?: string;
  threshold?: bigint | number | string;
  thresholdScaled?: bigint | number | string;
  op?: string;
}

export interface DaypassValidatorRequest {
  op?: string;
}

export type DaypassValidatorResponse =
  Pick<DaypassValidatorArtifact, 'cborHex' | 'scriptHash' | 'op' | 'vk'>;

export interface DaypassSidecarOptions {
  validatorRegistry?: DaypassValidatorRegistry | null;
  validatorArtifactPath?: string;
  /** Reject request bodies larger than this with 413. Default 256 KiB. */
  maxBodyBytes?: number;
  /** Cap on concurrently running /prove requests; excess gets 429. Default 2. */
  maxConcurrentProofs?: number;
}

/** Sidecar startup configuration, normally taken from process.env. */
export interface DaypassSidecarEnv {
  /** DAYZERO_DAYPASS_PROVING_KEYS — directory with daypass-groth16-setup.<op>.json */
  provingKeysDir?: string;
  /** DAYZERO_DAYPASS_VALIDATOR_ARTIFACTS — validator registry JSON path */
  validatorArtifactPath?: string;
  /** DAYZERO_ALLOW_DEV_PROVER=1 — explicit opt-in to the insecure dev prover */
  allowDevProver?: boolean;
  /** NODE_ENV */
  nodeEnv?: string;
}

function sidecarEnvFromProcess(): DaypassSidecarEnv {
  return {
    provingKeysDir: process.env.DAYZERO_DAYPASS_PROVING_KEYS,
    validatorArtifactPath: process.env.DAYZERO_DAYPASS_VALIDATOR_ARTIFACTS,
    allowDevProver: process.env.DAYZERO_ALLOW_DEV_PROVER === '1',
    nodeEnv: process.env.NODE_ENV,
  };
}

export function daypassCommit(input: DaypassCommitRequest): DaypassCommitResponse {
  return { poseidonRoot: buildDaypassPoseidonTree(input.values ?? {}).root.toString() };
}

export function daypassHealth(validatorRegistry: DaypassValidatorRegistry | null = null): DaypassHealthResponse {
  const crs = !!process.env.DAYZERO_DAYPASS_PROVING_KEYS;
  return {
    status: 'ok',
    implementation: 'dayzero',
    endpoints: {
      commit: 'ready',
      prove: crs ? 'crs-ready' : 'dev-ready',
      validator: validatorRegistry ? 'artifact-ready' : 'not-implemented',
    },
    pathBitConvention: 'direct',
    prover: crs ? 'groth16-crs' : 'groth16-dev',
    operators: validatorRegistry?.validators.map(({ op, scriptHash }) => ({ op, scriptHash })) ?? [],
  };
}

export function daypassProve(input: DaypassProveRequest): Promise<DaypassPredicateProofResponse> {
  if (!input.sourceField) throw new Error('sourceField is required');
  const threshold = input.threshold ?? input.thresholdScaled;
  if (threshold == null) throw new Error('threshold is required');
  if (!input.op) throw new Error('op is required');
  return proveDaypassPredicate({
    values: input.values ?? {},
    sourceField: input.sourceField,
    threshold,
    op: input.op,
  });
}

export function daypassValidator(
  input: DaypassValidatorRequest,
  registry: DaypassValidatorRegistry | null = null,
): DaypassValidatorResponse | null {
  const artifact = daypassValidatorFromRegistry(registry, input.op ?? 'lessOrEqual');
  if (!artifact) return null;
  return {
    cborHex: artifact.cborHex,
    scriptHash: artifact.scriptHash,
    op: artifact.op,
    vk: artifact.vk,
  };
}

export function loadDaypassValidatorRegistry(path = process.env.DAYZERO_DAYPASS_VALIDATOR_ARTIFACTS): DaypassValidatorRegistry | null {
  if (!path) return null;
  return daypassValidatorRegistryFromJson(JSON.parse(readFileSync(path, 'utf8')));
}

function resolveValidatorRegistry(options: DaypassSidecarOptions): DaypassValidatorRegistry | null {
  if (options.validatorRegistry !== undefined) return options.validatorRegistry;
  return loadDaypassValidatorRegistry(options.validatorArtifactPath);
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const json = JSON.stringify(body);
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(json);
}

class HttpStatusError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

async function readJson(req: IncomingMessage, maxBodyBytes: number): Promise<unknown> {
  const contentType = String(req.headers['content-type'] ?? '').trim();
  if (!/^application\/json\b/i.test(contentType)) {
    throw new HttpStatusError(415, 'Content-Type must be application/json');
  }
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBodyBytes) {
      throw new HttpStatusError(413, `request body exceeds ${maxBodyBytes} bytes`);
    }
    chunks.push(buf);
  }
  if (total === 0) return {};
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

export function createDaypassSidecarServer(options: DaypassSidecarOptions = {}) {
  const validatorRegistry = resolveValidatorRegistry(options);
  const maxBodyBytes = options.maxBodyBytes ?? 256 * 1024;
  const maxConcurrentProofs = options.maxConcurrentProofs ?? 2;
  let proofsInFlight = 0;
  return createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', 'http://localhost');
      if (req.method === 'GET' && url.pathname === '/health') {
        sendJson(res, 200, daypassHealth(validatorRegistry));
        return;
      }
      if (req.method === 'POST' && url.pathname === '/commit') {
        sendJson(res, 200, daypassCommit(await readJson(req, maxBodyBytes) as DaypassCommitRequest));
        return;
      }
      if (req.method === 'POST' && url.pathname === '/prove') {
        if (proofsInFlight >= maxConcurrentProofs) {
          sendJson(res, 429, { error: `${proofsInFlight} proofs already in flight; retry later` });
          return;
        }
        proofsInFlight++;
        try {
          sendJson(res, 200, await daypassProve(await readJson(req, maxBodyBytes) as DaypassProveRequest));
        } finally {
          proofsInFlight--;
        }
        return;
      }
      if (req.method === 'GET' && url.pathname === '/validator') {
        const validator = daypassValidator({ op: url.searchParams.get('op') ?? undefined }, validatorRegistry);
        if (!validator) {
          sendJson(res, 501, { error: 'DAYZERO verifier-policy artifact is not configured for this operator' });
          return;
        }
        sendJson(res, 200, validator);
        return;
      }
      sendJson(res, 404, { error: `not found: ${req.method} ${url.pathname}` });
    } catch (e) {
      const status = e instanceof HttpStatusError ? e.status : 400;
      sendJson(res, status, { error: String((e as Error).message ?? e) });
    }
  });
}

/**
 * Cross-check that the CRS proving-key artifacts and the validator registry
 * belong to the SAME trusted setup: per registry operator, the setup
 * artifact's verification key must equal the registry entry's. A mismatch
 * means proofs from this sidecar would never verify under the registry's
 * on-chain policyIds.
 */
export function validateDaypassTrustRoots(crsDir: string, registry: DaypassValidatorRegistry): void {
  for (const validator of registry.validators) {
    const path = daypassSetupArtifactPath(crsDir, validator.op);
    let setupVkRaw: VerificationKeyHex;
    try {
      const setup = JSON.parse(readFileSync(path, 'utf8')) as { kind?: string; verificationKey?: VerificationKeyHex };
      if (setup.kind !== 'daypass-groth16-setup' || !setup.verificationKey) {
        throw new Error('not a daypass-groth16-setup artifact');
      }
      setupVkRaw = setup.verificationKey;
    } catch (e) {
      throw new Error(`cannot read the CRS setup artifact for ${validator.op} at ${path}: ${(e as Error).message}`);
    }
    // round-trip both sides through the same parser for a canonical compare
    const setupVk = verificationKeyToCompressed(verificationKeyFromCompressed(setupVkRaw));
    if (JSON.stringify(setupVk) !== JSON.stringify(validator.vk)) {
      throw new Error(
        `verification key mismatch for ${validator.op}: the CRS setup in ${path} and the validator registry `
        + `come from different trusted setups — proofs would never verify under policy ${validator.scriptHash}`,
      );
    }
  }
}

/**
 * Resolve and gate the prover mode before the server binds:
 * - proving keys configured -> 'crs' (and, when a registry is given, the
 *   trust roots must be consistent),
 * - no proving keys + NODE_ENV=production -> hard failure,
 * - no proving keys otherwise -> requires the explicit
 *   DAYZERO_ALLOW_DEV_PROVER=1 opt-in (the dev setup's toxic waste is
 *   public, its proofs are forgeable).
 */
export function assertDaypassSidecarTrustRoots(
  env: DaypassSidecarEnv = sidecarEnvFromProcess(),
  registry: DaypassValidatorRegistry | null = null,
): 'crs' | 'dev' {
  if (!env.provingKeysDir) {
    if (env.nodeEnv === 'production') {
      throw new Error(
        'DAYZERO_DAYPASS_PROVING_KEYS is not set and NODE_ENV=production: refusing to start on the '
        + 'deterministic dev prover (public toxic waste, forgeable proofs)',
      );
    }
    if (!env.allowDevProver) {
      throw new Error(
        'DAYZERO_DAYPASS_PROVING_KEYS is not set. The dev prover is insecure (public toxic waste, forgeable '
        + 'proofs); opt in explicitly with DAYZERO_ALLOW_DEV_PROVER=1 or point DAYZERO_DAYPASS_PROVING_KEYS '
        + 'at your CRS artifacts',
      );
    }
    return 'dev';
  }
  if (registry) validateDaypassTrustRoots(env.provingKeysDir, registry);
  return 'crs';
}

export function startDaypassSidecar(
  port = Number(process.env.DAYPASS_PROVER_PORT ?? '8799'),
  host = process.env.DAYPASS_PROVER_HOST ?? '127.0.0.1',
) {
  const env = sidecarEnvFromProcess();
  const validatorRegistry = loadDaypassValidatorRegistry(env.validatorArtifactPath);
  const mode = assertDaypassSidecarTrustRoots(env, validatorRegistry);
  if (mode === 'dev') {
    console.warn('dayzero DAYPASS sidecar: DEV PROVER (public toxic waste, forgeable proofs) — local testing only');
  }
  const server = createDaypassSidecarServer({ validatorRegistry });
  server.listen(port, host, () => {
    console.log(`dayzero DAYPASS sidecar (${mode}) listening on ${host}:${port}`);
  });
  return server;
}

if (require.main === module) {
  startDaypassSidecar();
}
