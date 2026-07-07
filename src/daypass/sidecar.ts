import { readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { buildDaypassPoseidonTree, type DaypassScaledValues } from './poseidon-tree';
import { proveDaypassPredicate, type DaypassPredicateProofResponse } from './predicate';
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

async function readJson(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  if (chunks.length === 0) return {};
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

export function createDaypassSidecarServer(options: DaypassSidecarOptions = {}) {
  const validatorRegistry = resolveValidatorRegistry(options);
  return createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', 'http://localhost');
      if (req.method === 'GET' && url.pathname === '/health') {
        sendJson(res, 200, daypassHealth(validatorRegistry));
        return;
      }
      if (req.method === 'POST' && url.pathname === '/commit') {
        sendJson(res, 200, daypassCommit(await readJson(req) as DaypassCommitRequest));
        return;
      }
      if (req.method === 'POST' && url.pathname === '/prove') {
        sendJson(res, 200, await daypassProve(await readJson(req) as DaypassProveRequest));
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
      sendJson(res, 400, { error: String((e as Error).message ?? e) });
    }
  });
}

export function startDaypassSidecar(port = Number(process.env.DAYPASS_PROVER_PORT ?? '8799')) {
  const server = createDaypassSidecarServer();
  server.listen(port, () => {
    console.log(`dayzero DAYPASS sidecar listening on :${port}`);
  });
  return server;
}

if (require.main === module) {
  startDaypassSidecar();
}
