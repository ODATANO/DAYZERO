/**
 * Multi-core Groth16 prover: distributes the five proof MSMs across a
 * worker_threads pool. The CRS points are shipped to each worker ONCE (as
 * affine coordinates); per proof only the scalars cross the thread boundary.
 * Proofs are byte-identical to proveGroth16 for the same randomness — both
 * paths share proverScalars/assembleGroth16Proof.
 *
 * This is a pure runtime optimization: proving key artifacts, VK and
 * on-chain policyIds are untouched.
 */
import { Worker } from 'node:worker_threads';
import { availableParallelism } from 'node:os';
import { extname, join } from 'node:path';
import { G1, G2, type G1Point, type G2Point } from './points';
import {
  assembleGroth16Proof,
  proverScalars,
  resolveRandomness,
  type Groth16ProofResult,
  type Groth16ProvingKey,
} from './crs';
import type { AffineG1, AffineG2, MsmResultMessage } from './msm-worker';

export interface Groth16WorkerProverOptions {
  /** Worker count; defaults to min(cores - 1, 8). Values < 2 are rejected — use proveGroth16 instead. */
  threads?: number;
}

export interface Groth16WorkerProver {
  provingKey: Groth16ProvingKey;
  threads: number;
  prove(witness: readonly bigint[], randomness?: { r?: bigint; s?: bigint }): Promise<Groth16ProofResult>;
  destroy(): Promise<void>;
}

function toAffineG1(points: readonly G1Point[]): AffineG1[] {
  return points.map((p) => (p.equals(G1.ZERO) ? null : p.toAffine()));
}

function toAffineG2(points: readonly G2Point[]): AffineG2[] {
  return points.map((p) => (p.equals(G2.ZERO) ? null : p.toAffine()));
}

/**
 * Only module-loader flags may be forwarded to workers: when the parent runs
 * TypeScript via a loader (tsx), the worker needs it to load the .ts worker
 * file. Everything else in process.execArgv must be dropped — Node (24+ / CI
 * environments) reports additional runtime flags there that Worker rejects
 * with ERR_WORKER_INVALID_EXEC_ARGV.
 */
function workerExecArgv(): string[] {
  const loaderFlags = ['--import', '--loader', '--experimental-loader', '--require'];
  const argv = process.execArgv;
  const out: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (loaderFlags.includes(arg)) {
      if (i + 1 < argv.length) {
        out.push(arg, argv[i + 1]);
        i++;
      }
    } else if (loaderFlags.some((flag) => arg.startsWith(`${flag}=`))) {
      out.push(arg);
    }
  }
  return out;
}

interface Job {
  jobId: number;
  group: 'g1' | 'g2';
  set: string;
  start: number;
  scalars: bigint[];
  resolve(affine: AffineG1 | AffineG2): void;
  reject(err: Error): void;
}

class MsmPool {
  private readonly workers: Worker[] = [];
  private readonly idle: Worker[] = [];
  private readonly queue: Job[] = [];
  private readonly inFlight = new Map<number, { job: Job; worker: Worker }>();
  private readonly ready: Promise<void>;
  private nextJobId = 0;
  private destroyed = false;

  constructor(g1Sets: Record<string, AffineG1[]>, g2Sets: Record<string, AffineG2[]>, threads: number) {
    const workerFile = join(__dirname, `msm-worker${extname(__filename)}`);
    const readyPromises: Promise<void>[] = [];
    for (let i = 0; i < threads; i++) {
      const worker = new Worker(workerFile, { execArgv: workerExecArgv() });
      this.workers.push(worker);
      readyPromises.push(new Promise<void>((resolve, reject) => {
        const onMessage = (msg: { type: string }) => {
          if (msg.type === 'ready') {
            worker.off('message', onMessage);
            worker.on('message', (m: MsmResultMessage) => this.onResult(worker, m));
            this.idle.push(worker);
            this.pump();
            // Only idle READY workers get unref'd — unrefing before the
            // ready handshake lets a script's event loop drain and the
            // process exit mid-initialization.
            if (this.queue.length === 0 && this.inFlight.size === 0) worker.unref();
            resolve();
          }
        };
        worker.on('message', onMessage);
        worker.once('error', (err) => {
          this.failAll(err instanceof Error ? err : new Error(String(err)));
          reject(err);
        });
      }));
      worker.postMessage({ type: 'init', g1Sets, g2Sets });
    }
    this.ready = Promise.all(readyPromises).then(() => undefined);
  }

  private onResult(worker: Worker, msg: MsmResultMessage): void {
    const entry = this.inFlight.get(msg.jobId);
    if (!entry) return;
    this.inFlight.delete(msg.jobId);
    this.idle.push(worker);
    if (this.inFlight.size === 0 && this.queue.length === 0) {
      for (const w of this.workers) w.unref();
    }
    entry.job.resolve(msg.affine);
    this.pump();
  }

  private failAll(err: Error): void {
    for (const { job } of this.inFlight.values()) job.reject(err);
    this.inFlight.clear();
    for (const job of this.queue.splice(0)) job.reject(err);
  }

  private pump(): void {
    while (this.idle.length > 0 && this.queue.length > 0) {
      const worker = this.idle.pop()!;
      const job = this.queue.shift()!;
      this.inFlight.set(job.jobId, { job, worker });
      worker.ref();
      worker.postMessage({ type: 'msm', jobId: job.jobId, group: job.group, set: job.set, start: job.start, scalars: job.scalars });
    }
  }

  async run(group: 'g1' | 'g2', set: string, start: number, scalars: bigint[]): Promise<AffineG1 | AffineG2> {
    if (this.destroyed) throw new Error('worker pool is destroyed');
    await this.ready;
    return new Promise((resolve, reject) => {
      this.queue.push({ jobId: this.nextJobId++, group, set, start, scalars, resolve, reject });
      this.pump();
    });
  }

  async destroy(): Promise<void> {
    this.destroyed = true;
    this.failAll(new Error('worker pool destroyed'));
    await Promise.all(this.workers.map((w) => w.terminate()));
    this.workers.length = 0;
    this.idle.length = 0;
  }
}

function sumG1(parts: (AffineG1 | AffineG2)[]): G1Point {
  let acc = G1.ZERO;
  for (const part of parts) {
    if (part) acc = acc.add(G1.fromAffine(part as Exclude<AffineG1, null>));
  }
  return acc;
}

function sumG2(parts: (AffineG1 | AffineG2)[]): G2Point {
  let acc = G2.ZERO;
  for (const part of parts) {
    if (part) acc = acc.add(G2.fromAffine(part as Exclude<AffineG2, null>));
  }
  return acc;
}

/**
 * Spawn a worker pool bound to this proving key. Call destroy() when done;
 * idle workers are unref'd, so they never keep the process alive.
 */
export function createGroth16WorkerProver(
  provingKey: Groth16ProvingKey,
  options: Groth16WorkerProverOptions = {},
): Groth16WorkerProver {
  const threads = options.threads ?? Math.max(2, Math.min(availableParallelism() - 1, 8));
  if (!Number.isSafeInteger(threads) || threads < 2) {
    throw new Error(`threads must be >= 2 (got ${threads}); use proveGroth16 for single-threaded proving`);
  }

  const pool = new MsmPool(
    {
      aG1: toAffineG1(provingKey.aG1),
      bG1: toAffineG1(provingKey.bG1),
      kG1: toAffineG1(provingKey.kG1),
      hG1: toAffineG1(provingKey.hG1),
    },
    { bG2: toAffineG2(provingKey.bG2) },
    threads,
  );

  function splitJobs(group: 'g1' | 'g2', set: string, scalars: readonly bigint[], chunks: number): Promise<AffineG1 | AffineG2>[] {
    if (scalars.length === 0) return [];
    const jobs: Promise<AffineG1 | AffineG2>[] = [];
    const chunkSize = Math.ceil(scalars.length / Math.max(1, chunks));
    for (let start = 0; start < scalars.length; start += chunkSize) {
      jobs.push(pool.run(group, set, start, scalars.slice(start, start + chunkSize)));
    }
    return jobs;
  }

  return {
    provingKey,
    threads,
    async prove(witnessIn, randomness = {}) {
      const scalars = proverScalars(provingKey, witnessIn);
      const { r, s } = resolveRandomness(randomness);

      // G2 point work is ~3x G1, so the B2 MSM gets proportionally more chunks.
      const g1Chunks = Math.max(1, Math.ceil(threads / 2));
      const g2Chunks = threads;
      const [aParts, b1Parts, b2Parts, kParts, hParts] = await Promise.all([
        Promise.all(splitJobs('g1', 'aG1', scalars.witness, g1Chunks)),
        Promise.all(splitJobs('g1', 'bG1', scalars.witness, g1Chunks)),
        Promise.all(splitJobs('g2', 'bG2', scalars.witness, g2Chunks)),
        Promise.all(splitJobs('g1', 'kG1', scalars.privateWitness, g1Chunks)),
        Promise.all(splitJobs('g1', 'hG1', scalars.h, g1Chunks)),
      ]);

      return assembleGroth16Proof(provingKey, scalars, r, s, {
        aW: sumG1(aParts),
        b1W: sumG1(b1Parts),
        b2W: sumG2(b2Parts),
        kW: sumG1(kParts),
        hW: sumG1(hParts),
      });
    },
    destroy: () => pool.destroy(),
  };
}
