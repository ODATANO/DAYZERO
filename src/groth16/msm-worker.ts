/**
 * Worker-thread side of the parallel MSM prover: receives the CRS point
 * arrays ONCE as affine coordinates (BigInts survive structured clone;
 * fromAffine skips the expensive subgroup checks that decompression would
 * pay — the data comes from the trusted parent process), then answers
 * partial-MSM jobs over index ranges.
 */
import { parentPort } from 'node:worker_threads';
import { bls12_381 } from '@noble/curves/bls12-381';

const G1 = bls12_381.G1.ProjectivePoint;
const G2 = bls12_381.G2.ProjectivePoint;

export type AffineG1 = { x: bigint; y: bigint } | null;
export type AffineG2 = { x: { c0: bigint; c1: bigint }; y: { c0: bigint; c1: bigint } } | null;

export interface InitMessage {
  type: 'init';
  g1Sets: Record<string, AffineG1[]>;
  g2Sets: Record<string, AffineG2[]>;
}

export interface MsmJobMessage {
  type: 'msm';
  jobId: number;
  group: 'g1' | 'g2';
  set: string;
  /** Points[start + i] pairs with scalars[i]. */
  start: number;
  scalars: bigint[];
}

export interface MsmResultMessage {
  type: 'result';
  jobId: number;
  group: 'g1' | 'g2';
  affine: AffineG1 | AffineG2;
}

if (parentPort) {
  const port = parentPort;
  const g1Sets = new Map<string, (InstanceType<typeof G1> | null)[]>();
  const g2Sets = new Map<string, (InstanceType<typeof G2> | null)[]>();

  port.on('message', (msg: InitMessage | MsmJobMessage) => {
    if (msg.type === 'init') {
      for (const [name, arr] of Object.entries(msg.g1Sets)) {
        g1Sets.set(name, arr.map((a) => (a ? G1.fromAffine(a) : null)));
      }
      for (const [name, arr] of Object.entries(msg.g2Sets)) {
        g2Sets.set(name, arr.map((a) => (a ? G2.fromAffine(a) : null)));
      }
      port.postMessage({ type: 'ready' });
      return;
    }

    const { jobId, group, set, start, scalars } = msg;
    if (group === 'g1') {
      const points = g1Sets.get(set);
      if (!points) throw new Error(`unknown G1 point set: ${set}`);
      const ps: InstanceType<typeof G1>[] = [];
      const ss: bigint[] = [];
      for (let i = 0; i < scalars.length; i++) {
        const p = points[start + i];
        if (p && scalars[i] !== 0n) {
          ps.push(p);
          ss.push(scalars[i]);
        }
      }
      const result = ps.length > 0 ? G1.msm(ps, ss) : G1.ZERO;
      const affine: AffineG1 = result.equals(G1.ZERO) ? null : result.toAffine();
      port.postMessage({ type: 'result', jobId, group, affine } satisfies MsmResultMessage);
    } else {
      const points = g2Sets.get(set);
      if (!points) throw new Error(`unknown G2 point set: ${set}`);
      const ps: InstanceType<typeof G2>[] = [];
      const ss: bigint[] = [];
      for (let i = 0; i < scalars.length; i++) {
        const p = points[start + i];
        if (p && scalars[i] !== 0n) {
          ps.push(p);
          ss.push(scalars[i]);
        }
      }
      const result = ps.length > 0 ? G2.msm(ps, ss) : G2.ZERO;
      const affine: AffineG2 = result.equals(G2.ZERO) ? null : result.toAffine();
      port.postMessage({ type: 'result', jobId, group, affine } satisfies MsmResultMessage);
    }
  });
}
