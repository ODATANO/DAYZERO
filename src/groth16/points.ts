/**
 * BLS12-381 point helpers on top of @noble/curves: typed aliases and the
 * compressed encodings Cardano's Plutus BLS builtins use (ZCash format,
 * G1 = 48 bytes, G2 = 96 bytes — the same encoding blst emits).
 */
import { bls12_381 } from '@noble/curves/bls12-381';

export type G1Point = InstanceType<typeof bls12_381.G1.ProjectivePoint>;
export type G2Point = InstanceType<typeof bls12_381.G2.ProjectivePoint>;

export const G1 = bls12_381.G1.ProjectivePoint;
export const G2 = bls12_381.G2.ProjectivePoint;

/** BLS12-381 scalar field order (Fr). */
export const FR_ORDER: bigint = bls12_381.fields.Fr.ORDER;

function toBytes(hex: string | Uint8Array): Uint8Array {
  if (hex instanceof Uint8Array) return hex;
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0 || /[^0-9a-fA-F]/.test(clean)) {
    throw new Error(`invalid hex: ${hex}`);
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** Parse a compressed (48-byte) G1 point from hex or bytes. */
export function g1FromCompressed(data: string | Uint8Array): G1Point {
  const bytes = toBytes(data);
  if (bytes.length !== 48) throw new Error(`compressed G1 must be 48 bytes, got ${bytes.length}`);
  return G1.fromHex(bytes);
}

/** Parse a compressed (96-byte) G2 point from hex or bytes. */
export function g2FromCompressed(data: string | Uint8Array): G2Point {
  const bytes = toBytes(data);
  if (bytes.length !== 96) throw new Error(`compressed G2 must be 96 bytes, got ${bytes.length}`);
  return G2.fromHex(bytes);
}

export interface PointDecodeOptions {
  /** Default true. False skips the costly prime-order subgroup check; the on-curve check always runs. */
  checkSubgroup?: boolean;
}

const FP = bls12_381.fields.Fp;
const FP2 = bls12_381.fields.Fp2;
const FP_BYTES = 48;

function bytesToBigInt(bytes: Uint8Array): bigint {
  let out = 0n;
  for (const b of bytes) out = (out << 8n) | BigInt(b);
  return out;
}

/** Read the ZCash flag bits of an uncompressed point; returns null for the point at infinity. */
function uncompressedBody(bytes: Uint8Array, label: string): Uint8Array | null {
  const flags = bytes[0] & 0xe0;
  if (flags & 0x80) throw new Error(`${label}: compressed flag set on an uncompressed point`);
  if (flags & 0x20) throw new Error(`${label}: sort flag set on an uncompressed point`);
  const body = bytes.slice();
  body[0] &= 0x1f;
  if (flags & 0x40) {
    if (body.some((b) => b !== 0)) throw new Error(`${label}: non-zero point at infinity`);
    return null;
  }
  return body;
}

function fpFromBytes(bytes: Uint8Array, label: string): bigint {
  const value = bytesToBigInt(bytes);
  if (value >= FP.ORDER) throw new Error(`${label}: coordinate is not a field element`);
  return value;
}

/** Parse an uncompressed (96-byte) G1 point from hex or bytes, without a square root. */
export function g1FromUncompressed(data: string | Uint8Array, options: PointDecodeOptions = {}): G1Point {
  const bytes = toBytes(data);
  if (bytes.length !== 2 * FP_BYTES) throw new Error(`uncompressed G1 must be 96 bytes, got ${bytes.length}`);
  const body = uncompressedBody(bytes, 'G1');
  if (!body) return G1.ZERO;
  const x = fpFromBytes(body.subarray(0, FP_BYTES), 'G1');
  const y = fpFromBytes(body.subarray(FP_BYTES), 'G1');
  if (!FP.eql(FP.sqr(y), bls12_381.G1.weierstrassEquation(x))) throw new Error('G1: point is not on the curve');
  const point = G1.fromAffine({ x, y });
  if (options.checkSubgroup !== false && !point.isTorsionFree()) throw new Error('G1: point is not in the prime-order subgroup');
  return point;
}

/** Parse an uncompressed (192-byte) G2 point from hex or bytes, without a square root. */
export function g2FromUncompressed(data: string | Uint8Array, options: PointDecodeOptions = {}): G2Point {
  const bytes = toBytes(data);
  if (bytes.length !== 4 * FP_BYTES) throw new Error(`uncompressed G2 must be 192 bytes, got ${bytes.length}`);
  const body = uncompressedBody(bytes, 'G2');
  if (!body) return G2.ZERO;
  // ZCash order per coordinate: imaginary part c1 first, then c0.
  const part = (i: number) => fpFromBytes(body.subarray(i * FP_BYTES, (i + 1) * FP_BYTES), 'G2');
  const x = FP2.fromBigTuple([part(1), part(0)]);
  const y = FP2.fromBigTuple([part(3), part(2)]);
  if (!FP2.eql(FP2.sqr(y), bls12_381.G2.weierstrassEquation(x))) throw new Error('G2: point is not on the curve');
  const point = G2.fromAffine({ x, y });
  if (options.checkSubgroup !== false && !point.isTorsionFree()) throw new Error('G2: point is not in the prime-order subgroup');
  return point;
}

/** Encode a G1 point as 96 uncompressed bytes (ZCash format). */
export function g1Uncompressed(point: G1Point): Uint8Array {
  return point.toRawBytes(false);
}

/** Encode a G2 point as 192 uncompressed bytes (ZCash format). */
export function g2Uncompressed(point: G2Point): Uint8Array {
  return point.toRawBytes(false);
}

/** Compress a G1 point to its 48-byte ZCash encoding. */
export function g1Compress(point: G1Point): Uint8Array {
  return point.toRawBytes(true);
}

/** Compress a G2 point to its 96-byte ZCash encoding. */
export function g2Compress(point: G2Point): Uint8Array {
  return point.toRawBytes(true);
}
