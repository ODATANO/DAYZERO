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

/** Compress a G1 point to its 48-byte ZCash encoding. */
export function g1Compress(point: G1Point): Uint8Array {
  return point.toRawBytes(true);
}

/** Compress a G2 point to its 96-byte ZCash encoding. */
export function g2Compress(point: G2Point): Uint8Array {
  return point.toRawBytes(true);
}
