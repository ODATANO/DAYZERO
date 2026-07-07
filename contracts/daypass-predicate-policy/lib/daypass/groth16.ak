//// On-chain Groth16 verification for BLS12-381:
////
////   e(A, B) == e(alpha, beta) * e(vk_x, gamma) * e(C, delta)
////   with vk_x = IC[0] + sum(publicInput[i] * IC[i + 1])
////
//// checked as final_verify(
////   miller_loop(A, B) * miller_loop(-alpha, beta),
////   miller_loop(vk_x, gamma) * miller_loop(C, delta),
//// ).
////
//// All compressed points must be canonical (compress(uncompress(x)) == x)
//// and non-infinity; public inputs must be canonical Fr scalars.

use aiken/builtin

/// BLS12-381 scalar field order (Fr).
pub const fr_order: Int =
  52435875175126190479447740508185965837690552500527637822603658699938581184513

const g1_compressed_infinity: ByteArray =
  #"c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"

const g2_compressed_infinity: ByteArray =
  #"c000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"

pub fn is_canonical_scalar(x: Int) -> Bool {
  x >= 0 && x < fr_order
}

/// Uncompress a 48-byte canonical, non-infinity G1 point. Fails otherwise.
pub fn uncompress_g1(bs: ByteArray) -> G1Element {
  expect builtin.length_of_bytearray(bs) == 48
  expect bs != g1_compressed_infinity
  let point = builtin.bls12_381_g1_uncompress(bs)
  expect builtin.bls12_381_g1_compress(point) == bs
  point
}

/// Uncompress a 96-byte canonical, non-infinity G2 point. Fails otherwise.
pub fn uncompress_g2(bs: ByteArray) -> G2Element {
  expect builtin.length_of_bytearray(bs) == 96
  expect bs != g2_compressed_infinity
  let point = builtin.bls12_381_g2_uncompress(bs)
  expect builtin.bls12_381_g2_compress(point) == bs
  point
}

fn compute_vk_x(
  acc: G1Element,
  public_inputs: List<Int>,
  ic_rest: List<ByteArray>,
) -> G1Element {
  when public_inputs is {
    [] -> {
      expect [] = ic_rest
      acc
    }
    [x, ..xs] -> {
      expect is_canonical_scalar(x)
      expect [ic, ..ics] = ic_rest
      let scaled = builtin.bls12_381_g1_scalar_mul(x, uncompress_g1(ic))
      compute_vk_x(builtin.bls12_381_g1_add(acc, scaled), xs, ics)
    }
  }
}

/// Verify a Groth16 proof (compressed piA/piB/piC) against a compressed
/// verification key and the public inputs. Fails on malformed points or
/// scalars; returns False only for a well-formed but invalid proof.
pub fn verify(
  public_inputs: List<Int>,
  pi_a: ByteArray,
  pi_b: ByteArray,
  pi_c: ByteArray,
  vk_alpha: ByteArray,
  vk_beta: ByteArray,
  vk_gamma: ByteArray,
  vk_delta: ByteArray,
  vk_ic: List<ByteArray>,
) -> Bool {
  expect [ic0, ..ic_rest] = vk_ic
  let vk_x = compute_vk_x(uncompress_g1(ic0), public_inputs, ic_rest)

  let a = uncompress_g1(pi_a)
  let b = uncompress_g2(pi_b)
  let c = uncompress_g1(pi_c)
  let alpha = uncompress_g1(vk_alpha)
  let beta = uncompress_g2(vk_beta)
  let gamma = uncompress_g2(vk_gamma)
  let delta = uncompress_g2(vk_delta)

  let lhs =
    builtin.bls12_381_mul_miller_loop_result(
      builtin.bls12_381_miller_loop(a, b),
      builtin.bls12_381_miller_loop(builtin.bls12_381_g1_neg(alpha), beta),
    )
  let rhs =
    builtin.bls12_381_mul_miller_loop_result(
      builtin.bls12_381_miller_loop(vk_x, gamma),
      builtin.bls12_381_miller_loop(c, delta),
    )
  builtin.bls12_381_final_verify(lhs, rhs)
}
