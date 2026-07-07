//// DAYPASS predicate-attestation policy logic
////
////  1. exactly one token (quantity 1) minted under this policy,
////  2. the first output's inline datum carries the public inputs
////     [poseidonRoot, fieldKey, threshold, isCompliant],
////  3. isCompliant == 1,
////  4. the Groth16 proof from the redeemer verifies against the datum.

use aiken/collection/dict
use cardano/assets.{PolicyId}
use cardano/transaction.{InlineDatum, Transaction}
use daypass/groth16

/// Redeemer: compressed Groth16 proof, encoded as constr 0
/// [piA bytes, piB bytes, piC bytes] — the layout the DAYZERO prover emits.
pub type Groth16Proof {
  pi_a: ByteArray,
  pi_b: ByteArray,
  pi_c: ByteArray,
}

pub fn passes(
  vk_alpha: ByteArray,
  vk_beta: ByteArray,
  vk_gamma: ByteArray,
  vk_delta: ByteArray,
  vk_ic: List<ByteArray>,
  redeemer: Groth16Proof,
  policy_id: PolicyId,
  self: Transaction,
) -> Bool {
  // Exactly 1 token minted under this policy.
  expect [Pair(_, 1)] =
    self.mint
      |> assets.tokens(policy_id)
      |> dict.to_pairs

  // Public inputs from the first output's inline datum:
  // [poseidonRoot, fieldKey, threshold, isCompliant]
  expect [first_output, ..] = self.outputs
  expect InlineDatum(datum_data) = first_output.datum
  expect public_inputs: List<Int> = datum_data
  expect [_, _, _, is_compliant] = public_inputs

  is_compliant == 1 && groth16.verify(
    public_inputs,
    redeemer.pi_a,
    redeemer.pi_b,
    redeemer.pi_c,
    vk_alpha,
    vk_beta,
    vk_gamma,
    vk_delta,
    vk_ic,
  )
}
