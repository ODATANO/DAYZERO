//// DAYPASS predicate-attestation policy logic
////
////  1. exactly one token (quantity 1) minted under this policy,
////  2. an output carries that token together with an inline datum holding
////     the public inputs [poseidonRoot, fieldKey, threshold, isCompliant],
////  3. the token name is blake2b-224 over the serialised datum, so the
////     minted asset commits to exactly these public inputs,
////  4. isCompliant == 1,
////  5. the Groth16 proof from the redeemer verifies against the datum.

use aiken/cbor
use aiken/collection/dict
use aiken/collection/list
use aiken/crypto.{blake2b_224}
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

/// The only token name this policy mints: blake2b-224 over the CBOR
/// serialisation of the public-input list. Anyone can recompute it from the
/// datum (DAYZERO exports the same derivation as daypassPredicateAssetName).
pub fn predicate_token_name(public_inputs: List<Int>) -> ByteArray {
  let as_data: Data = public_inputs
  blake2b_224(cbor.serialise(as_data))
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
  expect [Pair(minted_name, 1)] =
    self.mint
      |> assets.tokens(policy_id)
      |> dict.to_pairs

  // Public inputs from the inline datum of the output CARRYING the minted
  // token: [poseidonRoot, fieldKey, threshold, isCompliant].
  expect Some(token_output) =
    list.find(
      self.outputs,
      fn(output) { assets.quantity_of(output.value, policy_id, minted_name) == 1 },
    )
  expect InlineDatum(datum_data) = token_output.datum
  expect public_inputs: List<Int> = datum_data
  expect [_, _, _, is_compliant] = public_inputs

  minted_name == predicate_token_name(public_inputs) && is_compliant == 1 && groth16.verify(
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
