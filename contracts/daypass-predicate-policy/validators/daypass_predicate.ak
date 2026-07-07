use cardano/assets.{PolicyId}
use cardano/transaction.{Transaction}
use daypass/predicate.{Groth16Proof}

/// DAYPASS predicate-attestation minting policy with full on-chain Groth16
/// BLS12-381 verification. Parameterized with the compressed verification
/// key only, so the policyId identifies the exact circuit + trusted setup a
/// predicate token attests against.
validator daypass_predicate(
  vk_alpha: ByteArray,
  vk_beta: ByteArray,
  vk_gamma: ByteArray,
  vk_delta: ByteArray,
  vk_ic: List<ByteArray>,
) {
  mint(redeemer: Groth16Proof, policy_id: PolicyId, self: Transaction) {
    predicate.passes(
      vk_alpha,
      vk_beta,
      vk_gamma,
      vk_delta,
      vk_ic,
      redeemer,
      policy_id,
      self,
    )
  }

  else(_) {
    fail
  }
}
