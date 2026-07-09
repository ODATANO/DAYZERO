//// GENERATED FILE - do not edit by hand.
//// Real Groth16 dev proofs produced by DAYZERO's TypeScript prover
//// (deterministic insecure dev setup). Regenerate with
//// `node --import tsx scripts/gen-aiken-test-vectors.mjs`.

use cardano/address
use cardano/assets
use cardano/transaction.{InlineDatum, NoDatum, Output, Transaction, placeholder}
use daypass/groth16
use daypass/predicate.{Groth16Proof}

const lte_vk_alpha: ByteArray = #"820ad0f24a42c82129fef2a137f7b7c230c2aaffb78ffd82f6cbdcd2bfbf3560435a35c62d3ff66ad696b78f8c6c6c68"

const lte_vk_beta: ByteArray = #"a42b8857648ae42e518ae6392dabaefc10fcf3c8f01c70c7e972f62796f75ff78d8f7c8ae4f85331fa80e8bd5a9cb44b12380e4ee425652a69fb5b99d12241fe1e4eee537442e41083b7e05785b21a4485af1969cd5128edbbd3eb898a981aca"

const lte_vk_gamma: ByteArray = #"a18a346b45b8edde8a7a5be628a2c2fffc16203d76174a993d7a42f2a20fbaf3b332cddbdf62fe480539f883fe29b19400fd77b2fdc2a45375095c661756c0b680ec0c871687779901392bea32512dce9e72b3442b51b25c1a04bd38fdb102c8"

const lte_vk_delta: ByteArray = #"814de98d65fdd154220d118fe51fb7d47df80d4f2453c6481bb101597615e6313dfee0f86e8f5c361aa2a516919968f31081711ea615f0944e9755dd3f9a69c4cf097e3da49a9cc5bcb040a44425946de15fddb61b6c90352599122050f23318"

const lte_vk_ic: List<ByteArray> =
  [#"a5f33dcb83723496c3004e78e73ac61dd75df7afa85b97fd74f60064d1ca6d4f51211b7c09eeffe08dfbb7c4495e6721",
   #"8fad5a4ad8f95a4a955bb1e84b0c8f24afef12a4fa84dc4b8933f596a786f6384f0a821388c62196ec927ae2b16899bc",
   #"b63240c0b86700944dec3de9393b5d319ba6e9ab90d4d8ae0bef792e14ae9b86855facf2a0744cc18e4d067182ba94f7",
   #"829e160d7f3102d3838395140a8aaa93779048cb2702abf499967356d3720f7beb75ba4c3c032732ebcd7f07638aa6a9",
   #"8f09707c47f3d1a68183d14ded99ced1497d6f6c8c1dab97e19983d40bd8e5166137672cd3416cd44c0303717e330c51"]

const lte_pi_a: ByteArray = #"aa0352d27fed1d212f6b5091f3bf3859093709613fc79edc08263b4db8cb8425f8493d7f0991f7c1ec982a62a518a5ab"

const lte_pi_b: ByteArray = #"9230dd35c4e04933a206efc5f48754c721e488b465c99939ce6d7dd0b7ca98c3573e2f7f87d9cedf6fea0bc053d71e470bcf29aca071d43b3d12d68d6aed062bec9f213991b937cdbcc1fedbfb0c8f4c9bbb5e6038b790af308fc83f94c08b80"

const lte_pi_c: ByteArray = #"ab72ae5fe75f400dabcd74a96b3267282593328fc92b75ba32f67830bb6ff1dbe44c6b95f4ecf36b0825ef5e6c3ed086"

const lte_publics: List<Int> =
  [1403971180967517158443613576265334206899861798443516212148996405243785150477, 265499908511170766233467905104522997957861730021691789160829313863102303266, 4000000, 1]

const gte_vk_alpha: ByteArray = #"820ad0f24a42c82129fef2a137f7b7c230c2aaffb78ffd82f6cbdcd2bfbf3560435a35c62d3ff66ad696b78f8c6c6c68"

const gte_vk_beta: ByteArray = #"a42b8857648ae42e518ae6392dabaefc10fcf3c8f01c70c7e972f62796f75ff78d8f7c8ae4f85331fa80e8bd5a9cb44b12380e4ee425652a69fb5b99d12241fe1e4eee537442e41083b7e05785b21a4485af1969cd5128edbbd3eb898a981aca"

const gte_vk_gamma: ByteArray = #"a18a346b45b8edde8a7a5be628a2c2fffc16203d76174a993d7a42f2a20fbaf3b332cddbdf62fe480539f883fe29b19400fd77b2fdc2a45375095c661756c0b680ec0c871687779901392bea32512dce9e72b3442b51b25c1a04bd38fdb102c8"

const gte_vk_delta: ByteArray = #"814de98d65fdd154220d118fe51fb7d47df80d4f2453c6481bb101597615e6313dfee0f86e8f5c361aa2a516919968f31081711ea615f0944e9755dd3f9a69c4cf097e3da49a9cc5bcb040a44425946de15fddb61b6c90352599122050f23318"

const gte_vk_ic: List<ByteArray> =
  [#"a5f33dcb83723496c3004e78e73ac61dd75df7afa85b97fd74f60064d1ca6d4f51211b7c09eeffe08dfbb7c4495e6721",
   #"8fad5a4ad8f95a4a955bb1e84b0c8f24afef12a4fa84dc4b8933f596a786f6384f0a821388c62196ec927ae2b16899bc",
   #"b63240c0b86700944dec3de9393b5d319ba6e9ab90d4d8ae0bef792e14ae9b86855facf2a0744cc18e4d067182ba94f7",
   #"a7a46d808c5c42afcfa12592ec352f21a475d56369fdf829cd235e86fc9505a3fce358b9c294afca69213eefff815937",
   #"8f09707c47f3d1a68183d14ded99ced1497d6f6c8c1dab97e19983d40bd8e5166137672cd3416cd44c0303717e330c51"]

const gte_pi_a: ByteArray = #"a4c2154d6b4e3b748d066898f9fe4b92055d7d019044aa82c2eff46b29ad667c9ca179ef3e160482e3064f28d91f19cb"

const gte_pi_b: ByteArray = #"9583b4b44eb8f7f992da8532e3ac86b9c1bbe6942471cca2127f5c45faef2651d9731fa2f28788aa37bf95d7d8b2134713bb0c82e5fbfa691f0f7fdd70b4e1847f88052285e91df98625e2d31818d89160eace43868aa83a14cb0e24a6e85721"

const gte_pi_c: ByteArray = #"b7a5a1caea801824ac047b8f4afb952bad8e34a6d8dfe59310b0f7ce1170bf06485cd5316de88b6a30f8c5c22f6e4459"

const gte_publics: List<Int> =
  [1403971180967517158443613576265334206899861798443516212148996405243785150477, 351790449094881565508244050025748349485318711718851498009784846391868026386, 16000, 1]

// A second valid lessOrEqual proof (different witness) for mix-and-match.
const lte_other_pi_a: ByteArray = #"95cab979403c2c50f6b3ed2102aeb5a935c77229276d57acedbd8a6633f441ee00e3491294a9ea7f9f93252012dd5890"

const lte_other_pi_b: ByteArray = #"ae34523eb0c458e6b689072697c51ee938e44c49dcc501e3398f651fa765d558b58816c79967f91169c04b1b6a613e2b006a8cf30705ce593da773ff4630f2397834bf1f442760a70d56279df0902def2b38c98b71df1774be7eb423ffa7eeef"

const lte_other_pi_c: ByteArray = #"ae6f9d18a9038c56f69ecc9009779aa9b57a4e8cddc8f3dfc501bd0e653ade778695696a0e02c1c6421058cb1d55fb63"

const lte_other_publics: List<Int> =
  [11308596111430733814997847567680515205097688023859743983086020542073163153260, 265499908511170766233467905104522997957861730021691789160829313863102303266, 4000000, 1]

// A valid proof whose isCompliant public input is 0.
const lte_noncompliant_pi_a: ByteArray = #"886b433d991c8cd038690dc5bf814c91b95e52121c82b11fd74930a84c4247edf92b3e60193009cb693ebfbf7414042e"

const lte_noncompliant_pi_b: ByteArray = #"b6c7b8b1f1236d54b75261165858436f79abebe72fe892dabe3712a639b40d799b7b66e8ff91acc43c74f3f6d6f0d4e4048e4d806fe73124ea485215fb46e3d4ce041e31a9450107c6604f2ba744e9b8dca5f69a21b35f414568a013c4ef1e89"

const lte_noncompliant_pi_c: ByteArray = #"82f5b28dd684a850199db5b0cfe5c5e6dac84e6d61820b7a94beae70eb24452ff142317f5b954034a123bffa8a08288c"

const lte_noncompliant_publics: List<Int> =
  [20866879614701319936530182350593701854666674299262751979511450405084438161424, 265499908511170766233467905104522997957861730021691789160829313863102303266, 4000000, 0]

test lte_dev_proof_verifies() {
  groth16.verify(
    lte_publics,
    lte_pi_a,
    lte_pi_b,
    lte_pi_c,
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )
}

test gte_dev_proof_verifies() {
  groth16.verify(
    gte_publics,
    gte_pi_a,
    gte_pi_b,
    gte_pi_c,
    gte_vk_alpha,
    gte_vk_beta,
    gte_vk_gamma,
    gte_vk_delta,
    gte_vk_ic,
  )
}

test tampered_public_input_rejected() {
  expect [root, field_key, threshold, is_compliant] = lte_publics
  !groth16.verify(
    [root, field_key, threshold + 1, is_compliant],
    lte_pi_a,
    lte_pi_b,
    lte_pi_c,
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )
}

test mixed_proof_parts_rejected() {
  !groth16.verify(
    lte_publics,
    lte_pi_a,
    lte_pi_b,
    lte_other_pi_c,
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )
}

test non_canonical_scalar_rejected() fail {
  expect [root, field_key, threshold, is_compliant] = lte_publics
  groth16.verify(
    [root + groth16.fr_order, field_key, threshold, is_compliant],
    lte_pi_a,
    lte_pi_b,
    lte_pi_c,
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )
}

const test_policy_id: ByteArray =
  #"00000000000000000000000000000000000000000000000000000000"

const test_address_vkh: ByteArray =
  #"11111111111111111111111111111111111111111111111111111111"

// Differential lock: the Aiken token-name derivation must equal DAYZERO's
// daypassPredicateAssetName for the same public inputs (computed at
// generation time by the TypeScript implementation).
test predicate_token_name_matches_dayzero() {
  predicate.predicate_token_name(lte_publics) == #"e59ff7a0c864f2873323645886b433f707233954b0520a9f5708d358" && predicate.predicate_token_name(
    gte_publics,
  ) == #"34879702c67a40cb8c778d142d70122847aef2f10b544ae5b663a80b"
}

fn predicate_output(datum_publics: List<Int>, name: ByteArray, quantity: Int) -> Output {
  let datum_data: Data = datum_publics
  Output {
    address: address.from_verification_key(test_address_vkh),
    value: assets.from_lovelace(2_000_000)
      |> assets.add(test_policy_id, name, quantity),
    datum: InlineDatum(datum_data),
    reference_script: None,
  }
}

fn mint_tx(datum_publics: List<Int>, quantity: Int) -> Transaction {
  let name = predicate.predicate_token_name(datum_publics)
  Transaction {
    ..placeholder,
    mint: assets.from_asset(test_policy_id, name, quantity),
    outputs: [predicate_output(datum_publics, name, quantity)],
  }
}

fn lte_redeemer() -> Groth16Proof {
  Groth16Proof { pi_a: lte_pi_a, pi_b: lte_pi_b, pi_c: lte_pi_c }
}

test policy_passes_on_valid_compliant_mint() {
  predicate.passes(
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
    lte_redeemer(),
    test_policy_id,
    mint_tx(lte_publics, 1),
  )
}

test policy_rejects_noncompliant_proof() {
  // The proof is valid, but its isCompliant public input is 0.
  !predicate.passes(
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
    Groth16Proof {
      pi_a: lte_noncompliant_pi_a,
      pi_b: lte_noncompliant_pi_b,
      pi_c: lte_noncompliant_pi_c,
    },
    test_policy_id,
    mint_tx(lte_noncompliant_publics, 1),
  )
}

test policy_rejects_double_mint() fail {
  predicate.passes(
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
    lte_redeemer(),
    test_policy_id,
    mint_tx(lte_publics, 2),
  )
}

test policy_rejects_token_without_datum() fail {
  // The minted token sits in an output that carries no inline datum.
  let name = predicate.predicate_token_name(lte_publics)
  let tx =
    Transaction {
      ..placeholder,
      mint: assets.from_asset(test_policy_id, name, 1),
      outputs: [
        Output {
          address: address.from_verification_key(test_address_vkh),
          value: assets.from_lovelace(2_000_000)
            |> assets.add(test_policy_id, name, 1),
          datum: NoDatum,
          reference_script: None,
        },
      ],
    }
  predicate.passes(
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
    lte_redeemer(),
    test_policy_id,
    tx,
  )
}

test policy_rejects_token_missing_from_outputs() fail {
  // Valid datum output, but no output carries the minted token.
  let datum_data: Data = lte_publics
  let tx =
    Transaction {
      ..placeholder,
      mint:
        assets.from_asset(
          test_policy_id,
          predicate.predicate_token_name(lte_publics),
          1,
        ),
      outputs: [
        Output {
          address: address.from_verification_key(test_address_vkh),
          value: assets.from_lovelace(2_000_000),
          datum: InlineDatum(datum_data),
          reference_script: None,
        },
      ],
    }
  predicate.passes(
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
    lte_redeemer(),
    test_policy_id,
    tx,
  )
}

test policy_rejects_datum_on_other_output() fail {
  // The datum lives on a different output than the minted token; the
  // policy reads the token's own output and finds no datum there.
  let name = predicate.predicate_token_name(lte_publics)
  let datum_data: Data = lte_publics
  let tx =
    Transaction {
      ..placeholder,
      mint: assets.from_asset(test_policy_id, name, 1),
      outputs: [
        Output {
          address: address.from_verification_key(test_address_vkh),
          value: assets.from_lovelace(2_000_000),
          datum: InlineDatum(datum_data),
          reference_script: None,
        },
        Output {
          address: address.from_verification_key(test_address_vkh),
          value: assets.from_lovelace(2_000_000)
            |> assets.add(test_policy_id, name, 1),
          datum: NoDatum,
          reference_script: None,
        },
      ],
    }
  predicate.passes(
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
    lte_redeemer(),
    test_policy_id,
    tx,
  )
}

test policy_rejects_wrong_token_name() {
  // Valid proof and datum, but the minted name does not commit to the
  // public inputs.
  let datum_data: Data = lte_publics
  let tx =
    Transaction {
      ..placeholder,
      mint: assets.from_asset(test_policy_id, "DAYPASS-PRED", 1),
      outputs: [
        Output {
          address: address.from_verification_key(test_address_vkh),
          value: assets.from_lovelace(2_000_000)
            |> assets.add(test_policy_id, "DAYPASS-PRED", 1),
          datum: InlineDatum(datum_data),
          reference_script: None,
        },
      ],
    }
  !predicate.passes(
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
    lte_redeemer(),
    test_policy_id,
    tx,
  )
}

test policy_rejects_five_element_datum() fail {
  // A 5-element public-input list must not pass the exact-shape expect,
  // even with a name that commits to it.
  expect [root, field_key, threshold, is_compliant] = lte_publics
  let padded = [root, field_key, threshold, is_compliant, 0]
  let name = predicate.predicate_token_name(padded)
  let tx =
    Transaction {
      ..placeholder,
      mint: assets.from_asset(test_policy_id, name, 1),
      outputs: [predicate_output(padded, name, 1)],
    }
  predicate.passes(
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
    lte_redeemer(),
    test_policy_id,
    tx,
  )
}

test policy_rejects_datum_proof_mismatch() {
  // Datum from one passport, proof from another: pairing check fails.
  !predicate.passes(
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
    lte_redeemer(),
    test_policy_id,
    mint_tx(lte_other_publics, 1),
  )
}

// Fuzz suite: seeded tamperings of the valid lte proof. Every vector was
// checked against the TypeScript verifier at generation time (none may
// verify); plain tests assert the on-chain verifier returns False, `fail`
// tests assert it traps on malformed input.

test fuzz_bitflip_pi_a_0() fail {
  groth16.verify(
    [1403971180967517158443613576265334206899861798443516212148996405243785150477, 265499908511170766233467905104522997957861730021691789160829313863102303266, 4000000, 1],
    #"aa0352d27fed1d212f6b5091f3bf3859093709613fc79edc08263b4db8cb8425f8493d7f0990f7c1ec982a62a518a5ab",
    #"9230dd35c4e04933a206efc5f48754c721e488b465c99939ce6d7dd0b7ca98c3573e2f7f87d9cedf6fea0bc053d71e470bcf29aca071d43b3d12d68d6aed062bec9f213991b937cdbcc1fedbfb0c8f4c9bbb5e6038b790af308fc83f94c08b80",
    #"ab72ae5fe75f400dabcd74a96b3267282593328fc92b75ba32f67830bb6ff1dbe44c6b95f4ecf36b0825ef5e6c3ed086",
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )
}

test fuzz_bitflip_pi_a_1() fail {
  groth16.verify(
    [1403971180967517158443613576265334206899861798443516212148996405243785150477, 265499908511170766233467905104522997957861730021691789160829313863102303266, 4000000, 1],
    #"aa0352d27fed1c212f6b5091f3bf3859093709613fc79edc08263b4db8cb8425f8493d7f0991f7c1ec982a62a518a5ab",
    #"9230dd35c4e04933a206efc5f48754c721e488b465c99939ce6d7dd0b7ca98c3573e2f7f87d9cedf6fea0bc053d71e470bcf29aca071d43b3d12d68d6aed062bec9f213991b937cdbcc1fedbfb0c8f4c9bbb5e6038b790af308fc83f94c08b80",
    #"ab72ae5fe75f400dabcd74a96b3267282593328fc92b75ba32f67830bb6ff1dbe44c6b95f4ecf36b0825ef5e6c3ed086",
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )
}

test fuzz_bitflip_pi_a_2() fail {
  groth16.verify(
    [1403971180967517158443613576265334206899861798443516212148996405243785150477, 265499908511170766233467905104522997957861730021691789160829313863102303266, 4000000, 1],
    #"aa0352d27fed1d212f6b5091f3bf3859093709613fc79edc08263b4d98cb8425f8493d7f0991f7c1ec982a62a518a5ab",
    #"9230dd35c4e04933a206efc5f48754c721e488b465c99939ce6d7dd0b7ca98c3573e2f7f87d9cedf6fea0bc053d71e470bcf29aca071d43b3d12d68d6aed062bec9f213991b937cdbcc1fedbfb0c8f4c9bbb5e6038b790af308fc83f94c08b80",
    #"ab72ae5fe75f400dabcd74a96b3267282593328fc92b75ba32f67830bb6ff1dbe44c6b95f4ecf36b0825ef5e6c3ed086",
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )
}

test fuzz_bitflip_pi_b_0() fail {
  groth16.verify(
    [1403971180967517158443613576265334206899861798443516212148996405243785150477, 265499908511170766233467905104522997957861730021691789160829313863102303266, 4000000, 1],
    #"aa0352d27fed1d212f6b5091f3bf3859093709613fc79edc08263b4db8cb8425f8493d7f0991f7c1ec982a62a518a5ab",
    #"9230dd35c4e04933a206efc5f48754c721e488b465c99939ce6d7dd0b7ca98c3573e2f7f87d9cedf6bea0bc053d71e470bcf29aca071d43b3d12d68d6aed062bec9f213991b937cdbcc1fedbfb0c8f4c9bbb5e6038b790af308fc83f94c08b80",
    #"ab72ae5fe75f400dabcd74a96b3267282593328fc92b75ba32f67830bb6ff1dbe44c6b95f4ecf36b0825ef5e6c3ed086",
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )
}

test fuzz_bitflip_pi_b_1() fail {
  groth16.verify(
    [1403971180967517158443613576265334206899861798443516212148996405243785150477, 265499908511170766233467905104522997957861730021691789160829313863102303266, 4000000, 1],
    #"aa0352d27fed1d212f6b5091f3bf3859093709613fc79edc08263b4db8cb8425f8493d7f0991f7c1ec982a62a518a5ab",
    #"9230dd35c4e04933a20eefc5f48754c721e488b465c99939ce6d7dd0b7ca98c3573e2f7f87d9cedf6fea0bc053d71e470bcf29aca071d43b3d12d68d6aed062bec9f213991b937cdbcc1fedbfb0c8f4c9bbb5e6038b790af308fc83f94c08b80",
    #"ab72ae5fe75f400dabcd74a96b3267282593328fc92b75ba32f67830bb6ff1dbe44c6b95f4ecf36b0825ef5e6c3ed086",
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )
}

test fuzz_bitflip_pi_b_2() fail {
  groth16.verify(
    [1403971180967517158443613576265334206899861798443516212148996405243785150477, 265499908511170766233467905104522997957861730021691789160829313863102303266, 4000000, 1],
    #"aa0352d27fed1d212f6b5091f3bf3859093709613fc79edc08263b4db8cb8425f8493d7f0991f7c1ec982a62a518a5ab",
    #"9230dd35c4e04933a206efc5f48754c721e408b465c99939ce6d7dd0b7ca98c3573e2f7f87d9cedf6fea0bc053d71e470bcf29aca071d43b3d12d68d6aed062bec9f213991b937cdbcc1fedbfb0c8f4c9bbb5e6038b790af308fc83f94c08b80",
    #"ab72ae5fe75f400dabcd74a96b3267282593328fc92b75ba32f67830bb6ff1dbe44c6b95f4ecf36b0825ef5e6c3ed086",
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )
}

test fuzz_bitflip_pi_c_0() fail {
  groth16.verify(
    [1403971180967517158443613576265334206899861798443516212148996405243785150477, 265499908511170766233467905104522997957861730021691789160829313863102303266, 4000000, 1],
    #"aa0352d27fed1d212f6b5091f3bf3859093709613fc79edc08263b4db8cb8425f8493d7f0991f7c1ec982a62a518a5ab",
    #"9230dd35c4e04933a206efc5f48754c721e488b465c99939ce6d7dd0b7ca98c3573e2f7f87d9cedf6fea0bc053d71e470bcf29aca071d43b3d12d68d6aed062bec9f213991b937cdbcc1fedbfb0c8f4c9bbb5e6038b790af308fc83f94c08b80",
    #"ab72ae5fe75f400dabcd74896b3267282593328fc92b75ba32f67830bb6ff1dbe44c6b95f4ecf36b0825ef5e6c3ed086",
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )
}

test fuzz_bitflip_pi_c_1() fail {
  groth16.verify(
    [1403971180967517158443613576265334206899861798443516212148996405243785150477, 265499908511170766233467905104522997957861730021691789160829313863102303266, 4000000, 1],
    #"aa0352d27fed1d212f6b5091f3bf3859093709613fc79edc08263b4db8cb8425f8493d7f0991f7c1ec982a62a518a5ab",
    #"9230dd35c4e04933a206efc5f48754c721e488b465c99939ce6d7dd0b7ca98c3573e2f7f87d9cedf6fea0bc053d71e470bcf29aca071d43b3d12d68d6aed062bec9f213991b937cdbcc1fedbfb0c8f4c9bbb5e6038b790af308fc83f94c08b80",
    #"ab72ae5fe75f400dabcd74a96b3267282593328fc92b75ba32f67830bb6ff1dbe44c6b95f4ecf36b0825ef5e6cbed086",
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )
}

test fuzz_bitflip_pi_c_2() fail {
  groth16.verify(
    [1403971180967517158443613576265334206899861798443516212148996405243785150477, 265499908511170766233467905104522997957861730021691789160829313863102303266, 4000000, 1],
    #"aa0352d27fed1d212f6b5091f3bf3859093709613fc79edc08263b4db8cb8425f8493d7f0991f7c1ec982a62a518a5ab",
    #"9230dd35c4e04933a206efc5f48754c721e488b465c99939ce6d7dd0b7ca98c3573e2f7f87d9cedf6fea0bc053d71e470bcf29aca071d43b3d12d68d6aed062bec9f213991b937cdbcc1fedbfb0c8f4c9bbb5e6038b790af308fc83f94c08b80",
    #"ab72ae5fe75f400dabcd74a96b3267286593328fc92b75ba32f67830bb6ff1dbe44c6b95f4ecf36b0825ef5e6c3ed086",
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )
}

test fuzz_swap_pi_a_pi_c() {
  !groth16.verify(
    [1403971180967517158443613576265334206899861798443516212148996405243785150477, 265499908511170766233467905104522997957861730021691789160829313863102303266, 4000000, 1],
    #"ab72ae5fe75f400dabcd74a96b3267282593328fc92b75ba32f67830bb6ff1dbe44c6b95f4ecf36b0825ef5e6c3ed086",
    #"9230dd35c4e04933a206efc5f48754c721e488b465c99939ce6d7dd0b7ca98c3573e2f7f87d9cedf6fea0bc053d71e470bcf29aca071d43b3d12d68d6aed062bec9f213991b937cdbcc1fedbfb0c8f4c9bbb5e6038b790af308fc83f94c08b80",
    #"aa0352d27fed1d212f6b5091f3bf3859093709613fc79edc08263b4db8cb8425f8493d7f0991f7c1ec982a62a518a5ab",
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )
}

test fuzz_pi_a_is_vk_alpha() {
  !groth16.verify(
    [1403971180967517158443613576265334206899861798443516212148996405243785150477, 265499908511170766233467905104522997957861730021691789160829313863102303266, 4000000, 1],
    #"820ad0f24a42c82129fef2a137f7b7c230c2aaffb78ffd82f6cbdcd2bfbf3560435a35c62d3ff66ad696b78f8c6c6c68",
    #"9230dd35c4e04933a206efc5f48754c721e488b465c99939ce6d7dd0b7ca98c3573e2f7f87d9cedf6fea0bc053d71e470bcf29aca071d43b3d12d68d6aed062bec9f213991b937cdbcc1fedbfb0c8f4c9bbb5e6038b790af308fc83f94c08b80",
    #"ab72ae5fe75f400dabcd74a96b3267282593328fc92b75ba32f67830bb6ff1dbe44c6b95f4ecf36b0825ef5e6c3ed086",
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )
}

test fuzz_pi_a_random_point() {
  !groth16.verify(
    [1403971180967517158443613576265334206899861798443516212148996405243785150477, 265499908511170766233467905104522997957861730021691789160829313863102303266, 4000000, 1],
    #"b628d6c46145f5d20292d60b269d6425048c9ad1f5d2257412c889ab15aeade0430678eaa75987526578652b6b97e4cc",
    #"9230dd35c4e04933a206efc5f48754c721e488b465c99939ce6d7dd0b7ca98c3573e2f7f87d9cedf6fea0bc053d71e470bcf29aca071d43b3d12d68d6aed062bec9f213991b937cdbcc1fedbfb0c8f4c9bbb5e6038b790af308fc83f94c08b80",
    #"ab72ae5fe75f400dabcd74a96b3267282593328fc92b75ba32f67830bb6ff1dbe44c6b95f4ecf36b0825ef5e6c3ed086",
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )
}

test fuzz_pi_b_random_point() {
  !groth16.verify(
    [1403971180967517158443613576265334206899861798443516212148996405243785150477, 265499908511170766233467905104522997957861730021691789160829313863102303266, 4000000, 1],
    #"aa0352d27fed1d212f6b5091f3bf3859093709613fc79edc08263b4db8cb8425f8493d7f0991f7c1ec982a62a518a5ab",
    #"840220e7ec6f73a3cbfe14200fe4e6f3032194115ebb1c610da4c5d2727139bdaf7d0bd694148e71c0b62920df0127f607791b2ebd55a13ce653a1a890aaeec523c5e273ede7277fe32934119e04b22c703c80bd07334e2785326538b9d79b8e",
    #"ab72ae5fe75f400dabcd74a96b3267282593328fc92b75ba32f67830bb6ff1dbe44c6b95f4ecf36b0825ef5e6c3ed086",
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )
}

test fuzz_publics_root_plus_1() {
  !groth16.verify(
    [1403971180967517158443613576265334206899861798443516212148996405243785150478, 265499908511170766233467905104522997957861730021691789160829313863102303266, 4000000, 1],
    #"aa0352d27fed1d212f6b5091f3bf3859093709613fc79edc08263b4db8cb8425f8493d7f0991f7c1ec982a62a518a5ab",
    #"9230dd35c4e04933a206efc5f48754c721e488b465c99939ce6d7dd0b7ca98c3573e2f7f87d9cedf6fea0bc053d71e470bcf29aca071d43b3d12d68d6aed062bec9f213991b937cdbcc1fedbfb0c8f4c9bbb5e6038b790af308fc83f94c08b80",
    #"ab72ae5fe75f400dabcd74a96b3267282593328fc92b75ba32f67830bb6ff1dbe44c6b95f4ecf36b0825ef5e6c3ed086",
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )
}

test fuzz_publics_root_random() {
  !groth16.verify(
    [304690966908313424304371898265219262313, 265499908511170766233467905104522997957861730021691789160829313863102303266, 4000000, 1],
    #"aa0352d27fed1d212f6b5091f3bf3859093709613fc79edc08263b4db8cb8425f8493d7f0991f7c1ec982a62a518a5ab",
    #"9230dd35c4e04933a206efc5f48754c721e488b465c99939ce6d7dd0b7ca98c3573e2f7f87d9cedf6fea0bc053d71e470bcf29aca071d43b3d12d68d6aed062bec9f213991b937cdbcc1fedbfb0c8f4c9bbb5e6038b790af308fc83f94c08b80",
    #"ab72ae5fe75f400dabcd74a96b3267282593328fc92b75ba32f67830bb6ff1dbe44c6b95f4ecf36b0825ef5e6c3ed086",
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )
}

test fuzz_publics_fieldkey_random() {
  !groth16.verify(
    [1403971180967517158443613576265334206899861798443516212148996405243785150477, 306801735382747334568178497469005309860, 4000000, 1],
    #"aa0352d27fed1d212f6b5091f3bf3859093709613fc79edc08263b4db8cb8425f8493d7f0991f7c1ec982a62a518a5ab",
    #"9230dd35c4e04933a206efc5f48754c721e488b465c99939ce6d7dd0b7ca98c3573e2f7f87d9cedf6fea0bc053d71e470bcf29aca071d43b3d12d68d6aed062bec9f213991b937cdbcc1fedbfb0c8f4c9bbb5e6038b790af308fc83f94c08b80",
    #"ab72ae5fe75f400dabcd74a96b3267282593328fc92b75ba32f67830bb6ff1dbe44c6b95f4ecf36b0825ef5e6c3ed086",
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )
}

test fuzz_publics_threshold_random() {
  !groth16.verify(
    [1403971180967517158443613576265334206899861798443516212148996405243785150477, 265499908511170766233467905104522997957861730021691789160829313863102303266, 71135633979252147301406768694696813703, 1],
    #"aa0352d27fed1d212f6b5091f3bf3859093709613fc79edc08263b4db8cb8425f8493d7f0991f7c1ec982a62a518a5ab",
    #"9230dd35c4e04933a206efc5f48754c721e488b465c99939ce6d7dd0b7ca98c3573e2f7f87d9cedf6fea0bc053d71e470bcf29aca071d43b3d12d68d6aed062bec9f213991b937cdbcc1fedbfb0c8f4c9bbb5e6038b790af308fc83f94c08b80",
    #"ab72ae5fe75f400dabcd74a96b3267282593328fc92b75ba32f67830bb6ff1dbe44c6b95f4ecf36b0825ef5e6c3ed086",
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )
}

test fuzz_publics_noncompliant_claim() {
  !groth16.verify(
    [1403971180967517158443613576265334206899861798443516212148996405243785150477, 265499908511170766233467905104522997957861730021691789160829313863102303266, 4000000, 0],
    #"aa0352d27fed1d212f6b5091f3bf3859093709613fc79edc08263b4db8cb8425f8493d7f0991f7c1ec982a62a518a5ab",
    #"9230dd35c4e04933a206efc5f48754c721e488b465c99939ce6d7dd0b7ca98c3573e2f7f87d9cedf6fea0bc053d71e470bcf29aca071d43b3d12d68d6aed062bec9f213991b937cdbcc1fedbfb0c8f4c9bbb5e6038b790af308fc83f94c08b80",
    #"ab72ae5fe75f400dabcd74a96b3267282593328fc92b75ba32f67830bb6ff1dbe44c6b95f4ecf36b0825ef5e6c3ed086",
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )
}

test fuzz_publics_root_plus_fr_order() fail {
  groth16.verify(
    [53839846356093707637891354084451300044590414298971154034752655105182366334990, 265499908511170766233467905104522997957861730021691789160829313863102303266, 4000000, 1],
    #"aa0352d27fed1d212f6b5091f3bf3859093709613fc79edc08263b4db8cb8425f8493d7f0991f7c1ec982a62a518a5ab",
    #"9230dd35c4e04933a206efc5f48754c721e488b465c99939ce6d7dd0b7ca98c3573e2f7f87d9cedf6fea0bc053d71e470bcf29aca071d43b3d12d68d6aed062bec9f213991b937cdbcc1fedbfb0c8f4c9bbb5e6038b790af308fc83f94c08b80",
    #"ab72ae5fe75f400dabcd74a96b3267282593328fc92b75ba32f67830bb6ff1dbe44c6b95f4ecf36b0825ef5e6c3ed086",
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )
}

test fuzz_pi_a_truncated() fail {
  groth16.verify(
    [1403971180967517158443613576265334206899861798443516212148996405243785150477, 265499908511170766233467905104522997957861730021691789160829313863102303266, 4000000, 1],
    #"aa0352d27fed1d212f6b5091f3bf3859093709613fc79edc08263b4db8cb8425f8493d7f0991f7c1ec982a62a518a5",
    #"9230dd35c4e04933a206efc5f48754c721e488b465c99939ce6d7dd0b7ca98c3573e2f7f87d9cedf6fea0bc053d71e470bcf29aca071d43b3d12d68d6aed062bec9f213991b937cdbcc1fedbfb0c8f4c9bbb5e6038b790af308fc83f94c08b80",
    #"ab72ae5fe75f400dabcd74a96b3267282593328fc92b75ba32f67830bb6ff1dbe44c6b95f4ecf36b0825ef5e6c3ed086",
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )
}

test fuzz_pi_a_extended() fail {
  groth16.verify(
    [1403971180967517158443613576265334206899861798443516212148996405243785150477, 265499908511170766233467905104522997957861730021691789160829313863102303266, 4000000, 1],
    #"aa0352d27fed1d212f6b5091f3bf3859093709613fc79edc08263b4db8cb8425f8493d7f0991f7c1ec982a62a518a5ab00",
    #"9230dd35c4e04933a206efc5f48754c721e488b465c99939ce6d7dd0b7ca98c3573e2f7f87d9cedf6fea0bc053d71e470bcf29aca071d43b3d12d68d6aed062bec9f213991b937cdbcc1fedbfb0c8f4c9bbb5e6038b790af308fc83f94c08b80",
    #"ab72ae5fe75f400dabcd74a96b3267282593328fc92b75ba32f67830bb6ff1dbe44c6b95f4ecf36b0825ef5e6c3ed086",
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )
}

test fuzz_pi_a_infinity() fail {
  groth16.verify(
    [1403971180967517158443613576265334206899861798443516212148996405243785150477, 265499908511170766233467905104522997957861730021691789160829313863102303266, 4000000, 1],
    #"c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    #"9230dd35c4e04933a206efc5f48754c721e488b465c99939ce6d7dd0b7ca98c3573e2f7f87d9cedf6fea0bc053d71e470bcf29aca071d43b3d12d68d6aed062bec9f213991b937cdbcc1fedbfb0c8f4c9bbb5e6038b790af308fc83f94c08b80",
    #"ab72ae5fe75f400dabcd74a96b3267282593328fc92b75ba32f67830bb6ff1dbe44c6b95f4ecf36b0825ef5e6c3ed086",
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )
}

test fuzz_pi_b_infinity() fail {
  groth16.verify(
    [1403971180967517158443613576265334206899861798443516212148996405243785150477, 265499908511170766233467905104522997957861730021691789160829313863102303266, 4000000, 1],
    #"aa0352d27fed1d212f6b5091f3bf3859093709613fc79edc08263b4db8cb8425f8493d7f0991f7c1ec982a62a518a5ab",
    #"c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    #"ab72ae5fe75f400dabcd74a96b3267282593328fc92b75ba32f67830bb6ff1dbe44c6b95f4ecf36b0825ef5e6c3ed086",
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )
}

test fuzz_cross_op_proof() {
  !groth16.verify(
    [1403971180967517158443613576265334206899861798443516212148996405243785150477, 351790449094881565508244050025748349485318711718851498009784846391868026386, 16000, 1],
    #"a4c2154d6b4e3b748d066898f9fe4b92055d7d019044aa82c2eff46b29ad667c9ca179ef3e160482e3064f28d91f19cb",
    #"9583b4b44eb8f7f992da8532e3ac86b9c1bbe6942471cca2127f5c45faef2651d9731fa2f28788aa37bf95d7d8b2134713bb0c82e5fbfa691f0f7fdd70b4e1847f88052285e91df98625e2d31818d89160eace43868aa83a14cb0e24a6e85721",
    #"b7a5a1caea801824ac047b8f4afb952bad8e34a6d8dfe59310b0f7ce1170bf06485cd5316de88b6a30f8c5c22f6e4459",
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )
}
