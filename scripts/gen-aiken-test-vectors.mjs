// Generates contracts/daypass-predicate-policy/lib/daypass/dev_vectors_test.ak
// from REAL DAYZERO dev proofs, so `aiken check` executes the on-chain
// Groth16 verifier (real Plutus BLS builtins) against proofs produced by the
// TypeScript prover. Deterministic: dev setup + prover use fixed toxic waste
// and randomness, and the fuzz vectors use a fixed-seed PRNG.
//
// Besides the happy-path and hand-picked negative tests, this emits a fuzz
// suite: seeded random tamperings of a valid proof (bit flips, point
// substitutions, public-input manipulation, encoding attacks). Every fuzz
// vector is first checked against the TypeScript verifier — the generator
// ABORTS if any tampering still verifies — and then emitted as an Aiken test
// asserting the on-chain verifier rejects it the same way (returns False, or
// traps for malformed input). A divergence between the two implementations
// shows up as a failing aiken test instead of being silently absorbed.
//
// Usage: node --import tsx scripts/gen-aiken-test-vectors.mjs
import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { daypassPredicateAssetName, daypassPredicateDevArtifacts, proveDaypassPredicateDev } from '../src/daypass/predicate';
import { proofFromCompressed, verificationKeyFromCompressed, verifyGroth16 } from '../src/groth16/verify';
import { G1, G2, FR_ORDER, g1Compress, g2Compress, bytesToHex } from '../src/groth16/points';

const outPath = join(
  dirname(fileURLToPath(import.meta.url)),
  '../contracts/daypass-predicate-policy/lib/daypass/dev_vectors_test.ak',
);

// Primary lessOrEqual vector: carbon footprint 3412.75 kg (x1000) <= 4000 kg.
const lte = await proveDaypassPredicateDev({
  values: { carbonFootprintKgCO2: '3412750', recycledContentPct: '18500' },
  sourceField: 'carbonFootprintKgCO2',
  threshold: '4000000',
  op: 'lessOrEqual',
});
if (!lte.isCompliant) throw new Error('lte vector must be compliant');

// greaterOrEqual vector: recycled content 18.5% (x1000) >= 16%.
const gte = await proveDaypassPredicateDev({
  values: { carbonFootprintKgCO2: '3412750', recycledContentPct: '18500' },
  sourceField: 'recycledContentPct',
  threshold: '16000',
  op: 'greaterOrEqual',
});
if (!gte.isCompliant) throw new Error('gte vector must be compliant');

// Second lessOrEqual proof (different witness) for the mix-and-match test.
const lteOther = await proveDaypassPredicateDev({
  values: { carbonFootprintKgCO2: '2999000' },
  sourceField: 'carbonFootprintKgCO2',
  threshold: '4000000',
  op: 'lessOrEqual',
});

// Valid proof for a NON-compliant predicate (isCompliant public = 0): the
// policy must reject it even though the proof itself verifies.
const lteNonCompliant = await proveDaypassPredicateDev({
  values: { carbonFootprintKgCO2: '5000000' },
  sourceField: 'carbonFootprintKgCO2',
  threshold: '4000000',
  op: 'lessOrEqual',
});
if (lteNonCompliant.isCompliant) throw new Error('non-compliant vector must not be compliant');

const lteVk = daypassPredicateDevArtifacts('lessOrEqual').verificationKeyHex;
const gteVk = daypassPredicateDevArtifacts('greaterOrEqual').verificationKeyHex;

// ---------------------------------------------------------------------------
// Fuzz vectors: seeded, deterministic tamperings of the valid lte proof.
// ---------------------------------------------------------------------------

// mulberry32 PRNG — fixed seed keeps the generated file reproducible.
function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const rand = mulberry32(0xda9ba55);
const randInt = (n) => Math.floor(rand() * n);
function randFr() {
  let hex = '';
  for (let i = 0; i < 8; i++) hex += randInt(0x10000).toString(16).padStart(4, '0');
  return BigInt('0x' + hex) % FR_ORDER;
}
function flipBit(hex) {
  const byteIdx = randInt(hex.length / 2);
  const bit = 1 << randInt(8);
  const value = parseInt(hex.slice(byteIdx * 2, byteIdx * 2 + 2), 16) ^ bit;
  return hex.slice(0, byteIdx * 2) + value.toString(16).padStart(2, '0') + hex.slice(byteIdx * 2 + 2);
}

const lteVkParsed = verificationKeyFromCompressed(lteVk);
const basePublics = lte.publicInputs.map(BigInt);
const base = { piA: lte.proofHex.piA, piB: lte.proofHex.piB, piC: lte.proofHex.piC };

/**
 * Fuzz vector: publics + proof hex, plus how the verifier must reject it,
 * decided by the TypeScript verifier: 'false' -> returns False (emitted as a
 * plain `!verify` test), 'throws' -> malformed input (emitted as a `fail`
 * test, matching an on-chain trap). Aborts if the tampering still verifies.
 */
const fuzz = [];
function addFuzz(name, publics, proofHex) {
  let kind;
  try {
    kind = verifyGroth16(lteVkParsed, proofFromCompressed(proofHex), publics) ? 'ACCEPTS' : 'false';
  } catch {
    kind = 'throws';
  }
  if (kind === 'ACCEPTS') {
    throw new Error(`fuzz vector "${name}" unexpectedly verifies — tampering was a no-op or the verifier is broken`);
  }
  fuzz.push({ name, publics, ...proofHex, kind });
}

// Bit flips in each compressed proof point (decode error or wrong point).
for (let i = 0; i < 3; i++) addFuzz(`bitflip_pi_a_${i}`, basePublics, { ...base, piA: flipBit(base.piA) });
for (let i = 0; i < 3; i++) addFuzz(`bitflip_pi_b_${i}`, basePublics, { ...base, piB: flipBit(base.piB) });
for (let i = 0; i < 3; i++) addFuzz(`bitflip_pi_c_${i}`, basePublics, { ...base, piC: flipBit(base.piC) });

// Structurally valid points that do not belong to this proof.
addFuzz('swap_pi_a_pi_c', basePublics, { piA: base.piC, piB: base.piB, piC: base.piA });
addFuzz('pi_a_is_vk_alpha', basePublics, { ...base, piA: lteVk.alpha });
addFuzz('pi_a_random_point', basePublics, { ...base, piA: bytesToHex(g1Compress(G1.BASE.multiply(randFr()))) });
addFuzz('pi_b_random_point', basePublics, { ...base, piB: bytesToHex(g2Compress(G2.BASE.multiply(randFr()))) });

// Public-input manipulation (all canonical Fr, so the pairing must fail).
const [bRoot, bFieldKey, bThreshold, bCompliant] = basePublics;
addFuzz('publics_root_plus_1', [bRoot + 1n, bFieldKey, bThreshold, bCompliant], base);
addFuzz('publics_root_random', [randFr(), bFieldKey, bThreshold, bCompliant], base);
addFuzz('publics_fieldkey_random', [bRoot, randFr(), bThreshold, bCompliant], base);
addFuzz('publics_threshold_random', [bRoot, bFieldKey, randFr(), bCompliant], base);
addFuzz('publics_noncompliant_claim', [bRoot, bFieldKey, bThreshold, 0n], base);

// Non-canonical scalar: same value mod r, different integer.
addFuzz('publics_root_plus_fr_order', [bRoot + FR_ORDER, bFieldKey, bThreshold, bCompliant], base);

// Encoding attacks: wrong lengths and compressed identity points.
addFuzz('pi_a_truncated', basePublics, { ...base, piA: base.piA.slice(0, 94) });
addFuzz('pi_a_extended', basePublics, { ...base, piA: base.piA + '00' });
addFuzz('pi_a_infinity', basePublics, { ...base, piA: 'c0' + '00'.repeat(47) });
addFuzz('pi_b_infinity', basePublics, { ...base, piB: 'c0' + '00'.repeat(95) });

// Cross-VK: a valid proof for the OTHER operator's circuit and VK.
addFuzz('cross_op_proof', gte.publicInputs.map(BigInt), gte.proofHex);

const fuzzFalse = fuzz.filter((f) => f.kind === 'false').length;
console.log(`fuzz vectors: ${fuzz.length} total, ${fuzzFalse} reject-with-false, ${fuzz.length - fuzzFalse} trap`);

function fuzzTest(f) {
  const publicsList = `[${f.publics.join(', ')}]`;
  const call = `groth16.verify(
    ${publicsList},
    #"${f.piA}",
    #"${f.piB}",
    #"${f.piC}",
    lte_vk_alpha,
    lte_vk_beta,
    lte_vk_gamma,
    lte_vk_delta,
    lte_vk_ic,
  )`;
  if (f.kind === 'false') {
    return `test fuzz_${f.name}() {\n  !${call}\n}`;
  }
  return `test fuzz_${f.name}() fail {\n  ${call}\n}`;
}

const fuzzSection = `// Fuzz suite: seeded tamperings of the valid lte proof. Every vector was
// checked against the TypeScript verifier at generation time (none may
// verify); plain tests assert the on-chain verifier returns False, \`fail\`
// tests assert it traps on malformed input.

${fuzz.map(fuzzTest).join('\n\n')}`;

const bytes = (hex) => `#"${hex}"`;
const intList = (proof) => `[${proof.publicInputs.join(', ')}]`;

function vkConsts(prefix, vk) {
  return `const ${prefix}_vk_alpha: ByteArray = ${bytes(vk.alpha)}

const ${prefix}_vk_beta: ByteArray = ${bytes(vk.beta)}

const ${prefix}_vk_gamma: ByteArray = ${bytes(vk.gamma)}

const ${prefix}_vk_delta: ByteArray = ${bytes(vk.delta)}

const ${prefix}_vk_ic: List<ByteArray> =
  [${vk.ic.map(bytes).join(',\n   ')}]`;
}

function proofConsts(prefix, proof) {
  return `const ${prefix}_pi_a: ByteArray = ${bytes(proof.proofHex.piA)}

const ${prefix}_pi_b: ByteArray = ${bytes(proof.proofHex.piB)}

const ${prefix}_pi_c: ByteArray = ${bytes(proof.proofHex.piC)}

const ${prefix}_publics: List<Int> =
  ${intList(proof)}`;
}

const content = `//// GENERATED FILE - do not edit by hand.
//// Real Groth16 dev proofs produced by DAYZERO's TypeScript prover
//// (deterministic insecure dev setup). Regenerate with
//// \`node --import tsx scripts/gen-aiken-test-vectors.mjs\`.

use cardano/address
use cardano/assets
use cardano/transaction.{InlineDatum, NoDatum, Output, Transaction, placeholder}
use daypass/groth16
use daypass/predicate.{Groth16Proof}

${vkConsts('lte', lteVk)}

${proofConsts('lte', lte)}

${vkConsts('gte', gteVk)}

${proofConsts('gte', gte)}

// A second valid lessOrEqual proof (different witness) for mix-and-match.
${proofConsts('lte_other', lteOther)}

// A valid proof whose isCompliant public input is 0.
${proofConsts('lte_noncompliant', lteNonCompliant)}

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
  predicate.predicate_token_name(lte_publics) == #"${daypassPredicateAssetName(lte.publicInputs.map(BigInt))}" && predicate.predicate_token_name(
    gte_publics,
  ) == #"${daypassPredicateAssetName(gte.publicInputs.map(BigInt))}"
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

${fuzzSection}
`;

writeFileSync(outPath, content);
const count = [lte, gte, lteOther, lteNonCompliant].length;
console.log(`wrote ${outPath} (${count} dev proofs embedded)`);
console.log(`lte publics:  ${lte.publicInputs.join(', ')}`);
console.log(`gte publics:  ${gte.publicInputs.join(', ')}`);
