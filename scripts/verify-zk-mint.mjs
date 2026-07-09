// Portable verifier for a DAYPASS zk predicate mint: proves, from PUBLIC
// chain data plus a validator registry, that the Groth16 proof carried by a
// mint transaction is valid and correctly bound — without trusting DAYZERO's
// prover, the sidecar, or the chain's script execution.
//
// Checks:
//   1. the tx minted exactly one token under the claimed policy
//   2. the registry's validator cborHex hashes to that policyId
//      (blake2b-224 over 0x03 || script, the Plutus V3 rule) -> the VK used
//      below is EXACTLY the one baked into the on-chain validator
//   3. the redeemer (proof) and the inline datum on the output CARRYING the
//      minted token (public inputs) are fetched from the chain and the
//      pairing equation is re-executed locally (@noble/curves, independent
//      of cardano-node's blst)
//   4. bindings: the token name commits to the public inputs
//      (blake2b-224 over serialiseData of the datum), isCompliant == 1,
//      fieldKey == blake2b-31(sourceField), poseidonRoot == the root
//      anchored in the passport's 1155 anchor tx
//   5. negative control: a tampered public input must NOT verify
//
// Usage:
//   BLOCKFROST_API_KEY=preview_... node --import tsx scripts/verify-zk-mint.mjs \
//     <mintTxHash> <registryFile> <anchorTxHash> <sourceField>
import { readFileSync } from 'node:fs';
import { blake2b } from '@noble/hashes/blake2';
import { verifyGroth16, verificationKeyFromCompressed, proofFromCompressed } from '../src/groth16/verify';
import { daypassFieldKeyFe } from '../src/daypass/poseidon-tree';
import { daypassPredicateAssetName } from '../src/daypass/predicate';

const [txHash, registryFile, anchorTxHash, sourceField] = process.argv.slice(2);
if (!txHash || !registryFile || !anchorTxHash || !sourceField) {
  console.error('usage: verify-zk-mint.mjs <mintTxHash> <registryFile> <anchorTxHash> <sourceField>');
  process.exit(1);
}
const KEY = process.env.BLOCKFROST_API_KEY;
if (!KEY) throw new Error('BLOCKFROST_API_KEY not set');
const BASE = 'https://cardano-preview.blockfrost.io/api/v0';

let passed = 0;
let total = 0;
function check(name, ok, detail = '') {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  (${detail})` : ''}`);
  total++;
  if (!ok) process.exitCode = 1; else passed++;
}

async function bf(path) {
  const res = await fetch(`${BASE}${path}`, { headers: { project_id: KEY } });
  if (!res.ok) throw new Error(`blockfrost ${path} -> ${res.status}`);
  return res.json();
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}
const bytesToHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

// --- minimal CBOR decoder for Plutus Data (uint, bignum, bytes, list, constr tag)
function decodeCbor(bytes) {
  let pos = 0;
  function readLen(info) {
    if (info < 24) return BigInt(info);
    const n = info === 24 ? 1 : info === 25 ? 2 : info === 26 ? 4 : info === 27 ? 8 : -1;
    if (n < 0) throw new Error('unsupported length encoding');
    let v = 0n;
    for (let i = 0; i < n; i++) v = (v << 8n) + BigInt(bytes[pos++]);
    return v;
  }
  function item() {
    const head = bytes[pos++];
    const major = head >> 5;
    const info = head & 0x1f;
    if (major === 0) return readLen(info);
    if (major === 1) return -1n - readLen(info);
    if (major === 2) {
      if (info === 31) { // chunked byte string
        let acc = new Uint8Array(0);
        while (bytes[pos] !== 0xff) {
          const chunk = item();
          const next = new Uint8Array(acc.length + chunk.length);
          next.set(acc); next.set(chunk, acc.length);
          acc = next;
        }
        pos++;
        return acc;
      }
      const len = Number(readLen(info));
      const out = bytes.slice(pos, pos + len);
      pos += len;
      return out;
    }
    if (major === 4) {
      const out = [];
      if (info === 31) {
        while (bytes[pos] !== 0xff) out.push(item());
        pos++;
      } else {
        const len = Number(readLen(info));
        for (let i = 0; i < len; i++) out.push(item());
      }
      return out;
    }
    if (major === 6) {
      const tag = Number(readLen(info));
      const inner = item();
      if (tag === 2) { // positive bignum
        let v = 0n;
        for (const b of inner) v = (v << 8n) + BigInt(b);
        return v;
      }
      if (tag >= 121 && tag <= 127) return { constr: tag - 121, fields: inner };
      return { tag, value: inner };
    }
    throw new Error(`unsupported CBOR major type ${major}`);
  }
  const result = item();
  if (pos !== bytes.length) throw new Error('trailing CBOR bytes');
  return result;
}

// --- 1. mint under the policy
const redeemers = await bf(`/txs/${txHash}/redeemers`);
const mint = redeemers.find((r) => r.purpose === 'mint');
if (!mint) throw new Error('tx has no mint redeemer');
const policyId = mint.script_hash;
console.log(`tx ${txHash.slice(0, 16)}… policy ${policyId.slice(0, 16)}… exunits mem=${mint.unit_mem} steps=${mint.unit_steps}`);

const utxos = await bf(`/txs/${txHash}/utxos`);
// Net minted quantity per unit under the policy (outputs minus inputs):
// pre-existing tokens merely passing through the tx net to zero, exactly
// like the on-chain mint field the validator checks.
const netQty = new Map();
for (const out of utxos.outputs) {
  for (const a of out.amount) {
    if (a.unit.startsWith(policyId)) netQty.set(a.unit, (netQty.get(a.unit) ?? 0n) + BigInt(a.quantity));
  }
}
for (const inp of utxos.inputs) {
  for (const a of inp.amount) {
    if (a.unit.startsWith(policyId)) netQty.set(a.unit, (netQty.get(a.unit) ?? 0n) - BigInt(a.quantity));
  }
}
const minted = [...netQty.entries()].filter(([, delta]) => delta !== 0n);
check('exactly one token minted under the policy', minted.length === 1 && minted[0][1] === 1n,
  minted.map(([unit, delta]) => `${unit.slice(56)}:+${delta}`).join(', '));

// --- 2. registry script binds the VK to the on-chain policyId
const registry = JSON.parse(readFileSync(registryFile, 'utf8'));
const validator = registry.validators.find((v) => {
  const script = hexToBytes(v.cborHex);
  const input = new Uint8Array(1 + script.length);
  input[0] = 0x03;
  input.set(script, 1);
  return bytesToHex(blake2b(input, { dkLen: 28 })) === policyId;
});
check('registry validator hashes to the on-chain policyId', !!validator, validator ? `op=${validator.op}` : 'no match');
if (!validator) process.exit(1);
const vk = verificationKeyFromCompressed(validator.vk);

// --- 3. proof from the redeemer, public inputs from the inline datum
const redeemerCbor = await bf(`/scripts/datum/${mint.redeemer_data_hash}/cbor`);
const proofData = decodeCbor(hexToBytes(redeemerCbor.cbor));
check('redeemer is constr 0 with 3 byte fields', proofData.constr === 0 && proofData.fields.length === 3,
  `|piA|=${proofData.fields[0].length} |piB|=${proofData.fields[1].length} |piC|=${proofData.fields[2].length}`);
const proof = proofFromCompressed({
  piA: bytesToHex(proofData.fields[0]),
  piB: bytesToHex(proofData.fields[1]),
  piC: bytesToHex(proofData.fields[2]),
});

const mintedUnit = minted[0][0];
const datumOut = utxos.outputs.find((o) => o.amount.some((a) => a.unit === mintedUnit));
check('the minted token output carries an inline datum', datumOut?.inline_datum != null);
const publics = decodeCbor(hexToBytes(datumOut.inline_datum));
check('datum is a list of 4 integers', Array.isArray(publics) && publics.length === 4 && publics.every((x) => typeof x === 'bigint'));
const [root, fieldKey, threshold, isCompliant] = publics;
console.log(`      publics: root=${root.toString().slice(0, 16)}… fieldKey=${fieldKey.toString().slice(0, 16)}… threshold=${threshold} isCompliant=${isCompliant}`);

// --- 4. the pairing equation, re-executed locally
check('Groth16 proof verifies against the script-bound VK', verifyGroth16(vk, proof, publics));

// --- 5. bindings
check('token name commits to the public inputs', mintedUnit.slice(56) === daypassPredicateAssetName(publics),
  `name=${mintedUnit.slice(56, 72)}…`);
check('isCompliant == 1', isCompliant === 1n);
check(`fieldKey == blake2b-31("${sourceField}")`, fieldKey === daypassFieldKeyFe(sourceField));

const anchorMeta = await bf(`/txs/${anchorTxHash}/metadata`);
const anchor = anchorMeta.find((m) => String(m.label) === '1155')?.json_metadata;
const anchoredRoot = anchor?.poseidonRoot ? BigInt(anchor.poseidonRoot) : null;
check('datum poseidonRoot == root anchored on-chain (label 1155)', anchoredRoot === root,
  `anchor tx ${anchorTxHash.slice(0, 12)}…, passport ${anchor?.passportId}`);

// --- 6. negative control
check('tampered public input does NOT verify', !verifyGroth16(vk, proof, [root, fieldKey, threshold + 1n, isCompliant]));

console.log(`\n${passed}/${total} checks passed${process.exitCode ? ' — FAILURES above' : ''}`);
