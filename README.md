<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@odatano/brand@1/logos/dayzero-logo-on-dark.svg">
    <img src="https://cdn.jsdelivr.net/npm/@odatano/brand@1/logos/dayzero-logo.svg" alt="DAYZERO" height="84">
  </picture>
</p>

# @odatano/dayzero (DAYZERO)

[![Tests](https://github.com/ODATANO/DAYZERO/actions/workflows/test.yaml/badge.svg)](https://github.com/ODATANO/DAYZERO/actions/workflows/test.yaml)
[![codecov](https://codecov.io/gh/ODATANO/DAYZERO/branch/main/graph/badge.svg)](https://codecov.io/gh/ODATANO/DAYZERO)
[![npm](https://img.shields.io/npm/v/%40odatano%2Fdayzero?logo=npm&color=blue)](https://www.npmjs.com/package/@odatano/dayzero)
[![Aiken](https://img.shields.io/badge/dynamic/toml?url=https%3A%2F%2Fraw.githubusercontent.com%2FODATANO%2FDAYZERO%2Fmain%2Fcontracts%2Fdaypass-predicate-policy%2Faiken.toml&query=%24.compiler&label=Aiken&color=8A2BE2)](https://aiken-lang.org)
[![License](https://img.shields.io/badge/license-Apache--2.0-green)](LICENSE)

Pure-TypeScript zero-knowledge toolkit for [DAYPASS](https://github.com/ODATANO/DAYPASS) with Groth16 proving and
verification plus Poseidon hashing on BLS12-381, with a hand-written Aiken on-chain verifier.

## Features

- **Poseidon BLS12-381 (t=3, alpha=5, RF=8, RP=57):** the Poseidon paper's
  Grain-LFSR instantiation, params machine-generated and regression-locked,
  plus a generic field->leaf Merkle tree (`buildPoseidonFieldTree`).
- **Groth16 verification** on `@noble/curves`: batched Miller loops, the
  compressed ZCash point encodings (G1 48 B / G2 96 B) that blst and the
  Cardano Plutus builtins use.
- **Groth16 CRS setup + prover**: radix-2 FFT domain (coset-FFT quotient,
  `Z(x) = x^n - 1`), secret-free proving keys (toxic waste generated and
  discarded), multi-core MSM prover via `worker_threads`. Proving keys can be
  stored uncompressed (`provingKeyToJson(pk, { encoding: 'uncompressed' })`).
  Such a key from your own setup loads in under a second with
  `provingKeyFromJson(json, { skipSubgroupCheck: true })`.
- **Circuit toolkit**: small R1CS `CircuitBuilder`, Poseidon hash/Merkle
  gadgets, bounded comparators, a reusable field-threshold predicate circuit.
- **Aiken on-chain verifier** (`contracts/daypass-predicate-policy/`):
  Plutus V3 Groth16 verification with the VK applied as script params. The
  minting policy binds the token to its public inputs: asset name =
  blake2b-224 over the serialised datum, read from the output carrying the
  token. Measured on Preview: mem 173k / steps 2.71B per verify (~27 % of a
  tx budget), 1797 bytes with the VK applied.
- **DAYPASS sidecar:**: a small HTTP server (`/health`, `/commit`, `/prove`,
  `/validator`).
- **Portable verification** (`scripts/verify-zk-mint.mjs`): re-verifies a
  live zk mint from public chain data only by fetching proof/datum via Blockfrost, VK
  bound to the policyId via script hash, pairing re-executed locally.

## Quick start

```bash
npm install
npm test            # 76 unit tests
npm run typecheck
```

```ts
import {
  POSEIDON_BLS12_381_T3 as P, poseidonHash,
  setupGroth16, createGroth16WorkerProver, verifyGroth16,
} from '@odatano/dayzero';

const leaf = poseidonHash(P, fieldKey, value);

const { provingKey, verificationKey } = setupGroth16(r1cs);    // toxic waste discarded
const prover = createGroth16WorkerProver(provingKey);          // multi-core MSM
const { proof, publicInputs } = await prover.prove(witness);
verifyGroth16(verificationKey, proof, publicInputs);           // true
```

## DAYPASS sidecar

```bash
# generate proving keys + Aiken validator registry (NEW policyIds every run guard artifacts/*.json like trust roots)
node --import tsx scripts/build-daypass-validator-registry.mjs --crs

DAYZERO_DAYPASS_PROVING_KEYS=artifacts \
DAYZERO_DAYPASS_VALIDATOR_ARTIFACTS=artifacts/daypass-validator-registry.crs.json \
# 127.0.0.1:8799, DAYPASS_ZK_PROVER_URL points here
npm run daypass:server
```

Environment:

| Variable | Default | Meaning |
|---|---|---|
| `DAYPASS_PROVER_PORT` | `8799` | listen port |
| `DAYPASS_PROVER_HOST` | `127.0.0.1` | bind address; set `0.0.0.0` explicitly to expose it (e.g. inside Docker) |
| `DAYZERO_DAYPASS_PROVING_KEYS` | unset | directory with `daypass-groth16-setup.<op>.json` |
| `DAYZERO_DAYPASS_VALIDATOR_ARTIFACTS` | unset | validator registry JSON served by `/validator` |
| `DAYZERO_ALLOW_DEV_PROVER` | unset | `1` opts into the INSECURE dev prover when no proving keys are configured |
| `DAYZERO_PROVER_THREADS` | cores | MSM worker count (`1` = single-threaded) |
| `DAYZERO_PROVING_KEY_SKIP_SUBGROUP_CHECK` | unset | `1` loads uncompressed proving keys without the subgroup check (fast start); the on-curve check still runs |

Startup refuses footgun configurations: without proving keys the sidecar only
starts with the explicit `DAYZERO_ALLOW_DEV_PROVER=1` opt-in (never in
`NODE_ENV=production`; the dev setup's toxic waste is public, its proofs are
forgeable), and when proving keys AND a registry are configured their
verification keys must belong to the same trusted setup. Request hardening:
bodies over 256 KiB get `413`, non-JSON content types `415`, more than 2
concurrent proofs `429`. API details: `docs/daypass-sidecar-contract.md`.

## Trust roots and packaging

The npm package deliberately ships code and the Aiken contracts only, NOT
`artifacts/`: the proving keys and the validator registry are ACTIVE trust
roots, and consumers must pin the exact set their on-chain policies were
built from (DAYPASS commits them in its own repo and mounts them into the
sidecar container). Regenerating them silently changes the VK and the
policyIds; distribute them out of band (consumer repo, release assets with
checksums), never implicitly through npm.

## Layout

```
src/poseidon/        hash, params (generated), field tree
src/groth16/         verify, CRS setup/prover, FFT, worker pool, circuit builder, gadgets
src/daypass/         DAYPASS preset: field registry, predicate circuit, sidecar
contracts/           Aiken Groth16 verifier + predicate minting policy (39 tests incl. fuzz)
artifacts/           proving keys + validator registry (the active trust roots)
scripts/             generators, registry builder, benchmarks, portable verifier
docs/                sidecar contract, dev-prover notes, MPC ceremony plan
```

## Development commands

```bash
# embed fresh dev proofs + fuzz suite
node --import tsx scripts/gen-aiken-test-vectors.mjs
 # on-chain verifier tests (aiken v1.1.21)       
cd contracts/daypass-predicate-policy && aiken check
 # time setup/prove/verify      
node --import tsx scripts/bench-crs.mjs                  
BLOCKFROST_API_KEY=... node --import tsx scripts/verify-zk-mint.mjs \
  <mintTx> artifacts/daypass-validator-registry.crs.json <anchorTx> <sourceField>
```

## Compatibility contract

Invariants the on-chain data model depends on, all covered by tests:

| Invariant | Where |
|---|---|
| Poseidon params (prime, t, alpha, RF/RP, C, M) | Grain-LFSR generated; locked fixtures |
| `hashN` left-fold; Merkle empty leaf = `Poseidon(0,0)`; direct path bits | `src/poseidon/` |
| Tree v2 salted leaf `H(H(fieldKey, value), salt_i)`; `salt_i = Poseidon(seedFe, i)`; seedFe/string-value = first 31 bytes of blake2b-256, unsigned BE | `src/daypass/poseidon-tree.ts` |
| Point encoding: compressed ZCash, G1 48 B / G2 96 B | `src/groth16/points.ts` |
| Verify equation + public-input commitment | `src/groth16/verify.ts`, mirrored in `groth16.ak` |
| Sidecar HTTP contract (request/response shapes; `saltSeed` on /commit and /prove selects tree v2, responses carry `treeVersion`) | `src/daypass/sidecar.ts` |

### 0.3.0: tree v2 (salted leaves + string slots)

- Salted Poseidon field trees: `buildDaypassPoseidonTreeV2(values, saltSeed)`,
  per-slot salts from a per-version 32-byte seed; every leaf including empty
  slots is salted. The seed is the opening of the commitment.
- v2 field registry adds `cellChemistry` as a string slot
  (`daypassStringValueFe`, digest scalar).
- Salted threshold circuits (`buildDaypassPredicateCircuit(op, 2)`): salt as a
  private input, public inputs unchanged. v2 CRS setups
  (`daypass-groth16-setup.v2.<op>.json`) and registry entries carry
  `treeVersion: 2` with their own policyIds; v1 artifacts and policyIds are
  unchanged.
- Sidecar: `saltSeed` on `/commit` and `/prove`, `treeVersion` in both
  responses and `/health` operators, `/validator?treeVersion=2`.
- Set-membership predicate (`op: 'membership'`, tree v2 only): prove a hidden
  field value is a member of a PUBLISHED allow-list without revealing which.
  Set tree: depth 6 (64 slots), leaves `Poseidon(valueFe, 0)` in catalog
  order, string values via the passport string-slot encoding (one value wire
  satisfies both inclusion proofs). Same 4 public inputs (`setRoot` replaces
  `threshold`), so the policy code is unchanged; `membership@v2` is a
  registry entry with its own VK/policyId. Surface:
  `proveDaypassMembership`, `buildDaypassMembershipSet`, `daypassSetRoot`,
  sidecar `/prove` with `setValues`.
- Cross-root comparison predicate (`op: 'comparison'`, tree v2 only): prove
  the RELATION between two anchored versions without revealing any value:
  outside an allowed slot mask nothing changed (integrity upper bound) AND
  at least `minChanged` in-mask slots did change (transition lower bound).
  The circuit witnesses the full pre-salt OPENINGS of both trees (inner
  leaves + salts; salted leaves themselves are incomparable across seeds)
  and opens the packed public spec `allowedMask * 2^16 + minChanged` by bit
  decomposition, keeping the same 4 public inputs
  (`[rootA, rootB, spec, 1]`), so the policy code is again unchanged and
  `comparison@v2` is one more registry entry. The (A, B) order is part of
  the claim. Surface: `proveDaypassComparison`,
  `buildFieldComparisonPredicateCircuit`, `comparisonSpecFromMask`/`ToMask`,
  sidecar `/prove` with `valuesA`/`saltSeedA`/`allowedFields`/`minChanged`.

## Security status

- ⚠️ Work in progress, unaudited, do not use on mainnet
- The **dev setup** is deterministic with PUBLIC toxic waste: anyone can
  forge proofs for dev verification keys. Tests and vector generation only.
- The **CRS setup** discards its toxic waste, but it still exists in one
  process's memory during generation. Before any production use: run the **MPC trusted-setup ceremony**
  (`docs/mpc-ceremony-plan.md`) and get the ~40 soundness-critical lines of
  `contracts/.../lib/daypass/groth16.ak` externally audited.
- Regenerating a setup changes the VK and therefore the on-chain policyId —
  guard the `artifacts/` files like trust roots; transactions minted under a
  discarded registry can no longer be portably re-verified.

## Live evidence (Cardano Preview)

| What | Tx |
|---|---|
| mint | [`ae0d4c...05af8f`](https://preview.cardanoscan.io/transaction/ae0d4c2df24410ad4991a5ca578183b448d2b5f268e1010e489bbed0d105af8f?tab=metadata) |
| zkProve | [`5a5c0a...57d52c`](https://preview.cardanoscan.io/transaction/5a5c0a648333f68c94064ed83385bae121ed26eca6f585a10fd90f48c457d52c?tab=metadata) |

The zkProve mint runs the full Groth16 pairing check on-chain AND enforces
the v2 token binding: the minted asset name is the blake2b-224 commitment
to the datum's public inputs.


## Acknowledgements

Parts of DAYZERO were conceptually derived from prior work:

- [ZeroJ:](https://github.com/bloxbean/zeroj) the Java ZK
  library whose prover sidecar DAYZERO replaces. The on-chain verifier
  semantics (canonicality checks, pairing arrangement, redeemer/datum
  layout) and the Poseidon tree conventions were adopted from it to stay
  drop-in compatible with the existing DAYPASS implementation.
- [hadeshash:](https://extgit.iaik.tugraz.at/krypto/hadeshash) reference implementation of the [Poseidon paper](https://eprint.iacr.org/2019/458); the BLS12-381 parameters are its Grain-LFSR output.
- [@noble/curves:](https://github.com/paulmillr/noble-curves) and [@noble/hashes:](https://github.com/paulmillr/noble-hashes) (Paul Miller) audited pure-JS cryptography DAYZERO builds on.

## License

Apache-2.0.
