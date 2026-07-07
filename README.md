# @odatano/dayzero (DAYZERO)

[![Tests](https://github.com/ODATANO/DAYZERO/actions/workflows/test.yaml/badge.svg)](https://github.com/ODATANO/DAYZERO/actions/workflows/test.yaml)
[![codecov](https://codecov.io/gh/ODATANO/DAYZERO/branch/main/graph/badge.svg)](https://codecov.io/gh/ODATANO/DAYZERO)
[![npm](https://img.shields.io/npm/v/%40odatano%2Fdayzero?logo=npm&color=blue)](https://www.npmjs.com/package/@odatano/dayzero)
[![Aiken](https://img.shields.io/badge/dynamic/toml?url=https%3A%2F%2Fraw.githubusercontent.com%2FODATANO%2FDAYZERO%2Fmain%2Fcontracts%2Fdaypass-predicate-policy%2Faiken.toml&query=%24.compiler&label=Aiken&color=8A2BE2)](https://aiken-lang.org)
[![License](https://img.shields.io/badge/license-Apache--2.0-green)](LICENSE)

Pure-TypeScript zero-knowledge toolkit for Cardano: Groth16 proving and
verification plus Poseidon hashing on BLS12-381, with a hand-written Aiken
on-chain verifier. Powers the zk battery-passport predicates in DAYPASS —
everything runs in Node, no native dependencies.

## Features

- **Poseidon BLS12-381** (t=3, alpha=5, RF=8, RP=57) — the Poseidon paper's
  Grain-LFSR instantiation, params machine-generated and regression-locked,
  plus a generic field->leaf Merkle tree (`buildPoseidonFieldTree`).
- **Groth16 verification** on `@noble/curves`: batched Miller loops, the
  compressed ZCash point encodings (G1 48 B / G2 96 B) that blst and the
  Cardano Plutus builtins use.
- **Groth16 CRS setup + prover**: radix-2 FFT domain (coset-FFT quotient,
  `Z(x) = x^n - 1`), secret-free proving keys (toxic waste generated and
  discarded), multi-core MSM prover via `worker_threads` — **~6.5 s** per
  proof on the DAYPASS predicate circuit (1434 constraints), verify ~230 ms.
- **Circuit toolkit**: small R1CS `CircuitBuilder`, Poseidon hash/Merkle
  gadgets, bounded comparators, a reusable field-threshold predicate circuit.
- **Aiken on-chain verifier** (`contracts/daypass-predicate-policy/`):
  Plutus V3 Groth16 verification with the VK applied as script params.
  Measured on Preview: mem 173k / steps 2.71B per verify (~27 % of a tx
  budget), 1541 bytes with the VK applied.
- **DAYPASS sidecar**: a small HTTP server (`/health`, `/commit`, `/prove`,
  `/validator`) — DAYPASS points `DAYPASS_ZK_PROVER_URL` at it and nothing
  else changes. Proven by the unmodified DAYPASS `zk:e2e` (11/11 on Preview).
- **Portable verification** (`scripts/verify-zk-mint.mjs`): re-verifies a
  live zk mint from public chain data only — proof/datum via Blockfrost, VK
  bound to the policyId via script hash, pairing re-executed locally.

## Quick start

```bash
npm install
npm test            # 64 unit tests (node:test via tsx)
npm run typecheck
```

```ts
import {
  POSEIDON_BLS12_381_T3 as P, poseidonHash,
  setupGroth16, createGroth16WorkerProver, verifyGroth16,
} from '@odatano/dayzero';

const leaf = poseidonHash(P, fieldKey, value);

const { provingKey, verificationKey } = setupGroth16(r1cs);   // toxic waste discarded
const prover = createGroth16WorkerProver(provingKey);          // multi-core MSM
const { proof, publicInputs } = await prover.prove(witness);
verifyGroth16(verificationKey, proof, publicInputs);           // true
```

## DAYPASS sidecar

```bash
# generate proving keys + Aiken validator registry (NEW policyIds every run —
# guard artifacts/*.json like trust roots)
node --import tsx scripts/build-daypass-validator-registry.mjs --crs

DAYZERO_DAYPASS_PROVING_KEYS=artifacts \
DAYZERO_DAYPASS_VALIDATOR_ARTIFACTS=artifacts/daypass-validator-registry.crs.json \
npm run daypass:server        # :8799, DAYPASS_ZK_PROVER_URL points here
```

`DAYZERO_PROVER_THREADS` overrides the worker count (`1` = single-threaded).
Without `DAYZERO_DAYPASS_PROVING_KEYS` the sidecar uses the deterministic dev
setup (testing only — its toxic waste is public). API details:
`docs/daypass-sidecar-contract.md`.

## Layout

```
src/poseidon/        hash, params (generated), field tree
src/groth16/         verify, CRS setup/prover, FFT, worker pool, circuit builder, gadgets
src/daypass/         DAYPASS preset: field registry, predicate circuit, sidecar
contracts/           Aiken Groth16 verifier + predicate minting policy (34 tests incl. fuzz)
artifacts/           proving keys + validator registry (the active trust roots)
scripts/             generators, registry builder, benchmarks, portable verifier
docs/                sidecar contract, dev-prover notes, MPC ceremony plan
```

## Development commands

```bash
node --import tsx scripts/gen-aiken-test-vectors.mjs       # embed fresh dev proofs + fuzz suite
cd contracts/daypass-predicate-policy && aiken check       # on-chain verifier tests (aiken v1.1.21)
node --import tsx scripts/bench-crs.mjs                    # time setup/prove/verify
BLOCKFROST_API_KEY=... node --import tsx scripts/verify-zk-mint.mjs \
  <mintTx> artifacts/daypass-validator-registry.crs.json <anchorTx> <sourceField>
```

Aiken gotcha: an unknown `aiken/builtin` identifier makes aiken v1.1.21 on
Windows exit 1 with NO error output — check identifiers first when it dies
silently.

## Compatibility contract

Invariants the on-chain data model depends on, all covered by tests:

| Invariant | Where |
|---|---|
| Poseidon params (prime, t, alpha, RF/RP, C, M) | Grain-LFSR generated; locked fixtures |
| `hashN` left-fold; Merkle empty leaf = `Poseidon(0,0)`; direct path bits | `src/poseidon/` |
| Point encoding: compressed ZCash, G1 48 B / G2 96 B | `src/groth16/points.ts` |
| Verify equation + public-input commitment | `src/groth16/verify.ts`, mirrored in `groth16.ak` |
| Sidecar HTTP contract (request/response shapes) | `src/daypass/sidecar.ts` |

## Security status

- The **dev setup** is deterministic with PUBLIC toxic waste: anyone can
  forge proofs for dev verification keys. Tests and vector generation only.
- The **CRS setup** discards its toxic waste, but it still exists in one
  process's memory during generation — demo/Preview trust level. Before
  production: run the **MPC trusted-setup ceremony**
  (`docs/mpc-ceremony-plan.md`) and get the ~40 soundness-critical lines of
  `contracts/.../lib/daypass/groth16.ak` externally audited.
- Regenerating a setup changes the VK and therefore the on-chain policyId —
  guard the `artifacts/` files like trust roots; transactions minted under a
  discarded registry can no longer be portably re-verified.

## Live evidence (Cardano Preview)

| What | Tx |
|---|---|
| zk mint, dev policy (first all-TS on-chain proof) | `6d478a5d…d910cb` |
| zk mint, CRS policy (secret-free proving key) | `cf3892ab…2e7a01` |
| full DAYPASS `zk:e2e` run, 11/11 | mint `71001d75…`, zkProve `4043efca…` |

Every run: identical ExUnits (mem 173,138 / steps 2,710,836,002) and 10/10
checks from the portable verifier.

## Acknowledgements

Parts of DAYZERO were conceptually derived from prior work:

- [ZeroJ](https://github.com/bloxbean/zeroj) (bloxbean) — the Java ZK
  library whose prover sidecar DAYZERO replaces. The on-chain verifier
  semantics (canonicality checks, pairing arrangement, redeemer/datum
  layout) and the Poseidon tree conventions were adopted from it to stay
  drop-in compatible; the implementation here is independent TypeScript
  and Aiken code.
- [hadeshash](https://extgit.iaik.tugraz.at/krypto/hadeshash) — the
  reference implementation of the [Poseidon paper](https://eprint.iacr.org/2019/458);
  the BLS12-381 parameters are its Grain-LFSR output.
- [@noble/curves](https://github.com/paulmillr/noble-curves) and
  [@noble/hashes](https://github.com/paulmillr/noble-hashes) (Paul Miller)
  — the audited pure-JS cryptography DAYZERO builds on.

## License

Apache-2.0.
