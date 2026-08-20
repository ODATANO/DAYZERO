# DAYPASS Sidecar Contract

DAYPASS calls its zk prover through `srv/lib/zk-prover.ts`; DAYZERO
implements that HTTP surface. New TypeScript consumers should prefer
importing the library APIs directly; the HTTP server is a compatibility
bridge for existing DAYPASS deployments.

The reusable implementation lives in `src/poseidon/field-tree.ts` and
`src/groth16/predicates/field-threshold.ts`. The DAYPASS code is only a
preset: field registry, field-key derivation, value range and response shape.

## Direct Library Use

NIGHTPASS or any other TS package can import DAYZERO without running HTTP:

```ts
import {
  buildFieldThresholdPredicateCircuit,
  buildPoseidonFieldTree,
  proveGroth16Dev,
  verifyGroth16,
} from '@odatano/dayzero';
```

DAYPASS-specific helpers are also importable when the caller wants the current
DAYPASS preset:

```ts
import { daypassCommit, daypassProve } from '@odatano/dayzero';
```

## Server hardening

The HTTP server enforces, on every POST endpoint:

- `Content-Type: application/json` (415 otherwise),
- a request body limit of 256 KiB by default (413 otherwise,
  `maxBodyBytes` option),
- at most 2 concurrently running `/prove` requests by default (429
  otherwise, `maxConcurrentProofs` option).

`startDaypassSidecar` (the CLI entrypoint) additionally gates startup:

- binds `127.0.0.1` unless `DAYPASS_PROVER_HOST` says otherwise
  (Docker deployments set `DAYPASS_PROVER_HOST=0.0.0.0` and restrict
  exposure via the port mapping),
- without `DAYZERO_DAYPASS_PROVING_KEYS` it refuses to start unless
  `DAYZERO_ALLOW_DEV_PROVER=1` is set explicitly, and never in
  `NODE_ENV=production` (the dev setup is forgeable),
- when proving keys and a validator registry are both configured, their
  verification keys must match per operator (same trusted setup), else
  startup fails,
- the registry loader rejects entries whose `scriptHash` does not equal
  `blake2b-224(0x03 || cborHex)`.

`createDaypassSidecarServer` (the library API) applies the request
hardening but none of the startup gating, so tests and embedders stay in
control.

## Endpoints

### `GET /health`

Returns implementation status.

DAYZERO status:

```json
{
  "status": "ok",
  "implementation": "dayzero",
  "endpoints": {
    "commit": "ready",
    "prove": "dev-ready",
    "validator": "artifact-ready"
  },
  "pathBitConvention": "direct",
  "prover": "groth16-dev",
  "operators": [
    { "op": "lessOrEqual", "scriptHash": "..." },
    { "op": "greaterOrEqual", "scriptHash": "..." }
  ]
}
```

`validator` is `artifact-ready` only when the sidecar was started with a
validator artifact registry. Otherwise it remains `not-implemented` and
`operators` is empty. `operators` lists the on-chain policyIds the
registry serves, so a consumer can cross-check its pinned policies against
the running sidecar.

### `POST /commit`

Request:

```json
{
  "values": {
    "carbonFootprintKgCO2": "3412750",
    "capacityKwh": "75000"
  }
}
```

Values are already scaled DAYPASS integers (`raw * 1000`) and encoded as
decimal strings. Unknown fields are ignored. Missing DAYPASS fields use the
empty leaf `Poseidon(0, 0)`.

Response:

```json
{
  "poseidonRoot": "..."
}
```

Implemented by the generic `buildPoseidonFieldTree` core plus the DAYPASS
preset in `src/daypass/poseidon-tree.ts`.

### `POST /prove`

Request shape expected by DAYPASS:

```json
{
  "values": { "...": "..." },
  "sourceField": "carbonFootprintKgCO2",
  "threshold": "4000000",
  "op": "lessOrEqual"
}
```

Expected response shape:

```json
{
  "poseidonRoot": "...",
  "fieldKey": "...",
  "threshold": "4000000",
  "isCompliant": true,
  "proofTimeMs": 0,
  "redeemerJson": {
    "constructor": 0,
    "fields": [{ "bytes": "..." }, { "bytes": "..." }, { "bytes": "..." }]
  },
  "datumJson": {
    "list": [
      { "int": "..." },
      { "int": "..." },
      { "int": "4000000" },
      { "int": "1" }
    ]
  },
  "assetNameHex": "..."
}
```

`assetNameHex` (28 bytes hex) is the asset name the v2 predicate policy
enforces on-chain: blake2b-224 over the plutus-core `serialiseData` CBOR of
the datum. The consumer MUST mint the predicate token under exactly this
name (full unit `policyId + assetNameHex`); any other name fails the
validator. Exported for direct library use as `daypassPredicateAssetName`.

DAYZERO now returns a real Groth16 dev proof for the DAYPASS predicate circuit.
It is useful for integration and replacement testing, but it still uses
`setupGroth16Dev` and must not be treated as a production trusted setup.

Two further operators (tree v2 only, `saltSeed` mandatory):

`op: "membership"` proves the hidden value of `sourceField` is a member of a
PUBLISHED allow-list. Additional request field `setValues` (the list, in
catalog order); the response replaces `threshold` with `setRoot`.

`op: "comparison"` proves the relation between TWO anchored versions:
outside the allowed slot mask nothing changed, and at least `minChanged`
in-mask slots DID change. Request:

```json
{
  "op": "comparison",
  "valuesA": { "...": "..." },
  "saltSeedA": "...older version's 32-byte hex seed...",
  "values": { "...": "..." },
  "saltSeed": "...current version's seed...",
  "allowedFields": ["recycledContentPct"],
  "minChanged": 1
}
```

The response carries `poseidonRootA`, `poseidonRootB`, `comparisonSpec`
(packed public claim parameter `allowedMask * 2^16 + minChanged`, the third
datum slot), `allowedMask`, `minChanged`, `changedCount` and the usual
proof/datum fields. The (A, B) order is part of the claim. Integrity or
count violations reject with an honest reason before any proving work.

### `GET /validator?op=lessOrEqual|greaterOrEqual`

Expected response shape:

```json
{
  "cborHex": "...",
  "scriptHash": "...",
  "op": "lessOrEqual",
  "vk": {
    "alpha": "...",
    "beta": "...",
    "gamma": "...",
    "delta": "...",
    "ic": ["..."]
  }
}
```

DAYZERO returns `501` here unless a verifier-policy artifact registry is
configured.

The sidecar can load a registry file via `DAYZERO_DAYPASS_VALIDATOR_ARTIFACTS`
or through `createDaypassSidecarServer({ validatorRegistry })`:

```json
{
  "kind": "daypass-validator-registry",
  "version": 1,
  "validators": [
    {
      "kind": "daypass-validator-artifact",
      "version": 1,
      "op": "greaterOrEqual",
      "cborHex": "...",
      "scriptHash": "...",
      "vk": {
        "alpha": "...",
        "beta": "...",
        "gamma": "...",
        "delta": "...",
        "ic": ["...", "...", "...", "...", "..."]
      }
    }
  ]
}
```

This deliberately separates DAYZERO's TypeScript proving code from the
on-chain policy build: any toolchain that writes the registry format works,
and DAYZERO serves it without changing application code.

## Field Tree

- Fields: `carbonFootprintKgCO2`, `capacityKwh`, `recycledContentPct`,
  `cycleLife`, `roundTripEfficiencyPct`, `leadContentPpm`, `recycledCoPct`,
  `recycledLiPct`, `recycledNiPct`
- Tree depth: `4`
- Leaf: `Poseidon(fieldKeyFe, scaledValue)`
- Empty leaf: `Poseidon(0, 0)`
- Node: `Poseidon(left, right)`
- `fieldKeyFe`: first 31 bytes of `blake2b-256(fieldName)` as unsigned
  big-endian integer
- `pathBits`: direct convention, `0 = current node is left`, `1 = current node
  is right`
