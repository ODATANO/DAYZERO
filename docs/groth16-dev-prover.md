# Groth16 Dev Prover

DAYZERO contains a generic TypeScript Groth16 proving path for small R1CS
circuits:

- `src/groth16/r1cs.ts`: R1CS types, Fr arithmetic, constraint checks and
  Lagrange evaluation helpers
- `src/groth16/circuit-builder.ts`: small reusable circuit builder and starter
  gadgets
- `src/groth16/gadgets/poseidon.ts`: Poseidon t=3/alpha=5 hash and Merkle
  fold gadgets
- `src/groth16/predicates/field-threshold.ts`: reusable field-bound threshold
  predicate circuit
- `src/groth16/prove.ts`: deterministic insecure setup and proof generation
- `src/groth16/verify.ts`: pairing verifier
- `src/groth16/artifacts.ts`: canonical JSON import/export for dev R1CS,
  proving-key and verification-key artifacts

The setup is deliberately named `setupGroth16Dev`. It keeps the toxic waste in
memory and is for tests, prototypes and circuit bring-up only. It is not a
production trusted setup.

## Supported Today

- arbitrary R1CS constraints over BLS12-381 Fr
- builder-managed public/private/auxiliary wires
- starter gadgets: multiplication, equality, boolean, auto-witnessed range
  checks, bounded `<=` / `>=` comparator outputs and assertions, select and
  conditional swap
- Poseidon two-to-one hash gadget for t=3/alpha=5 parameters
- Poseidon Merkle path fold gadget with boolean path bits
- generic field-threshold predicate circuit with public inputs
  `[poseidonRoot, fieldKey, threshold, isCompliant]`
- public inputs are wires `1..publicInputCount`; wire `0` is constant `1`
- deterministic dev setup from caller-provided or default toxic waste
- proof generation with caller-provided randomness
- verification through the normal `verifyGroth16` API
- canonical JSON round-trip for dev setup artifacts via
  `groth16DevSetupToJson` / `groth16DevSetupFromJson`

## First Fixture

`test/unit/groth16-prover.test.ts` proves the circuit:

```text
wires = [1, c, a, b]
public = [c]
constraint: a * b = c
```

The generated proof verifies with `verifyGroth16`, fails for the wrong public
input and refuses unsatisfied witnesses.

`test/unit/poseidon-gadget.test.ts` proves:

- a private two-to-one Poseidon hash equals a public hash
- a private Merkle leaf/sibling/pathBit folds to a public Poseidon root

`test/unit/field-threshold-predicate.test.ts` proves a reusable field-bound
threshold predicate over a Poseidon field tree.

## Scope: dev prover only

This document covers the DEV prover (`setupGroth16Dev`/`proveGroth16Dev`):
deterministic, with PUBLIC toxic waste, forgeable proofs, for tests and
circuit development only. The sidecar requires the explicit
`DAYZERO_ALLOW_DEV_PROVER=1` opt-in to run on it.

The production path is the CRS prover in `src/groth16/crs.ts` (secret-free
proving keys, radix-2 FFT quotient, multi-core MSM via `worker_threads`) with
the setup + validator-registry artifacts written by
`scripts/build-daypass-validator-registry.mjs --crs`; see the README and
`docs/daypass-sidecar-contract.md`.

## Still Missing

- a multi-party trusted setup ceremony (the CRS setup is single-party;
  plan: `docs/mpc-ceremony-plan.md`)
- production circuit portfolio for reusable predicates such as signed
  comparisons, date windows and set-membership policies
