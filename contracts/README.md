# DAYZERO on-chain contracts

The DAYPASS predicate-attestation minting policy
([`daypass-predicate-policy/`](./daypass-predicate-policy), Aiken v1.1.21,
Plutus V3): on-chain Groth16 BLS12-381 verification with the verification
key applied as script parameters, so the policyId binds the exact circuit +
trusted setup a predicate token attests against. Produces `plutus.json`,
the applied blueprints in `build/`, the validator registry and the live
Preview mints.

## Canonical ABI

```
Params   vk_alpha, vk_beta, vk_gamma, vk_delta, vk_ic   (applied in this order)
Redeemer Constr 0 [ piA, piB, piC ]                     (Groth16Proof)
Datum    the minted token's output carries an inline datum that IS the public
         input list [poseidonRoot, fieldKey, threshold, isCompliant]
Name     blake2b_224( serialiseData( that datum ) )
```

The datum slots are positional: operator variants reuse the same four slots
(a membership claim carries the set root in the third slot, a cross-root
comparison carries rootA/rootB/spec), so the policy code is identical
across operators and only the applied VK differs.

## Building & testing

```sh
cd daypass-predicate-policy
aiken check      # on-chain unit + fuzz tests, real dev proofs
aiken build      # regenerates plutus.json
```

The test vectors in
`daypass-predicate-policy/lib/daypass/dev_vectors_test.ak` are generated
with `node --import tsx scripts/gen-aiken-test-vectors.mjs` from the repo
root.
