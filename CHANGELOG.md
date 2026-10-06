# Changelog

## 0.4.0

- Proving keys can be stored uncompressed: `provingKeyToJson(pk, { encoding: 'uncompressed' })`. The JSON carries `encoding: 'uncompressed'`; keys without the field stay compressed and load as before.
- `provingKeyFromJson(json, { skipSubgroupCheck: true })` loads an uncompressed key without the prime-order subgroup check. The on-curve check always runs. Use it only for keys from your own setup.
- `DAYZERO_PROVING_KEY_SKIP_SUBGROUP_CHECK=1` applies this to the CRS loader and the sidecar. `loadDaypassCrsSource` takes the same options as a fourth parameter.
- New point helpers: `g1FromUncompressed`, `g2FromUncompressed`, `g1Uncompressed`, `g2Uncompressed`.
- `build-daypass-validator-registry.mjs --crs` writes proving keys uncompressed and re-encodes existing compressed ones. The verification key does not change.
- The DAYPASS setup artifacts in `artifacts/` are re-encoded uncompressed. VKs and policyIds are unchanged.
