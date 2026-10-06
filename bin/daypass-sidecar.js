#!/usr/bin/env node
// DAYPASS zk prover sidecar. Configuration via environment:
//   DAYPASS_PROVER_PORT                  port (default 8799)
//   DAYPASS_PROVER_HOST                  bind address (default 127.0.0.1; Docker needs 0.0.0.0)
//   DAYZERO_DAYPASS_PROVING_KEYS         dir with daypass-groth16-setup.<op>.json
//   DAYZERO_DAYPASS_VALIDATOR_ARTIFACTS  validator registry JSON for /validator
//   DAYZERO_ALLOW_DEV_PROVER             =1 opts into the insecure dev prover (no proving keys)
//   DAYZERO_PROVER_THREADS               MSM worker count (1 = single-threaded)
//   DAYZERO_PROVING_KEY_SKIP_SUBGROUP_CHECK  =1 skips the subgroup check on uncompressed proving keys
require('../dist/daypass/sidecar.js').startDaypassSidecar();
