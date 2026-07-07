#!/usr/bin/env node
// DAYPASS zk prover sidecar. Configuration via environment:
//   DAYPASS_PROVER_PORT                  port (default 8799)
//   DAYZERO_DAYPASS_PROVING_KEYS         dir with daypass-groth16-setup.<op>.json
//   DAYZERO_DAYPASS_VALIDATOR_ARTIFACTS  validator registry JSON for /validator
//   DAYZERO_PROVER_THREADS               MSM worker count (1 = single-threaded)
require('../dist/daypass/sidecar.js').startDaypassSidecar();
