# MPC Trusted-Setup Ceremony Plan (pre-production requirement)

Status: **NOT STARTED — deliberately deferred.** This document exists so the
plan is ready when it is needed.

## When this becomes mandatory

The current CRS setup (`setupGroth16`) generates toxic waste in one process
and discards it. That is fine for Preview/demo use. It is NOT sufficient once **third parties rely
on the token-existence argument** ("a predicate token under policy X exists,
therefore the proof was valid") without re-verifying proofs themselves —
i.e. before the first production/mainnet deployment of the predicate
policies. Whoever knew the setup secrets could forge proofs for false
statements; the ceremony replaces "trust Max's machine at that moment" with
"at least 1 of N public contributors was honest".

The ceremony pairs with the second pre-production requirement: an external
audit of the ~40 soundness-critical lines in
`contracts/daypass-predicate-policy/lib/daypass/groth16.ak` (pairing
arrangement, Fr range checks, point canonicality, exactly-one-token and
first-output-datum semantics). The ceremony prevents proof FORGERY; the
audit prevents the verifier from ACCEPTING invalid proofs.

## Step 0 — freeze the circuits

Phase 2 of the ceremony is per-circuit: ANY change to a predicate circuit
(valueBits, tree depth, field registry, gadget details) invalidates the
ceremony for that circuit. Before starting:

- final review of the two field-threshold circuits (lessOrEqual /
  greaterOrEqual, currently 1434 constraints each),
- decide whether per-operator circuits stay (2 ceremonies) or a generalized
  circuit replaces them (1 ceremony),
- version the frozen circuits by hash; the ceremony transcript references it.

Do not schedule the ceremony while new predicate circuits are on the
horizon — each new circuit needs its own phase 2 (phase 1 is reusable).

## Step 1 Phase 1: reuse a public Powers of Tau (no own ceremony)

Powers of Tau are circuit-independent. For BLS12-381, large public,
verifiable transcripts exist — primarily the **Filecoin trusted-setup
phase 1** (Groth16 on BLS12-381, powers up to 2^27) and the Zcash Sapling
MPC. DAYZERO needs only 2^11 powers for 1434 constraints. Task: obtain the
transcript, verify it ourselves with existing tooling, extract the needed
subset. This inherits hundreds of contributors for free.

## Step 2 DAYZERO engineering

Split `setupGroth16` (src/groth16/crs.ts) into:

1. **Phase-1 import**: read ptau points, derive the QAP commitments.
   ~~Do the FFT-domain switch at the same time~~ — **DONE 2026-07-07**: the
   CRS already lives on a radix-2 domain (`src/groth16/fft.ts`, coset-FFT
   quotient, Z(x) = x^n - 1), which is exactly the structure standard ptau
   tooling expects. What remains here is only the ptau file import itself
   (parse points, replace the tau-derived commitments with
   ptau-linear-combinations).
2. **Phase-2 init + `contribute`**: a contribution is small math on the
   existing `Groth16ProvingKey` structure (BGM17/"MMORPG" style): pick
   random `d`, replace delta by delta*d (update deltaG1/deltaG2), scale
   `kG1`/`hG1` by 1/d, emit a transcript proof (pairing check that the
   output is predecessor^d). ~100 lines of point arithmetic + a CLI.
3. **`verifyTranscript`**: recompute the chain init -> contributions ->
   beacon; same style as scripts/verify-zk-mint.mjs, over the setup history.

Alternative route: export our R1CS to the snarkjs `.r1cs` format and use
snarkjs `zkey new/contribute/verify` for the ceremony, importing the final
zkey into `Groth16ProvingKey`. Less own crypto code, more format plumbing;
verify snarkjs BLS12-381 maturity first. The own-implementation route fits
the "we own the stack" approach and the delta-only math is genuinely small.

## Step 3 the ceremony itself (GitHub pattern)

No burned laptops needed at this scale:

1. Public repo (e.g. `dayzero-ceremony`): rules, per-circuit init file
   (~4 MB), contribution instructions.
2. Participants (realistic: ODATANO team, Catalyst community volunteers,
   battery-passport/Catena-X partners; 5-15 people) run sequentially:
   download current file, `dayzero ceremony contribute` (OS CSPRNG +
   keyboard entropy), open a PR with result + transcript + public
   attestation ("I contributed on <date> and destroyed my randomness").
3. Each contribution takes minutes; the whole round is 1-2 weeks of
   coordination, not of technology.

## Step 4 random-beacon finalization

To stop the last human contributor from grinding their contribution, apply
a final publicly-unpredictable randomness that did not exist when the
ceremony was announced — fittingly: the hash of a pre-announced FUTURE
Cardano block (or a drand round). This closes the chain.
   
## Step 5 verify, pin, publish

- Final VK -> `aiken blueprint apply` -> the FINAL, permanent policyIds.
- Pin them in DAYPASS `tractusx/pac/verifier-policies.json` (preprod +
  mainnet), commit the full ceremony transcript, ship the final proving key
  with the sidecar (guard it like the current
  `artifacts/daypass-groth16-setup.*.json`).
- Resulting trust statement for third parties: "this policy verifies Groth16
  proofs against a VK whose setup was produced by a publicly verifiable
  ceremony with N contributors plus a block beacon; forging a proof requires
  collusion of ALL N contributors plus breaking the beacon assumption."

