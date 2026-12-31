# ASM Functional Tests

Minimal functional tests for `strata-asm-runner`.

This suite only starts:
- `bitcoind` (regtest)
- `strata-asm-runner`

No bridge-node, secret-service, or FoundationDB services are required.

## Prerequisites

1. Install `bitcoind` and ensure it is on your `PATH`.
2. Install `uv` (<https://docs.astral.sh/uv/>).

## Run

```bash
cd functional-tests
./run_test.sh
```

Run a specific test module:

```bash
cd functional-tests
./run_test.sh fn_asm_block_test
```

### Proof backend

The runner is built against one of two proof backends, selected by
`ASM_PROVER_BACKEND`:

- `native` (default) — debug build, in-process native execution. Fast to
  build, no real cryptographic proofs.
- `sp1` — release build with `--features sp1`. SP1 proving is unusably slow
  in debug, so release is forced.

To run with SP1 proof generation enabled:

```bash
ASM_PROVER_BACKEND=sp1 SP1_PROOF_STRATEGY="" NETWORK_PRIVATE_KEY="" ./run_test.sh fn_asm_proof_test
```

The local guest build compiles the newest spec. The batch env starts its chain under that spec, so `fn_asm_proof_batch_test` proves with the local guest. Older specs run the guest of the release that shipped them instead: spec 0 from v0.4.0, spec 1 from v0.5.0-rc.2, and spec 2 from v0.6.2. The prover envs download each guest together with its predicate. For v0.4.0 and v0.5.0-rc.2 they check both against the release's `SHA256SUMS`. v0.6.2 has no `SHA256SUMS` and one guest per network, so the envs take the guest of the network whose params file `ASM_PARAMS_PATH` names. `dev` has none, so run `fn_asm_upgrade_v1_v2_test` and `fn_asm_upgrade_v2_v3_test` on this backend with `ASM_PARAMS_PATH=crates/params/envs/staging.json`. `fn_asm_same_spec_rotation_test` rotates between the staging and testnet guests of v0.6.2 and works with any params file. `run_test.sh` derives the local guest's predicate when it builds it. Startup rejects a loaded artifact whose predicate differs from the one the test reads.

The local guest bakes in the `spec_v2` section of the params file at `ASM_PARAMS_PATH`, which defaults to `crates/params/envs/dev.json` (see `env.bash`). A relative path is taken from the repo root. The envs write the same runtime part into the params they start the runner with, on both backends. See the [guest builder README](../guest-builder/sp1/README.md) for how the guest is built.

- `SP1_PROOF_STRATEGY` — the SP1 proof fulfillment strategy. See
  [FulfillmentStrategy](https://docs.rs/sp1-sdk/5.2.1/sp1_sdk/network/enum.FulfillmentStrategy.html)
  for available options.
- `NETWORK_PRIVATE_KEY` — private key for the SP1 network prover (required
  when using a network strategy).

Results are written under `functional-tests/_dd/`.
