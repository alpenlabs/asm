# ASM upgrade development

Use this guide to decide whether a change needs a new ASM spec, add one, and roll out the upgrade.
[Architecture](architecture.md#specs-and-upgrades) explains how an upgrade switches the predicate
and which spec runs which block.

## What a spec ID pins

A spec ID names a set of rules. A predicate names one guest build that proves those rules. Any
change to the guest binary gives a new predicate, such as a refactor, a dependency bump, or an
SP1 bump. So one spec can have several predicates, but each predicate runs exactly one spec.

Specs share code. Every spec in `crates/spec/src/specs/` calls the current subprotocol code and
gates only its own change. So a change to the subprotocol code changes the rules of every spec,
including the ones a chain has already run.

That is safe while a node that syncs from genesis still reaches the same state. Before you change
shared code that a running chain uses:

- Check the chain's history for a block that takes the changed path. If there is none, replay is
  unchanged and the old behavior needs no spec gate. If there is one, keep the old behavior for
  the old spec and put the new behavior behind a new spec. A
  [replay](#rolling-out-an-upgrade) on the new code does this check for you.
- The chain's active guest still runs the old rules. Until an upgrade activates a guest with the
  change, nodes and proofs disagree on any new block that takes the changed path.

Hardening fixes reject input that honest software never produces, so they usually pass the
history check. Run the check anyway, because an attacker may already have put such input on
chain.

## When a new guest needs a new spec

A new guest keeps the current spec ID if a node that syncs from genesis still reaches the same
state. It needs a new spec if any of these changes:

- **The result of a block the chain already has.** The history check above decides this.
- **The state layout, or values installed in `prepare`.** `prepare` leaves a state that already
  has its spec ID unchanged, so a migration or a new baked-in value would never apply.
- **The step format the guest reads.** The runner picks the format from the spec.

A spec's rules can still change until a chain that has to replay from genesis runs it. This lets
staging take several builds of a spec before mainnet gets it. If a build changes the result of a
block staging already has, new staging nodes can't sync from genesis. Start them from a copy of
an existing node's databases. If a build changes the state layout or the values `prepare`
installs, reset staging.

## Adding a spec

1. Implement `AsmSpec` in `crates/spec/src/specs/`. Its doc comments explain how `prepare`
   migrates state. If the spec needs per-network values, give it an optional section in
   `AsmRuntimeParams` and install the values into state in `prepare`, so later specs don't need
   the section.
2. Add a `CompiledSpec` variant in `crates/spec/src/host.rs` and its ID in `CompiledSpec::resolve`.
   The compiler points to the other places that need it, including `load_asm_host` in the runner,
   which sets the step format the guest reads.
3. Point the local guest (`guest-builder/sp1/guest-asm/src/main.rs`) at the new spec. Older specs
   keep the guest from the release that shipped them. The
   [guest builder README](../guest-builder/sp1/README.md) covers building a guest for each network,
   and [Releasing](releasing.md) covers publishing it.
4. Add tests:
   - An integration test for what the spec changes, like
     [`tests/asm/spec_v2.rs`](../tests/asm/spec_v2.rs).
   - A functional test for the upgrade from the previous spec, like
     [`fn_asm_upgrade_v1_v2_test.py`](../functional-tests/tests/upgrades/fn_asm_upgrade_v1_v2_test.py).
   - If the spec keeps the subprotocol schemas, a call to
     `assert_successor_preserves_baseline_semantics` in
     [`tests/asm/coinbase.rs`](../tests/asm/coinbase.rs).

## Rolling out an upgrade

Follow these steps for every new guest, whether or not it has a new spec. Don't submit the admin
update until the first three are done.

1. **Replay the chain on the new code.** Start a new `strata-asm-runner` built from the new code,
   with empty databases and the chain's params file. List every predicate the chain has used in
   `[[execution.targets]]`. It doesn't need `[orchestrator]`. Let it sync from genesis, then call
   `strata_asm_getAnchorState` on it and on a node running the current code, with the same recent
   block hash. The two states must be equal. If they differ, the new code changes the result of a
   past block. Find that block, and put the change behind a new spec. On staging, a difference is
   expected if you changed a spec that mainnet doesn't run yet.
2. **Compare the guest with the native run.** The replay doesn't run the guest.
   [`prover-perf`](../bin/prover-perf/README.md) runs one fixture block through both and checks
   that the outputs match. Build the ASM ELF first:

   ```sh
   SP1_PROVER=light cargo run --locked -p strata-asm-prover-perf -- --programs asm-stf
   ```

3. **Update every node that runs the ASM.** Add an `[[execution.targets]]` entry with the new
   predicate and its `spec_id`, because a node halts on a predicate it doesn't know. The node also
   needs the new binary if the guest has a new spec or any rule change, even one that no past block
   takes. Otherwise nodes and proofs can disagree on a later block. On each prover, also add an
   `[[orchestrator.asm_artifacts]]` entry for the new guest. Keep the old entries, because delayed
   jobs and reorgs can still need the old guests.
4. **Submit the admin update** that switches the predicate.

Two mistakes give no error at startup:

- **Moving a listed predicate to another spec.** Nothing compares the list with the previous run's.
  The node can then run rules that the predicate's guest does not prove.
- **Runtime params that don't match the guest.** The runner uses the `runtime` part of its params
  file, and the guest uses the values baked into it. If they differ, proofs stop matching the
  node's state. The
  [guest builder README](../guest-builder/sp1/README.md#differences-from-the-native-stf) lists the
  other places where the two can differ.
