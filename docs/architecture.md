# Architecture

The Anchor State Machine (ASM) reads Bitcoin blocks one at a time. In each block it picks out
the transactions tagged for Strata and hands them to the subprotocols, which update their part
of the state and emit logs. A state transition function (STF) does this work. It takes the
previous `AnchorState` and the Bitcoin block, and returns the next `AnchorState` plus an
`AsmManifest`. The manifest lists the logs the subprotocols emitted for that Bitcoin block.
Each transition is also proven in a zkVM.

ASM consumers, like the Orchestration Layer (OL) in [alpen](https://github.com/alpenlabs/alpen)
and the bridge in [strata-bridge](https://github.com/alpenlabs/strata-bridge), read the logs
in the manifests. The proofs tie each manifest to the Bitcoin block it came from, so a
consumer can check the result without running the STF again. This is how checkpoints,
deposits, withdrawals, and admin actions posted to Bitcoin take effect in Strata.

[security-model.md](security-model.md) covers what a proof shows, what the ASM guarantees, and
whom it trusts.

## Tagged transactions

The ASM only reads transactions in the SPS-50 format, which
[`strata-l1-txfmt`](https://github.com/alpenlabs/strata-common/tree/main/crates/l1proto/txfmt)
in strata-common defines. A tagged transaction's first output is an `OP_RETURN` with this
data:

| Bytes | Field |
| --- | --- |
| 0..4 | Magic. Marks the transaction as Strata's. Set in the genesis params. |
| 4 | Subprotocol ID |
| 5 | Transaction type within that subprotocol |
| 6.. | The rest of the payload, which the subprotocol parses |

The ASM drops every transaction without a valid tag. It groups the remaining transactions by
subprotocol ID and gives each subprotocol only its own.

## Anchor state

`AnchorState` is defined in [`crates/state/ssz/state.ssz`](../crates/state/ssz/state.ssz). It
holds:

- `spec_id`: the ruleset that produced this state.
- `magic`: the 4-byte SPS-50 magic. See [Tagged transactions](#tagged-transactions).
- `chain_view`: the Bitcoin header verification state, and a history accumulator. The
  accumulator is an MMR of manifest hashes indexed by L1 height.
- `sections`: one SSZ-encoded `SectionState` per subprotocol, tagged with the subprotocol ID
  and its schema version.

## The state transition

The entry point is `compute_asm_transition` in
[`crates/stf/src/transition.rs`](../crates/stf/src/transition.rs). For each block it:

1. Calls `AsmSpec::prepare` to get a working copy of the parent state. This is where a new
   spec migrates sections it changed.
2. Scans the encoded block. It hashes every transaction but decodes only the coinbase and those
   tagged with the state's `magic`. Then it checks the block body against the header. The merkle
   root covers all transactions. The witness commitment covers the witness data of the decoded
   ones, and the guest gets no other witness data.
3. Checks the header against the header verification state and advances it.
4. Verifies the aux data against the history accumulator.
5. Groups the tagged transactions by subprotocol ID, as described in
   [Tagged transactions](#tagged-transactions).
6. Runs three stages: load each subprotocol's section, process its transactions, then
   deliver the messages the subprotocols sent each other. Each stage calls the subprotocols
   in the order the spec gives. [subprotocols.md](subprotocols.md) covers what a subprotocol
   can do in each stage.
7. Builds the manifest from the logs, adds its hash to the accumulator, and writes the new
   state.

### Aux data

Some subprotocols need data that is not in the block, such as an older manifest hash or a
transaction a deposit spends. The STF cannot fetch it, so the work splits in two:

1. `pre_process_asm` ([`crates/stf/src/preprocess.rs`](../crates/stf/src/preprocess.rs))
   loads the subprotocols and lets each one list what it needs.
2. The worker fetches the data
   ([`crates/worker/src/aux_resolver.rs`](../crates/worker/src/aux_resolver.rs)) and passes
   it to the STF. The STF verifies it before any subprotocol sees it, so the data needs no
   trust. If the data is missing, the STF stops on purpose; see
   [security-model.md](security-model.md#deliberate-halts).

## Subprotocols

A subprotocol owns one section of the state and the transactions tagged with its ID. See
[subprotocols.md](subprotocols.md) for the trait and the crate layout.

| ID | Subprotocol | Role |
| --- | --- | --- |
| 0 | Admin | Multisig governance with time-delayed updates |
| 1 | Checkpoint | Verifies OL checkpoints and tracks the verified tip |
| 2 | Bridge | Deposits, operators, withdrawal assignments |

## Moho

[Moho](https://github.com/alpenlabs/moho) is Strata's recursive proof framework. Each Moho
proof checks the previous Moho proof and one ASM step proof, so a single proof covers the
chain from genesis up to a given block. The Moho state also carries the predicate for the
next block, the key that verifies that block's ASM step proof. An upgrade switches to a new ASM
program by changing it. The ASM plugs into Moho by implementing its `MohoProgram` trait (see
[Proofs](#proofs)).

## Specs and upgrades

An `AsmSpec` ([`crates/common/src/spec.rs`](../crates/common/src/spec.rs)) lists the
subprotocols and the order they run in. The concrete specs live in
[`crates/spec/src/specs`](../crates/spec/src/specs).

A spec names a set of rules, and a predicate names one guest build that proves them. Several
predicates can run the same spec. An `AsmStfUpdate` log, emitted by the admin subprotocol, changes
the predicate for the next block. The `ExecutionRegistry`
([`crates/worker/src/registry.rs`](../crates/worker/src/registry.rs)) maps that predicate to the
compiled spec that runs the block. If a block emits no such log, the next block runs under the same
spec.

The parent's Moho state authorizes the predicate for the next block. The runner's config only
lists the predicates it supports. As a result:

- The block that enacts an upgrade still runs under its parent's predicate, so the old spec
  executes it. Its manifest carries the `AsmStfUpdate` log, and the next block runs under the
  new predicate. The spec stays the same if both predicates run it.
- An unknown predicate stops native execution with `UnsupportedExecutionPredicate` before the
  block is processed. A known predicate with no loaded proof artifact stops proving, but keeps
  the queued work.
- A proof job uses its own parent's predicate, not the tip's.
- The Moho program is fixed per node. Only the ASM step program changes in an upgrade.

To add a spec, see [asm-upgrade-development.md](asm-upgrade-development.md).

## Runtime

`strata-asm-runner` ([`bin/asm-runner`](../bin/asm-runner)) wires the services together in
[`bootstrap.rs`](../bin/asm-runner/src/bootstrap.rs):

```text
           ZMQ hashblock
bitcoind ─────────────────▶ block watcher ──▶ ASM worker ──▶ Moho worker ──▶ prover worker
                                                  │               │               │
                                               ASM DB          Moho DB        proof DB
                                                  └───────────────┴───────────────┴──▶ RPC
```

- **Block watcher** sends each new block hash to the ASM worker. On startup it also sends
  the current tip. A device on the path to bitcoind can drop an idle connection without
  telling either end, so the watcher sends a heartbeat on its ZMQ connection. ZMQ replaces a
  connection that does not answer within the interval. ZMQ does not replay a block that was
  announced into the lost connection, so the watcher sends the current tip again once the
  connection is re-established. The interval is
  `zmq_heartbeat_interval` in the `[bitcoin]` config. It defaults to 30 seconds, and zero
  disables the heartbeat. The heartbeat is tested with libzmq 4.3.5 on both sides: the
  runner builds it from the pinned `zeromq-src`, and Bitcoin Core 30.2 bundles it.
- **ASM worker** ([`crates/worker`](../crates/worker)) walks back from the new block to the
  last block it has a state for, then runs the STF forward over every block in between. This
  also handles reorgs. The manifest hash MMR is keyed by height, so before it runs forward it
  rewrites any leaf that an abandoned branch left at or below that block. For each block it
  stores the manifest, the aux data, and the anchor state, in that order. The anchor state
  write is the commit point. It then tells its subscribers.
- **Moho worker** ([`crates/extensions/moho/worker`](../crates/extensions/moho/worker))
  folds each committed block into a `MohoState`. A `MohoState` commits to the ASM state, the
  next predicate, and an export state that the bridge proves against. Export entries are also
  keyed by height, so before each fold it makes the stored entries match the parent's export
  state.
- **Prover worker** ([`crates/extensions/prover/worker`](../crates/extensions/prover/worker))
  follows the Moho worker. It groups committed blocks into batches and requests an ASM step
  proof and a Moho recursive proof per batch from a remote or native prover, and stores the
  results (see [Proofs](#proofs)). The proof chain starts at the ASM genesis, or at a later
  block that `orchestrator.proving_genesis` names. Blocks up to that block get no proofs.
- **RPC** serves state, manifests, proofs, and export entry proofs under the `strata_asm`
  namespace. The proof methods are defined in
  [`crates/extensions/prover/rpc`](../crates/extensions/prover/rpc), and the rest in
  [`crates/rpc`](../crates/rpc).

The Moho and prover workers run only when the config has an `[orchestrator]` section.

Each worker owns its state and takes its dependencies through context traits, such as
`WorkerContext` in [`crates/worker/src/traits.rs`](../crates/worker/src/traits.rs). The
runner supplies the sled and bitcoind implementations. Other hosts, such as the OL node in
alpen, embed the ASM worker with their own context.

## Storage

The runner uses three sled databases:

- **ASM DB** ([`crates/storage`](../crates/storage)): anchor states, aux data, manifests, and
  the manifest hash MMR.
- **Moho DB** ([`crates/extensions/moho/storage`](../crates/extensions/moho/storage)): Moho
  states and export entries.
- **Proof DB** ([`crates/extensions/prover/storage`](../crates/extensions/prover/storage)):
  proofs and remote prover bookkeeping. Only opened with an orchestrator.

Nothing deletes what an abandoned reorg branch wrote. The workers repair the height-keyed
data, the manifest hash MMR and the export entries, before each step, as described above.
Anchor states and Moho states are keyed by height and block id, and each store's latest
state is its highest key. After a reorg onto a shorter branch, that is the taller orphan
until the canonical branch out-heights it, so a restart in that window resumes on the
orphan. The ASM worker re-anchors on the next canonical block. If the Moho worker stopped
before folding the first canonical block, each new block makes it fail, and the runner
exits. The runner does not restart itself. Each restart resumes on the orphan again until a
canonical block is the latest state. The next restart then folds the canonical branch, and
the runner stays up. We accept this window rather than prune orphans.

[`bin/dbtool`](../bin/dbtool/README.md) reads and repairs these offline.

## Proofs

The ASM step proof runs the same STF as the ASM worker, inside the SP1 zkVM.
[`crates/proof/statements`](../crates/proof/statements) implements Moho's `MohoProgram` trait
for it, once for a single block per step and once for a batch of consecutive blocks.
[`guest-builder/sp1`](../guest-builder/sp1) compiles the SP1 guest, which always runs the newest
spec. Guests from spec 3 on read batches. The Moho recursive guest comes from the
[moho](https://github.com/alpenlabs/moho) release, fetched by
[`contrib/fetch_moho_artifacts.sh`](../contrib/fetch_moho_artifacts.sh).

The prover proves a batch of consecutive blocks with one ASM step proof and one Moho
recursion. Most of a step proof's cost is paid once per proof, so a batch pays it once for all
of its blocks. Only a batch's last block gets a Moho proof. Committed blocks gather in an open
batch until it holds `[orchestrator.batch] max_blocks` blocks, which defaults to 1. A batch
also ends at a block that updates the ASM predicate, and after one block while the authorized
guest reads one block per step, as the guests for specs 0 to 2 do. A follower plans nothing
while it takes the peer's proofs, because the peer's batches can end on any block. When it falls
back, it walks up from the peer's newest proof and cuts from there.

The prover keeps the batches above the last proven block in memory, with the open batch. On
startup, and on a commit that does not build on the last planned block, it walks back to the
last proven block and cuts every block it passed again. Proofs are keyed by their range, so
the walk keeps every range that already has an ASM proof or a job in flight, and cuts only
around them. The proof DB already records those ranges, so the cut needs no table of its own,
and a change to `max_blocks` wastes no proving work. That walk also finds blocks the Moho
worker never announced, such as those of a branch L1 reorganized back to.
