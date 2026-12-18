# Subprotocols

A subprotocol owns one section of the `AnchorState` and the SPS-50 transactions tagged with
its ID. The STF hands each subprotocol only its own transactions, in the order its spec
lists it. See [architecture.md](architecture.md) for where this fits in the transition.

## The trait

`Subprotocol` is defined in
[`crates/common/src/subprotocol.rs`](../crates/common/src/subprotocol.rs). An implementation
sets:

- `ID`: the subprotocol ID. It must match the ID in the SPS-50 tag.
- `STATE_VERSION`: the schema version of its section.
- `State`: the SSZ type stored in its section.
- `Msg`: the message type other subprotocols send to it.

The STF calls these hooks once per block:

| Hook | When | What it can do |
| --- | --- | --- |
| `pre_process_txs` | Before the transition, in the worker | Ask for aux data |
| `process_txs` | Process stage | Update state, emit logs, send messages |
| `process_msgs` | Finish stage, after every subprotocol ran `process_txs` | Update state |

A subprotocol never does I/O. Anything it needs from outside the block it asks for in
`pre_process_txs`, and reads from `VerifiedAuxData` in `process_txs`.

## Messages and logs

A subprotocol sends a message with `MsgRelayer::relay_msg`. The receiver gets it in
`process_msgs`, in the same block. Delivery is one round: `process_msgs` cannot send
messages or emit logs. Subprotocols trust each other, so messages are not re-validated.

Current message flow:

| From | To | Messages |
| --- | --- | --- |
| Admin | Checkpoint | `UpdateSequencerKey`, `UpdateCheckpointPredicate` |
| Admin | Bridge | `UpdateOperatorSet`, `UpdateSafeHarborAddress`, `Defcon` |
| Bridge | Checkpoint | `DepositProcessed` |
| Checkpoint | Bridge | `DispatchWithdrawal` |

Logs go out with `MsgRelayer::emit_log` and end up in the block's manifest. The typed log
payloads live in [`crates/logs`](../crates/logs). Downstream systems decode them, so a log
format is a public interface.

## Invalid transactions

Anyone can post a tagged transaction, so a subprotocol must expect bad ones. When a
transaction fails to parse or fails a check, the subprotocol skips it and moves on. It never
fails the block and never panics on it. The ASM cannot reject a block that Bitcoin accepted,
and a block the STF cannot process stops the chain for everyone; see
[security-model.md](security-model.md#what-the-asm-guarantees).

A panic is only for a broken invariant, where going on would be worse than stopping.
[security-model.md](security-model.md#deliberate-halts) lists the ones that exist today.

## Crate layout

Each subprotocol under [`crates/subprotocols`](../crates/subprotocols) is split so other
code can depend on the small parts without pulling in the state machine:

| Crate | Holds | Example |
| --- | --- | --- |
| `types` | Shared types and the genesis config | [`bridge/types`](../crates/subprotocols/bridge/types) |
| `txs` | The ID constant, tx type tags, and parsers and builders for its transactions | [`bridge/txs`](../crates/subprotocols/bridge/txs) |
| `msgs` | The incoming message enum | [`bridge/msgs`](../crates/subprotocols/bridge/msgs) |
| `subprotocol` | The `Subprotocol` impl and handlers | [`bridge/subprotocol`](../crates/subprotocols/bridge/subprotocol) |

Some subprotocols add a crate for logic that stands on its own: `bridge/state`,
`checkpoint/verification`, and `admin/threshold-sig`.

## State and schema versions

The loader decodes each section with the subprotocol's `State` type. It panics if the
section is missing or its version does not match `STATE_VERSION`. The panic is deliberate:
a mismatch means the spec and the state disagree, and the chain must stop.

So a change to `State`'s encoding is a consensus change. Once a chain runs the old schema,
the change needs a new `STATE_VERSION`, a new spec, and a migration in that spec's
`prepare`. The steps are in [asm-upgrade-development.md](asm-upgrade-development.md).

The genesis params can give a subprotocol's state as encoded bytes instead of a config, for a
chain that starts from the states of one already running. Genesis construction decodes those
bytes the same way the loader does, so they must be in the schema of the current
`STATE_VERSION`.

## Adding a subprotocol

1. Create the crates above and pick an unused ID.
2. Add a variant to `SubprotocolInstance` in
   [`crates/params`](../crates/params/src/genesis.rs) that carries a
   `SubprotocolGenesis` of its genesis config.
3. Build its genesis section in
   [`crates/spec/src/genesis.rs`](../crates/spec/src/genesis.rs) with `genesis_state` and
   `genesis_section`, which handle both the config and the encoded state.
4. Add it to a spec's `call_subprotocols`. On a live chain this means a new spec that adds
   the section in `prepare`.
5. Size the list bounds in its `State` so that no chain can fill them; see
   [security-model.md](security-model.md#size-bounds). If it checks signatures or hashes, check
   what the SP1 guest's version of that code does; see the
   [guest builder README](../guest-builder/sp1/README.md#differences-from-the-native-stf).
6. Cover it with unit tests in its crates and an integration test in [`tests/asm`](../tests/asm).
