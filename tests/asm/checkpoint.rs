//! Checkpoint subprotocol integration tests
//!
//! Tests checkpoint validation, withdrawal-intent processing, and the
//! resulting effects on the bridge's deposits and assignments tables.
//! Checkpoints flow through the same SPS-50 envelope transaction in every
//! case, so successful and rejection paths live alongside each other here.
//!
//! For admin→checkpoint interaction tests, see `admin_to_checkpoint.rs`.
//! For bridge→checkpoint deposit propagation, see `bridge_to_checkpoint.rs`.

#![allow(
    unused_crate_dependencies,
    reason = "test dependencies shared across test suite"
)]

use bitcoin::{taproot::LeafVersion, ScriptBuf, WitnessProgram, WitnessVersion};
use harness::{
    bridge::{BridgeExt, DEFAULT_NUM_OPERATORS},
    checkpoint::CheckpointExt,
    test_harness::{AsmTestHarnessBuilder, Setup},
};
use integration_tests::harness;
use strata_asm_bridge_types::OperatorSelection;
use strata_asm_checkpoint_types::CheckpointTip;
use strata_identifiers::{OLBlockCommitment, OLBlockId};
use strata_test_utils_arb::ArbitraryGenerator;

/// Verifies that a checkpoint with withdrawal intents deducts from `available_deposit_sum`.
///
/// Flow:
/// 1. Submit 3 deposits → `available_deposit_sum` = 3 * denomination
/// 2. Submit a valid checkpoint with 1 withdrawal for `denomination` sats
/// 3. Verify `available_deposit_sum` == 2 * denomination (deducted)
/// 4. Verify `verified_tip.epoch` advanced to 1
#[tokio::test(flavor = "multi_thread")]
async fn test_withdrawal_deducts_from_deposit_sum() {
    let Setup {
        harness,
        bridge: ctx,
        checkpoint: mut checkpoint_harness,
        ..
    } = AsmTestHarnessBuilder::default()
        .with_txindex()
        .build()
        .await;
    let denomination = ctx.denomination().to_sat();

    // Arrange: 3 deposits → available_deposit_sum == 3 * denomination.
    harness.submit_deposits(&ctx, 3).await.unwrap();
    assert_eq!(
        harness.checkpoint_state().unwrap().available_deposit_sum(),
        denomination * 3,
        "available_deposit_sum should equal 3 * denomination before withdrawal"
    );

    // Act: one withdrawal for `denomination` sats.
    harness
        .submit_checkpoint_with_withdrawals(&mut checkpoint_harness, &[denomination])
        .await
        .unwrap();

    // Assert: deducted by one denomination and the epoch advanced.
    let checkpoint_state = harness.checkpoint_state().unwrap();
    assert_eq!(
        checkpoint_state.available_deposit_sum(),
        denomination * 2,
        "available_deposit_sum should be deducted by the withdrawal amount"
    );
    assert_eq!(
        checkpoint_state.verified_tip().epoch,
        1,
        "verified_tip epoch should advance to 1 after an accepted checkpoint"
    );
}

/// Verifies that a single withdrawal intent for a multiple of the denomination is honored
/// and consumes that many UTXOs from the deposit pool.
///
/// Flow:
/// 1. Submit 3 deposits → `available_deposit_sum` = 3 * denomination
/// 2. Submit a checkpoint with 1 withdrawal for 2 * denomination sats
/// 3. Verify `available_deposit_sum` == 1 * denomination (2 UTXOs consumed by the one intent)
/// 4. Verify `verified_tip.epoch` advanced to 1
#[tokio::test(flavor = "multi_thread")]
async fn test_multi_denomination_withdrawal_consumes_multiple_utxos() {
    let Setup {
        harness,
        bridge: ctx,
        checkpoint: mut checkpoint_harness,
        ..
    } = AsmTestHarnessBuilder::default()
        .with_txindex()
        .build()
        .await;
    let denomination = ctx.denomination().to_sat();

    // Arrange: 3 deposits.
    harness.submit_deposits(&ctx, 3).await.unwrap();
    assert_eq!(
        harness.checkpoint_state().unwrap().available_deposit_sum(),
        denomination * 3,
        "available_deposit_sum should equal 3 * denomination before withdrawal"
    );

    // Act: a single intent for 2 * denomination should consume 2 UTXOs.
    harness
        .submit_checkpoint_with_withdrawals(&mut checkpoint_harness, &[denomination * 2])
        .await
        .unwrap();

    // Assert.
    let checkpoint_state = harness.checkpoint_state().unwrap();
    assert_eq!(
        checkpoint_state.available_deposit_sum(),
        denomination,
        "one 2x intent should consume two UTXOs, leaving one denomination available"
    );
    assert_eq!(
        checkpoint_state.verified_tip().epoch,
        1,
        "verified_tip epoch should advance to 1 after an accepted multi-denomination checkpoint"
    );
}

/// Verifies that an accepted withdrawal moves the consumed deposit UTXO from the
/// bridge's unassigned deposit table into its assignments table, and that a pinned operator
/// selection is honored (the assignment goes to that operator).
///
/// Flow:
/// 1. Submit 2 deposits (indices 0, 1).
/// 2. Submit a checkpoint with one withdrawal for `denomination` sats, pinning operator 1.
/// 3. Verify deposit 0 (the oldest) is removed and deposit 1 remains.
/// 4. Verify a single assignment exists referencing deposit 0 and assigned to operator 1.
#[tokio::test(flavor = "multi_thread")]
async fn test_withdrawal_assigns_to_specific_operator() {
    let Setup {
        harness,
        bridge: ctx,
        checkpoint: mut checkpoint_harness,
        ..
    } = AsmTestHarnessBuilder::default()
        .with_txindex()
        .build()
        .await;
    let denomination = ctx.denomination().to_sat();

    // Arrange: 2 deposits (indices 0, 1).
    harness.submit_deposits(&ctx, 2).await.unwrap();

    // Act: one withdrawal for `denomination`, pinned to operator 1.
    let pinned_operator = 1u32;
    harness
        .submit_checkpoint_with_withdrawal_intents(
            &mut checkpoint_harness,
            &[(denomination, OperatorSelection::specific(pinned_operator))],
        )
        .await
        .unwrap();

    // Assert: deposit 0 consumed, deposit 1 remains, one assignment pinned to operator 1.
    let bridge_state = harness.bridge_state().unwrap();
    assert_eq!(
        bridge_state.unassigned_deposits().len(),
        1,
        "exactly one deposit should remain after one withdrawal"
    );
    assert!(
        bridge_state.unassigned_deposits().get(0).is_none(),
        "deposit 0 should have been removed"
    );
    assert!(
        bridge_state.unassigned_deposits().get(1).is_some(),
        "deposit 1 should still be in the unassigned deposit table"
    );

    assert_eq!(
        bridge_state.assignments().len(),
        1,
        "exactly one assignment should exist"
    );
    let assignment = bridge_state
        .assignments()
        .get(0)
        .expect("assignment for deposit 0 should exist");
    assert_eq!(
        assignment.deposit_idx(),
        0,
        "assignment should reference deposit 0"
    );
    assert_eq!(
        assignment.current_assignee(),
        pinned_operator,
        "pinned operator selection should be honored"
    );
}

/// Verifies that with no operator selection, the assignment falls back to a random
/// operator drawn from the deposit's covenant.
///
/// Flow:
/// 1. Submit 1 deposit.
/// 2. Submit a checkpoint with one withdrawal using `OperatorSelection::any()`.
/// 3. Verify the deposit was removed from the unassigned deposit table.
/// 4. Verify a single assignment exists with `current_assignee` within the covenant.
#[tokio::test(flavor = "multi_thread")]
async fn test_withdrawal_random_assignment_when_any_operator_selected() {
    let num_operators = DEFAULT_NUM_OPERATORS;
    let Setup {
        harness,
        bridge: ctx,
        checkpoint: mut checkpoint_harness,
        ..
    } = AsmTestHarnessBuilder::default()
        .num_operators(num_operators)
        .with_txindex()
        .build()
        .await;
    let denomination = ctx.denomination().to_sat();

    // Arrange: 1 deposit.
    harness.submit_deposits(&ctx, 1).await.unwrap();

    // Act: one withdrawal with no operator pin (random assignment).
    harness
        .submit_checkpoint_with_withdrawal_intents(
            &mut checkpoint_harness,
            &[(denomination, OperatorSelection::any())],
        )
        .await
        .unwrap();

    // Assert: deposit consumed; one assignment drawn from the covenant.
    let bridge_state = harness.bridge_state().unwrap();
    assert!(
        bridge_state.unassigned_deposits().is_empty(),
        "the only deposit should have been consumed by the withdrawal"
    );
    assert_eq!(
        bridge_state.assignments().len(),
        1,
        "exactly one assignment should exist"
    );
    let assignment = bridge_state
        .assignments()
        .get(0)
        .expect("assignment for deposit 0 should exist");
    assert_eq!(
        assignment.deposit_idx(),
        0,
        "assignment should reference deposit 0"
    );
    assert!(
        (assignment.current_assignee() as usize) < num_operators,
        "random assignee {} should be within covenant range 0..{num_operators}",
        assignment.current_assignee(),
    );
}

/// Verifies that a checkpoint is rejected when an intent's amount is not a multiple of
/// the bridge denomination.
///
/// Flow:
/// 1. Submit 3 deposits → `available_deposit_sum` = 3 * denomination
/// 2. Submit a checkpoint with one withdrawal for `denomination + 1` sats
/// 3. Verify `available_deposit_sum` unchanged and `verified_tip.epoch` still 0
#[tokio::test(flavor = "multi_thread")]
async fn test_checkpoint_rejected_on_non_multiple_withdrawal() {
    let Setup {
        harness,
        bridge: ctx,
        checkpoint: mut checkpoint_harness,
        ..
    } = AsmTestHarnessBuilder::default()
        .with_txindex()
        .build()
        .await;
    let denomination = ctx.denomination().to_sat();

    // Arrange: 3 deposits.
    harness.submit_deposits(&ctx, 3).await.unwrap();
    let initial_sum = denomination * 3;

    // Act: a withdrawal that is not a multiple of the denomination → rejected.
    harness
        .submit_checkpoint_with_withdrawals(&mut checkpoint_harness, &[denomination + 1])
        .await
        .unwrap();

    // Assert: state unchanged.
    let checkpoint_state = harness.checkpoint_state().unwrap();
    assert_eq!(
        checkpoint_state.available_deposit_sum(),
        initial_sum,
        "available_deposit_sum should be unchanged when the checkpoint is rejected"
    );
    assert_eq!(
        checkpoint_state.verified_tip().epoch,
        0,
        "verified_tip epoch should remain 0 when the checkpoint is rejected"
    );
}

/// Verifies that a checkpoint is rejected when withdrawal intents exceed available deposits.
///
/// Flow:
/// 1. Submit 1 deposit → `available_deposit_sum` = denomination
/// 2. Submit a checkpoint with withdrawals totaling > denomination
/// 3. Verify `available_deposit_sum` unchanged (still == denomination)
/// 4. Verify `verified_tip.epoch` still == 0 (checkpoint was rejected)
#[tokio::test(flavor = "multi_thread")]
async fn test_checkpoint_rejected_when_withdrawals_exceed_deposits() {
    let Setup {
        harness,
        bridge: ctx,
        checkpoint: mut checkpoint_harness,
        ..
    } = AsmTestHarnessBuilder::default()
        .with_txindex()
        .build()
        .await;
    let denomination = ctx.denomination().to_sat();

    // Arrange: 1 deposit.
    harness.submit_deposits(&ctx, 1).await.unwrap();
    assert_eq!(
        harness.checkpoint_state().unwrap().available_deposit_sum(),
        denomination,
        "available_deposit_sum should equal denomination after 1 deposit"
    );

    // Act: withdraw 2 * denomination (> available) → rejected. The tx is still mined, but the
    // ASM ignores the invalid checkpoint.
    harness
        .submit_checkpoint_with_withdrawals(&mut checkpoint_harness, &[denomination, denomination])
        .await
        .unwrap();

    // Assert: state unchanged.
    let checkpoint_state = harness.checkpoint_state().unwrap();
    assert_eq!(
        checkpoint_state.available_deposit_sum(),
        denomination,
        "available_deposit_sum should be unchanged when the checkpoint is rejected"
    );
    assert_eq!(
        checkpoint_state.verified_tip().epoch,
        0,
        "verified_tip epoch should remain 0 when the checkpoint is rejected"
    );
}

/// Multiple `OperatorSelection::any()` withdrawal intents carried by a single checkpoint
/// distribute across operators rather than all funneling onto one.
///
/// Flow:
/// 1. Submit 10 deposits (indices 0..=9) with a 10-operator covenant.
/// 2. Submit a single checkpoint containing 10 withdrawal intents, each `OperatorSelection::any()`.
/// 3. Verify 10 assignments exist and at least 2 distinct operators are represented.
///
/// Sizing rationale: 10 intents × 10 operators puts the probability of all draws
/// colliding on a single operator at ~10^-9, so the test stays seed-agnostic without
/// being flaky.
#[tokio::test(flavor = "multi_thread")]
async fn test_multiple_intents_in_one_checkpoint_spread_across_operators() {
    use std::collections::HashSet;

    let num_operators = 10;
    let Setup {
        harness,
        bridge: ctx,
        checkpoint: mut checkpoint_harness,
        ..
    } = AsmTestHarnessBuilder::default()
        .num_operators(num_operators)
        .with_txindex()
        .build()
        .await;
    let denomination = ctx.denomination().to_sat();

    // Arrange: 10 deposits across a 10-operator covenant.
    let num_deposits = 10u32;
    harness.submit_deposits(&ctx, num_deposits).await.unwrap();

    // Act: one checkpoint carrying 10 "any"-operator intents.
    let intents: Vec<(u64, OperatorSelection)> = (0..num_deposits)
        .map(|_| (denomination, OperatorSelection::any()))
        .collect();
    harness
        .submit_checkpoint_with_withdrawal_intents(&mut checkpoint_harness, &intents)
        .await
        .unwrap();

    // Assert: every intent produced an assignment, spread across more than one operator.
    let bridge_state = harness.bridge_state().unwrap();
    assert_eq!(
        bridge_state.assignments().len(),
        num_deposits,
        "every intent should produce an assignment"
    );
    let assignees: Vec<_> = bridge_state
        .assignments()
        .assignments()
        .iter()
        .map(|a| a.current_assignee())
        .collect();
    let unique: HashSet<_> = assignees.iter().copied().collect();
    assert!(
        unique.len() > 1,
        "expected intents in one checkpoint to spread across multiple operators, got {assignees:?}",
    );
}

// ============================================================================
// Emitted-log assertions
// ============================================================================

/// Verifies that an accepted checkpoint emits exactly one `CheckpointTipUpdate` log whose
/// tip matches the checkpoint's new verified tip.
#[tokio::test(flavor = "multi_thread")]
async fn test_accepted_checkpoint_emits_single_tip_update_log() {
    let Setup {
        harness,
        bridge: ctx,
        checkpoint: mut checkpoint_harness,
        ..
    } = AsmTestHarnessBuilder::default()
        .with_txindex()
        .build()
        .await;
    let denomination = ctx.denomination().to_sat();

    // Arrange.
    harness.submit_deposits(&ctx, 3).await.unwrap();

    // Act.
    harness
        .submit_checkpoint_with_withdrawals(&mut checkpoint_harness, &[denomination])
        .await
        .unwrap();

    // Assert: exactly one tip-update log matching the new verified tip.
    let logs = harness.checkpoint_tip_update_logs().unwrap();
    assert_eq!(
        logs.len(),
        1,
        "an accepted checkpoint should emit exactly one CheckpointTipUpdate log"
    );
    assert_eq!(
        &logs[0],
        checkpoint_harness.verified_tip(),
        "the emitted log tip should match the new verified tip"
    );
    assert_eq!(logs[0].epoch, 1, "log tip epoch should be 1");
}

/// Verifies that a rejected checkpoint emits no `CheckpointTipUpdate` log.
///
/// Reuses the over-withdrawal rejection setup: one deposit, a withdrawal for twice the
/// denomination. The checkpoint tx is mined but ignored by the ASM, so no log is emitted.
#[tokio::test(flavor = "multi_thread")]
async fn test_rejected_checkpoint_emits_no_log() {
    let Setup {
        harness,
        bridge: ctx,
        checkpoint: mut checkpoint_harness,
        ..
    } = AsmTestHarnessBuilder::default()
        .with_txindex()
        .build()
        .await;
    let denomination = ctx.denomination().to_sat();

    // Arrange.
    harness.submit_deposits(&ctx, 1).await.unwrap();

    // Act: withdraw more than is available → checkpoint rejected.
    harness
        .submit_checkpoint_with_withdrawals(&mut checkpoint_harness, &[denomination, denomination])
        .await
        .unwrap();

    // Assert: no tip-update log, epoch unchanged.
    let logs = harness.checkpoint_tip_update_logs().unwrap();
    assert!(
        logs.is_empty(),
        "a rejected checkpoint should emit no CheckpointTipUpdate log, got {logs:?}"
    );
    assert_eq!(
        harness.checkpoint_state().unwrap().verified_tip().epoch,
        0,
        "verified_tip epoch should remain 0 when the checkpoint is rejected"
    );
}

// ============================================================================
// Multiple checkpoints in a single block
// ============================================================================

/// Verifies that two sequential valid checkpoints carried by one L1 block are both accepted:
/// the epoch advances twice and two `CheckpointTipUpdate` logs are emitted.
///
/// The two checkpoints must be processed in epoch order, so they are mined with
/// [`AsmTestHarness::mine_block_with_ordered_txs`] which preserves the given order.
#[tokio::test(flavor = "multi_thread")]
async fn test_multiple_sequential_checkpoints_one_block_all_accepted() {
    let Setup {
        harness,
        bridge: ctx,
        checkpoint: mut checkpoint_harness,
        ..
    } = AsmTestHarnessBuilder::default()
        .with_txindex()
        .build()
        .await;

    // Arrange: deposits advance the L1 height so the first checkpoint covers a real manifest range.
    harness.submit_deposits(&ctx, 3).await.unwrap();

    // Act: build two sequential checkpoints (epochs 1 and 2) and mine them, in order, in one block.
    let (tx1, tip1) = harness
        .build_checkpoint_tx(&checkpoint_harness, vec![])
        .await
        .unwrap();
    checkpoint_harness.update_verified_tip(tip1);

    let (tx2, tip2) = harness
        .build_checkpoint_tx(&checkpoint_harness, vec![])
        .await
        .unwrap();
    checkpoint_harness.update_verified_tip(tip2);

    harness
        .mine_block_with_ordered_txs(&[tx1, tx2])
        .await
        .unwrap();

    // Assert: epoch advanced twice; two logs in epoch order.
    assert_eq!(
        harness.checkpoint_state().unwrap().verified_tip().epoch,
        2,
        "both checkpoints should be accepted, advancing the epoch to 2"
    );
    let logs = harness.checkpoint_tip_update_logs().unwrap();
    let epochs: Vec<_> = logs.iter().map(|t| t.epoch).collect();
    assert_eq!(
        epochs,
        vec![1, 2],
        "two checkpoints in one block should emit two tip-update logs, in epoch order"
    );
}

/// Verifies that two checkpoints competing for the same epoch in one block result in only the
/// first being accepted: the second is valid in isolation but becomes invalid once the first
/// has executed and advanced the epoch. Only one log is emitted.
#[tokio::test(flavor = "multi_thread")]
async fn test_duplicate_checkpoint_one_block_second_rejected() {
    let Setup {
        harness,
        bridge: ctx,
        checkpoint: checkpoint_harness,
        ..
    } = AsmTestHarnessBuilder::default()
        .with_txindex()
        .build()
        .await;

    // Arrange.
    harness.submit_deposits(&ctx, 3).await.unwrap();

    // Act: two checkpoints built against the SAME (genesis) verified tip both target epoch 1.
    let (tx_a, _tip_a) = harness
        .build_checkpoint_tx(&checkpoint_harness, vec![])
        .await
        .unwrap();
    let (tx_b, _tip_b) = harness
        .build_checkpoint_tx(&checkpoint_harness, vec![])
        .await
        .unwrap();

    harness
        .mine_block_with_ordered_txs(&[tx_a, tx_b])
        .await
        .unwrap();

    // Assert: only the first is accepted; one log emitted.
    assert_eq!(
        harness.checkpoint_state().unwrap().verified_tip().epoch,
        1,
        "only the first of two same-epoch checkpoints should be accepted"
    );
    assert_eq!(
        harness.checkpoint_tip_update_logs().unwrap().len(),
        1,
        "only one tip-update log should be emitted for two competing checkpoints"
    );
}

/// Verifies that a valid first checkpoint followed by a malformed second one in the same block
/// leaves the state advanced only by the first: the second (a skipped epoch) is rejected by the
/// progression check and emits no log.
#[tokio::test(flavor = "multi_thread")]
async fn test_first_valid_second_malformed_only_first_accepted() {
    let Setup {
        harness,
        bridge: ctx,
        checkpoint: mut checkpoint_harness,
        ..
    } = AsmTestHarnessBuilder::default()
        .with_txindex()
        .build()
        .await;

    // Arrange.
    harness.submit_deposits(&ctx, 3).await.unwrap();

    // Act: a valid checkpoint (epoch 1) followed by a malformed one that skips an epoch.
    let (tx1, tip1) = harness
        .build_checkpoint_tx(&checkpoint_harness, vec![])
        .await
        .unwrap();
    checkpoint_harness.update_verified_tip(tip1);

    // Checkpoint 2: malformed — skips an epoch (epoch 3 where epoch 2 is expected).
    let bad_blkid: OLBlockId = ArbitraryGenerator::new().generate();
    let bad_tip = CheckpointTip::new(
        tip1.epoch + 2,
        tip1.l1_height(),
        OLBlockCommitment::new(tip1.l2_commitment().slot() + 1, bad_blkid),
    );
    let tx2 = harness
        .build_checkpoint_tx_for_tip(&checkpoint_harness, bad_tip, vec![])
        .await
        .unwrap();

    harness
        .mine_block_with_ordered_txs(&[tx1, tx2])
        .await
        .unwrap();

    // Assert: only the first checkpoint advanced the state and emitted a log.
    assert_eq!(
        harness.checkpoint_state().unwrap().verified_tip().epoch,
        1,
        "the malformed second checkpoint must not advance the epoch past the first"
    );
    assert_eq!(
        harness.checkpoint_tip_update_logs().unwrap().len(),
        1,
        "only the valid first checkpoint should emit a tip-update log"
    );
}

// ============================================================================
// Reorg + manifest MMR
// ============================================================================

/// A checkpoint's proof binds to the ASM manifests of the exact L1 blocks it
/// covers, so the *same* checkpoint transaction that verifies against one chain
/// is rejected once those blocks are reorged out from under it.
///
/// Flow:
/// 1. Mine one L1 block (branch A) and a checkpoint covering it; the checkpoint is accepted, so the
///    epoch advances to 1.
/// 2. Reorg branch A out from the covered block onto a longer, empty branch B. The block carrying
///    the checkpoint is abandoned and the covered height's manifest leaf is replaced.
/// 3. Re-broadcast and mine the very same checkpoint transaction on branch B. Its proof still
///    commits to branch A's manifest, which branch B no longer reproduces, so it is now rejected:
///    the epoch stays 0 and no tip-update log is emitted.
#[tokio::test(flavor = "multi_thread")]
async fn test_reorg_invalidates_checkpoint_proof_via_manifest_mmr() {
    let Setup {
        harness,
        checkpoint: checkpoint_harness,
        ..
    } = AsmTestHarnessBuilder::default()
        .with_txindex()
        .build()
        .await;

    // 1. One block on branch A, then a checkpoint covering it. Capture the covered manifest leaf
    //    (which commits to branch A's block id) to assert the reorg replaces it below.
    let branch_a_block = harness.mine_block(None).await.unwrap();
    let covered_height = harness.get_processed_height().unwrap();
    let branch_a_leaf = harness.get_manifest_hash(covered_height).unwrap();

    let (checkpoint_tx, _) = harness
        .build_checkpoint_tx(&checkpoint_harness, vec![])
        .await
        .unwrap();

    // The checkpoint's funding tx (built into the mempool but not returned). Capture its bytes now
    // so the same checkpoint can be re-broadcast after the reorg. Whether `invalidateblock`
    // restores the disconnected txs to the mempool is not deterministic (it depends on whether
    // the funding's coinbase input stays mature once the tip drops), but re-submitting is
    // idempotent, so step 3 works either way.
    let funding_txid = checkpoint_tx.input[0].previous_output.txid;
    let funding_tx = harness.get_raw_transaction(funding_txid).await.unwrap();

    // The checkpoint verifies against branch A: its proof binds to branch A's live manifests.
    harness.submit_and_mine_tx(&checkpoint_tx).await.unwrap();
    assert_eq!(
        harness.checkpoint_state().unwrap().verified_tip().epoch,
        1,
        "the checkpoint should be accepted on branch A, advancing the epoch to 1",
    );
    assert_eq!(
        harness.checkpoint_tip_update_logs().unwrap().len(),
        1,
        "the accepted checkpoint should emit one tip-update log on branch A",
    );

    // 2. Reorg branch A out from the covered block, under a strictly longer, empty branch B. The
    //    ASM reprocesses onto branch B — replacing the covered height's manifest leaf and rolling
    //    the epoch back to 0. The empty branch-B blocks are mined with `generateblock`, so branch B
    //    does not confirm the checkpoint or its funding.
    harness.reorg(branch_a_block, 4).await.unwrap();
    assert_ne!(
        harness.get_manifest_hash(covered_height).unwrap(),
        branch_a_leaf,
        "the reorg should replace the covered height's manifest leaf",
    );
    assert_eq!(
        harness.checkpoint_state().unwrap().verified_tip().epoch,
        0,
        "reorging the checkpoint's block out should roll the epoch back to 0",
    );

    // 3. Re-broadcast the very same funding and checkpoint transactions and mine them on branch B
    //    (`submit_transaction` returns the txid whether or not the tx is already in the mempool, so
    //    this is a no-op when the reorg restored them). The bytes are identical to what verified on
    //    branch A, but the covered height's manifest is now branch B's: the handler reconstructs a
    //    claim the proof never signed, so the checkpoint is rejected. The epoch stays 0 and no
    //    tip-update log is emitted.
    harness.submit_transaction(&funding_tx).await.unwrap();
    harness.submit_and_mine_tx(&checkpoint_tx).await.unwrap();
    assert_eq!(
        harness.checkpoint_state().unwrap().verified_tip().epoch,
        0,
        "the same checkpoint is rejected on branch B: its covered manifest was reorged out",
    );
    assert!(
        harness.checkpoint_tip_update_logs().unwrap().is_empty(),
        "the rejected checkpoint must emit no tip-update log on branch B",
    );
}

// ============================================================================
// Envelope authentication
// ============================================================================

/// Verifies that a checkpoint envelope committed under a non-TapScript leaf version is ignored,
/// even though it carries the sequencer pubkey and an otherwise valid checkpoint.
///
/// BIP341 does not execute a leaf whose version is not TapScript, so such an input spends without
/// the sequencer's signature and the envelope pubkey proves nothing. The transaction is
/// non-standard but consensus-valid, so it is mined directly with `generateblock`, as a
/// cooperating miner would. A positive control then submits the same tip through a signed
/// TapScript leaf to show that only the leaf version caused the rejection.
#[tokio::test(flavor = "multi_thread")]
async fn test_checkpoint_with_non_tapscript_leaf_is_ignored() {
    let Setup {
        harness,
        checkpoint: mut checkpoint_harness,
        ..
    } = AsmTestHarnessBuilder::default()
        .with_txindex()
        .build()
        .await;

    // Arrange: advance L1 so the checkpoint covers a real manifest range, then build both the
    // forged (unsigned, future leaf version) and the legitimate (signed TapScript) carriers.
    harness.mine_blocks(3).await.unwrap();
    let (legit_tx, new_tip) = harness
        .build_checkpoint_tx(&checkpoint_harness, vec![])
        .await
        .unwrap();
    let future_leaf = LeafVersion::from_consensus(0xc2).expect("0xc2 is a future leaf version");
    let forged_tx = harness
        .build_checkpoint_tx_for_tip_with_leaf_version(
            &checkpoint_harness,
            new_tip,
            vec![],
            future_leaf,
        )
        .await
        .unwrap();
    assert_eq!(
        forged_tx.input[0].witness.len(),
        2,
        "the forged spend carries only the leaf script and control block, no signature",
    );

    // Act: mine the forged checkpoint.
    let forged_txid = forged_tx.compute_txid();
    let forged_block = harness
        .mine_block_with_ordered_txs(&[forged_tx])
        .await
        .unwrap();

    // Assert: the forged checkpoint is on chain but did not move the verified tip.
    assert!(
        harness
            .get_block(forged_block)
            .await
            .unwrap()
            .txdata
            .iter()
            .any(|tx| tx.compute_txid() == forged_txid),
        "the forged checkpoint must be mined for the test to mean anything",
    );
    assert!(
        harness.checkpoint_tip_update_logs().unwrap().is_empty(),
        "a forged checkpoint must emit no CheckpointTipUpdate log",
    );
    assert_eq!(
        harness.checkpoint_state().unwrap().verified_tip(),
        checkpoint_harness.verified_tip(),
        "a forged checkpoint must not advance the verified tip",
    );

    // Positive control: the same tip through a signed TapScript leaf is accepted.
    harness.submit_and_mine_tx(&legit_tx).await.unwrap();
    checkpoint_harness.update_verified_tip(new_tip);
    assert_eq!(
        harness.checkpoint_state().unwrap().verified_tip(),
        &new_tip,
        "the signed TapScript checkpoint for the same tip should be accepted",
    );
}

/// Verifies that a checkpoint envelope spending an unencumbered witness program is ignored,
/// even though its witness is shaped like a TapScript spend and carries the sequencer pubkey.
///
/// Bitcoin never interprets the witness of a segwit v2+ or non-32-byte v1 output (P2A included),
/// so these spends need no signature. A leaf-version check cannot catch them; only checking that
/// the spent output is a native P2TR output does. The carriers are non-standard, so they are
/// mined directly with `generateblock`. A positive control then submits the same tip through a
/// signed P2TR spend.
#[tokio::test(flavor = "multi_thread")]
async fn test_checkpoint_on_unencumbered_prevout_is_ignored() {
    let Setup {
        harness,
        checkpoint: mut checkpoint_harness,
        ..
    } = AsmTestHarnessBuilder::default()
        .with_txindex()
        .build()
        .await;

    // Arrange: one legitimate carrier and one forged carrier per unencumbered program type.
    harness.mine_blocks(3).await.unwrap();
    let (legit_tx, new_tip) = harness
        .build_checkpoint_tx(&checkpoint_harness, vec![])
        .await
        .unwrap();
    let unencumbered_programs = [
        ("segwit v2", WitnessVersion::V2, vec![0x11; 32]),
        ("P2A", WitnessVersion::V1, vec![0x4e, 0x73]),
        ("segwit v1 33-byte", WitnessVersion::V1, vec![0x11; 33]),
    ];
    let mut forged_txs = Vec::new();
    for (name, version, program) in unencumbered_programs {
        let program = WitnessProgram::new(version, &program).expect("valid witness program");
        let forged_tx = harness
            .build_checkpoint_tx_for_tip_on_unencumbered_prevout(
                &checkpoint_harness,
                new_tip,
                vec![],
                ScriptBuf::new_witness_program(&program),
            )
            .await
            .unwrap_or_else(|e| panic!("building the {name} carrier failed: {e}"));
        forged_txs.push(forged_tx);
    }
    let forged_txids: Vec<_> = forged_txs.iter().map(|tx| tx.compute_txid()).collect();

    // Act: mine every forged carrier in one block.
    let forged_block = harness
        .mine_block_with_ordered_txs(&forged_txs)
        .await
        .unwrap();

    // Assert: all forged carriers are on chain, none moved the verified tip.
    let mined: Vec<_> = harness
        .get_block(forged_block)
        .await
        .unwrap()
        .txdata
        .iter()
        .map(|tx| tx.compute_txid())
        .collect();
    for txid in &forged_txids {
        assert!(
            mined.contains(txid),
            "forged carrier {txid} must be mined for the test to mean anything",
        );
    }
    assert!(
        harness.checkpoint_tip_update_logs().unwrap().is_empty(),
        "forged checkpoints must emit no CheckpointTipUpdate log",
    );
    assert_eq!(
        harness.checkpoint_state().unwrap().verified_tip(),
        checkpoint_harness.verified_tip(),
        "forged checkpoints must not advance the verified tip",
    );

    // Positive control: the same tip through a signed P2TR spend is accepted.
    harness.submit_and_mine_tx(&legit_tx).await.unwrap();
    checkpoint_harness.update_verified_tip(new_tip);
    assert_eq!(
        harness.checkpoint_state().unwrap().verified_tip(),
        &new_tip,
        "the signed P2TR checkpoint for the same tip should be accepted",
    );
}
