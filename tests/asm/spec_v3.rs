//! Spec 3 migrates the bridge to per-covenant operator stakes when it activates.
#![allow(
    unused_crate_dependencies,
    reason = "dependencies shared across integration tests"
)]

use integration_tests::harness::{
    admin::{asm_stf_vk_update, operator_set_update, submit_and_activate},
    bridge::{
        build_withdrawal_fulfillment_tx, submit_unstake_tx, submit_withdrawal_fulfillment_tx,
        BridgeExt, DepositRequest,
    },
    checkpoint::CheckpointExt,
    test_harness::{AsmTestHarness, AsmTestHarnessBuilder, Setup},
};
use strata_asm_bridge_types::{OperatorIdx, OperatorSelection};
use strata_asm_common::{AsmSpec, SectionState, SectionStateExt, Subprotocol};
use strata_asm_proto_bridge::{
    BridgeSubprotoV1, BridgeSubprotoV3, CovenantIdx, OperatorClaimUnlockV1, OperatorTable,
};
use strata_asm_proto_bridge_txs::BRIDGE_SUBPROTOCOL_ID;
use strata_asm_spec::{StrataAsmSpec, StrataAsmSpecV3};
use strata_asm_worker::ExecutionRegistry;
use strata_identifiers::Buf32;
use strata_predicate::PredicateKey;

fn execution_registry() -> ExecutionRegistry {
    let mut registry = ExecutionRegistry::default();
    registry
        .register(PredicateKey::always_accept(), StrataAsmSpec)
        .unwrap();
    // This harness tests native execution authority, not receipt verification.
    registry
        .register(PredicateKey::never_accept(), StrataAsmSpecV3::new(None))
        .unwrap();
    registry
}

/// Returns the spec that produced the latest state, together with that state's bridge section.
fn latest_bridge_section(harness: &AsmTestHarness) -> (u16, SectionState) {
    let (_, state) = harness.get_latest_asm_state().unwrap().unwrap();
    let section = state.find_section(BRIDGE_SUBPROTOCOL_ID).unwrap().clone();
    (state.spec_id, section)
}

fn assignee(harness: &AsmTestHarness, deposit_idx: u32) -> OperatorIdx {
    harness
        .bridge_state()
        .unwrap()
        .assignments()
        .get(deposit_idx)
        .expect("deposit should be assigned")
        .current_assignee()
}

fn assignable(harness: &AsmTestHarness, covenant_idx: CovenantIdx) -> Vec<OperatorIdx> {
    harness
        .bridge_state()
        .unwrap()
        .operators()
        .assignable_operators(covenant_idx)
        .expect("covenant should exist")
        .active_indices()
        .collect()
}

/// Deposits and assignments made under spec 0 stay usable under spec 3, and operators then leave
/// covenants one at a time.
///
/// The harness starts under spec 0. Specs 0 to 2 share the bridge layout, so taking over from any
/// of them migrates it the same way.
#[tokio::test(flavor = "multi_thread")]
async fn spec_v3_migrates_a_live_bridge_and_tracks_stakes_per_covenant() {
    let Setup {
        harness,
        admin: mut admin_ctx,
        bridge: ctx,
        checkpoint: mut checkpoint_harness,
        ..
    } = AsmTestHarnessBuilder::default()
        .with_execution_registry(execution_registry)
        .with_txindex()
        .build()
        .await;
    let denomination = ctx.denomination().to_sat();

    // Under spec 0: two deposits, the first one assigned to operator 1.
    harness.submit_deposits(&ctx, 2).await.unwrap();
    harness
        .submit_checkpoint_with_withdrawal_intents(
            &mut checkpoint_harness,
            &[(denomination, OperatorSelection::specific(1))],
        )
        .await
        .unwrap();
    assert_eq!(assignee(&harness, 0), 1);

    // Spec 0 still executes the block that enacts the upgrade.
    submit_and_activate(
        &harness,
        &mut admin_ctx,
        asm_stf_vk_update(PredicateKey::never_accept()),
    )
    .await;
    let (spec_id, section) = latest_bridge_section(&harness);
    assert_eq!(spec_id, StrataAsmSpec::ID);
    assert_eq!(section.version, BridgeSubprotoV1::STATE_VERSION);
    let before = harness.bridge_state().unwrap();

    // The next block is empty, so the migration is the only change to the bridge.
    harness.mine_block(None).await.unwrap();
    let (spec_id, section) = latest_bridge_section(&harness);
    assert_eq!(spec_id, StrataAsmSpecV3::ID);
    assert_eq!(
        section,
        SectionState::from_state::<BridgeSubprotoV3>(&before).unwrap()
    );
    // Assigning deposit 0 took it out of the unassigned deposit table.
    assert_eq!(
        harness.bridge_state().unwrap().unassigned_deposits().len(),
        1
    );
    assert_eq!(assignable(&harness, 0), [0, 1, 2]);

    // The assignment made under spec 0 is fulfilled under spec 3.
    assert_eq!(assignee(&harness, 0), 1);
    submit_withdrawal_fulfillment_tx(&harness, 0).await.unwrap();
    let claim = OperatorClaimUnlockV1::new(0, Buf32::from(ctx.operator_pubkeys()[1]));
    assert!(harness
        .moho_context
        .find_export_entry(BRIDGE_SUBPROTOCOL_ID, &claim.compute_hash())
        .is_some());

    // The admin removes operator 2. The others form a new covenant, but operator 2 can still be
    // assigned withdrawals from the old one.
    submit_and_activate(
        &harness,
        &mut admin_ctx,
        operator_set_update(vec![], vec![2]),
    )
    .await;
    assert_eq!(assignable(&harness, 0), [0, 1, 2]);
    assert_eq!(assignable(&harness, 1), [0, 1]);

    // Operator 0 unstakes from the old covenant and stays in the current one.
    let current = harness
        .bridge_state()
        .unwrap()
        .operators()
        .current_agg_key();
    submit_unstake_tx(&harness, 0, ctx.operator_privkeys())
        .await
        .unwrap();
    assert_eq!(assignable(&harness, 0), [1, 2]);
    assert_eq!(assignable(&harness, 1), [0, 1]);
    let state = harness.bridge_state().unwrap();
    assert_eq!(state.operators().covenants().len(), 2);
    assert_eq!(state.operators().current_agg_key(), current);

    // The new covenant takes deposits.
    harness
        .submit_deposit(&ctx.without_operator(2), 2, &DepositRequest::random())
        .await
        .unwrap();
    let state = harness.bridge_state().unwrap();
    assert_eq!(
        state.unassigned_deposits().get(2).unwrap().covenant_idx(),
        1
    );

    // The oldest deposit left is from the old covenant, so the removed operator can serve it.
    harness
        .submit_checkpoint_with_withdrawal_intents(
            &mut checkpoint_harness,
            &[(denomination, OperatorSelection::specific(2))],
        )
        .await
        .unwrap();
    assert_eq!(assignee(&harness, 1), 2);
}

/// An operator that unstaked under the old rules left every covenant, and the migration must not
/// bring it back. The first spec 3 block also carries a fulfillment, so it migrates the bridge and
/// runs the new rules on it at once.
#[tokio::test(flavor = "multi_thread")]
async fn spec_v3_keeps_earlier_exits_and_processes_its_first_block() {
    let Setup {
        harness,
        admin: mut admin_ctx,
        bridge: ctx,
        checkpoint: mut checkpoint_harness,
        ..
    } = AsmTestHarnessBuilder::default()
        .with_execution_registry(execution_registry)
        .with_txindex()
        .build()
        .await;
    let denomination = ctx.denomination().to_sat();

    // Under spec 0: two deposits, the first one assigned to operator 1.
    harness.submit_deposits(&ctx, 2).await.unwrap();
    harness
        .submit_checkpoint_with_withdrawal_intents(
            &mut checkpoint_harness,
            &[(denomination, OperatorSelection::specific(1))],
        )
        .await
        .unwrap();
    assert_eq!(assignee(&harness, 0), 1);

    // Operator 2 unstakes, and the others form a new covenant.
    submit_unstake_tx(&harness, 2, ctx.operator_privkeys())
        .await
        .unwrap();
    let state = harness.bridge_state().unwrap();
    assert_eq!(state.operators().covenants().len(), 2);
    assert!(!state.operators().is_active(2));

    // Building the fulfillment mines a block, so do it before the upgrade.
    let fulfillment_tx = build_withdrawal_fulfillment_tx(&harness, 0).await.unwrap();
    submit_and_activate(
        &harness,
        &mut admin_ctx,
        asm_stf_vk_update(PredicateKey::never_accept()),
    )
    .await;
    assert_eq!(latest_bridge_section(&harness).0, StrataAsmSpec::ID);

    harness.submit_and_mine_tx(&fulfillment_tx).await.unwrap();
    let (spec_id, section) = latest_bridge_section(&harness);
    assert_eq!(spec_id, StrataAsmSpecV3::ID);
    assert_eq!(section.version, BridgeSubprotoV3::STATE_VERSION);

    // The fulfillment was accepted, under the claim format of the new rules.
    let state = harness.bridge_state().unwrap();
    assert!(state.assignments().get(0).is_none());
    let claim = OperatorClaimUnlockV1::new(0, Buf32::from(ctx.operator_pubkeys()[1]));
    assert!(harness
        .moho_context
        .find_export_entry(BRIDGE_SUBPROTOCOL_ID, &claim.compute_hash())
        .is_some());

    // Operator 2 is still out of both covenants, and the open deposit is still there.
    assert_eq!(assignable(&harness, 0), [0, 1]);
    assert_eq!(assignable(&harness, 1), [0, 1]);
    assert!(state.unassigned_deposits().get(1).is_some());

    // A withdrawal from the old covenant that asks for operator 2 goes to someone else.
    harness
        .submit_checkpoint_with_withdrawal_intents(
            &mut checkpoint_harness,
            &[(denomination, OperatorSelection::specific(2))],
        )
        .await
        .unwrap();
    assert_ne!(assignee(&harness, 1), 2);
}

/// Under spec 3 a withdrawal is not tied to the oldest deposit. A new one skips deposits its
/// operator cannot serve, and an expired one leaves a deposit that nobody can serve any more.
#[tokio::test(flavor = "multi_thread")]
async fn spec_v3_assigns_around_deposits_an_operator_cannot_serve() {
    let Setup {
        harness,
        admin: mut admin_ctx,
        bridge: ctx,
        checkpoint: mut checkpoint_harness,
        ..
    } = AsmTestHarnessBuilder::default()
        .with_execution_registry(execution_registry)
        .with_txindex()
        .build()
        .await;
    let denomination = ctx.denomination().to_sat();

    // Deposit 0 is locked to operators 0 to 2, and deposits 1 and 2 to operators 0 and 1.
    harness.submit_deposits(&ctx, 1).await.unwrap();
    submit_and_activate(
        &harness,
        &mut admin_ctx,
        asm_stf_vk_update(PredicateKey::never_accept()),
    )
    .await;
    submit_and_activate(
        &harness,
        &mut admin_ctx,
        operator_set_update(vec![], vec![2]),
    )
    .await;
    for deposit_idx in [1, 2] {
        harness
            .submit_deposit(
                &ctx.without_operator(2),
                deposit_idx,
                &DepositRequest::random(),
            )
            .await
            .unwrap();
    }

    // Operator 0 leaves the old covenant, so it gets deposit 1 although deposit 0 is older.
    // Operator 2 is only in the old covenant, so it gets deposit 0.
    submit_unstake_tx(&harness, 0, ctx.operator_privkeys())
        .await
        .unwrap();
    harness
        .submit_checkpoint_with_withdrawal_intents(
            &mut checkpoint_harness,
            &[
                (denomination, OperatorSelection::specific(0)),
                (denomination, OperatorSelection::specific(2)),
            ],
        )
        .await
        .unwrap();
    assert_eq!(assignee(&harness, 1), 0);
    assert_eq!(assignee(&harness, 0), 2);
    let state = harness.bridge_state().unwrap();
    let output = state.assignments().get(0).unwrap().withdrawal_output();
    let deadline = state.assignments().get(0).unwrap().fulfillment_deadline();

    // The others leave the old covenant too. Nobody can serve deposit 0 now.
    for operator_idx in [1, 2] {
        submit_unstake_tx(&harness, operator_idx, ctx.operator_privkeys())
            .await
            .unwrap();
    }
    assert!(assignable(&harness, 0).is_empty());

    // Mine up to the deadline, which both assignments share.
    let height = harness.get_latest_asm_state().unwrap().unwrap().0.height();
    harness
        .mine_blocks((deadline - height) as usize)
        .await
        .unwrap();

    // The withdrawal moved from deposit 0 to deposit 2, and deposit 0 is unassigned again. The
    // other withdrawal got the same deposit again, with the operator that had not tried it.
    let state = harness.bridge_state().unwrap();
    assert!(state.assignments().get(0).is_none());
    assert!(state.unassigned_deposits().get(0).is_some());
    let moved = state.assignments().get(2).unwrap();
    assert_eq!(moved.withdrawal_output(), output);
    assert_eq!(assignee(&harness, 1), 1);
    let deposits: Vec<_> = state.deposits().iter().map(|entry| entry.idx()).collect();
    assert_eq!(deposits, [0, 1, 2]);

    // The new operator can fulfill it.
    let operator = ctx.operator_pubkeys()[moved.current_assignee() as usize];
    submit_withdrawal_fulfillment_tx(&harness, 2).await.unwrap();
    let claim = OperatorClaimUnlockV1::new(2, Buf32::from(operator));
    assert!(harness
        .moho_context
        .find_export_entry(BRIDGE_SUBPROTOCOL_ID, &claim.compute_hash())
        .is_some());
}
