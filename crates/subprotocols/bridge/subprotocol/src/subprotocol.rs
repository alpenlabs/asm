//! Bridge Subprotocol Implementation
//!
//! This module contains the core subprotocol implementation that integrates
//! with the Strata Anchor State Machine (ASM).

use std::marker::PhantomData;

use strata_asm_bridge_types::BridgeInitConfig;
use strata_asm_common::{
    AsmError, AsmLogEntry, AuxRequestCollector, HeaderVerificationState, MsgRelayer, SectionState,
    SectionStateExt, SectionStateVersion, Subprotocol, SubprotocolId, TxInputRef, VerifiedAuxData,
    logging::{debug, error, info},
};
use strata_asm_logs::ExportExtraDataUpdate;
use strata_asm_proto_bridge_msgs::BridgeIncomingMsg;
use strata_asm_proto_bridge_state::{
    BridgeState, BridgeStateV1, BridgeStateV2, OperatorTable, OperatorTableV1, OperatorTableV2,
};
use strata_asm_proto_bridge_txs::{BRIDGE_SUBPROTOCOL_ID, errors::Mismatch, parser::parse_tx};
use strata_identifiers::L1BlockCommitment;
use tracing::info_span;

use crate::{
    claim::{ClaimV0, ClaimV1, ClaimVersion},
    errors::WithdrawalAssignmentError,
    handler::{handle_parsed_tx, preprocess_parsed_tx},
};

/// Bridge subprotocol implementation, parameterized by the claim version it commits and the
/// layout of its operator table.
///
/// This struct implements the [`Subprotocol`] trait to integrate the bridge functionality
/// with the ASM. It handles Bitcoin deposit processing, operator management, and withdrawal
/// coordination.
///
/// Every released version shares this implementation and differs only in `C` and `T`, so use one
/// of the aliases below rather than naming them at a call site. The subprotocol ID is the same for
/// all of them. The claim version moves the export leaf, and the table layout moves the section
/// version.
#[derive(Debug)]
pub struct BridgeSubproto<C: ClaimVersion, T: OperatorTable>(PhantomData<(C, T)>);

/// The released bridge subprotocol, committing [`OperatorClaimUnlockV0`] export leaves.
///
/// [`OperatorClaimUnlockV0`]: strata_asm_bridge_types::OperatorClaimUnlockV0
pub type BridgeSubprotoV1 = BridgeSubproto<ClaimV0, OperatorTableV1>;

/// The successor bridge subprotocol, committing [`OperatorClaimUnlockV1`] export leaves.
///
/// Switching to it moves every subsequent leaf, so it is reached through a spec activation
/// rather than by changing what an already-released ruleset invokes.
///
/// [`OperatorClaimUnlockV1`]: strata_asm_bridge_types::OperatorClaimUnlockV1
pub type BridgeSubprotoV2 = BridgeSubproto<ClaimV1, OperatorTableV1>;

/// The bridge subprotocol that tracks operator stakes per covenant, and assigns withdrawals to an
/// operator picked by stake instead of starting from the oldest deposit.
///
/// A spec that switches to it has to migrate the bridge section with
/// `BridgeStateV2::from(BridgeStateV1)`. The bridge nodes have to follow the same exit rules
/// before a chain activates such a spec. Otherwise they and the ASM disagree on the current
/// covenant, and the ASM rejects deposits that the nodes accepted.
///
/// The nodes also have to expect a deposit to back a second withdrawal, after the first one expired
/// and moved to another deposit.
pub type BridgeSubprotoV3 = BridgeSubproto<ClaimV1, OperatorTableV2>;

/// Decodes a bridge section of any released layout, and returns it in the newest one.
///
/// A section in the old layout is converted in memory only, so the stored state keeps its bytes.
///
/// For readers that look at states from both sides of a spec activation, such as RPC handlers. A
/// spec decodes the one layout it expects instead.
pub fn decode_bridge_section(section: &SectionState) -> Result<BridgeStateV2, AsmError> {
    if section.version == OperatorTableV1::SECTION_VERSION {
        // `BridgeSubprotoV1` and `BridgeSubprotoV2` both store a `BridgeStateV1`. They differ only
        // in the claims they export, so either one decodes this section.
        let old: BridgeStateV1 = section.try_to_state::<BridgeSubprotoV2>()?;
        return Ok(BridgeStateV2::from(old));
    }
    section.try_to_state::<BridgeSubprotoV3>()
}

impl<C: ClaimVersion, T: OperatorTable> Subprotocol for BridgeSubproto<C, T> {
    const ID: SubprotocolId = BRIDGE_SUBPROTOCOL_ID;
    // The claim version plays no part: the claim shape is an output, not part of the section.
    const STATE_VERSION: SectionStateVersion = T::SECTION_VERSION;

    type State = BridgeState<T>;

    type InitConfig = BridgeInitConfig;

    type Msg = BridgeIncomingMsg;

    fn init(config: &Self::InitConfig) -> Self::State {
        BridgeState::new(config)
    }

    /// Pre-processes transactions to collect auxiliary data requests.
    ///
    /// This function runs before the main transaction processing to identify and request
    /// any auxiliary data needed for verification.
    fn pre_process_txs(
        state: &Self::State,
        txs: &[TxInputRef<'_>],
        collector: &mut AuxRequestCollector,
    ) {
        // Pre-Process each transaction
        for tx in txs {
            // Parse transaction to extract structured data, then handle the preprocess transaction
            // to get the auxiliary requests. Transactions that are not directly processed by the
            // bridge subprotocol (e.g. `DepositRequest`, `Commit`) or are otherwise unparseable
            // are silently skipped.
            if let Some(parsed_tx) = parse_tx(tx) {
                preprocess_parsed_tx(parsed_tx, state, collector);
            }
        }
    }

    /// Processes transactions and reassigns expired assignments.
    ///
    /// The function follows a two-phase approach:
    /// 1. **Transaction processing**: Handles incoming bridge transactions
    /// 2. **Post-processing**: Reassigns any expired assignments to new operators
    ///
    /// The order is load-bearing. The reassignment pass counts an assignment as expired once the
    /// current height reaches its deadline, so running it first would rotate the assignment away
    /// from an operator whose fulfillment confirms in that very block. Processing transactions
    /// first makes the deadline height fulfillable: the fulfillment removes the assignment, and
    /// the pass never sees it. An operator therefore gets the full window its deadline promises,
    /// and cannot lose the claim to a race it has no way to win.
    ///
    /// # Panics
    ///
    /// **CRITICAL**: This function panics if expired assignment reassignment fails, as this
    /// indicates a violation of the bridge's 1/N honesty assumption. The bridge protocol assumes at
    /// least one honest operator remains active to fulfill withdrawals. Failure to reassign
    /// expired assignments means no honest operators are available, representing an
    /// unrecoverable protocol breach that poses significant risk of fund loss.
    fn process_txs(
        state: &mut Self::State,
        txs: &[TxInputRef<'_>],
        header_vs: &HeaderVerificationState,
        verified_aux_data: &VerifiedAuxData,
        relayer: &mut impl MsgRelayer,
    ) {
        // Process each transaction
        for tx in txs {
            // Parse transaction to extract structured data (deposit/withdrawal info)
            // then handle the parsed transaction to update state and emit events.
            // Transactions that are not directly processed by the bridge subprotocol
            // (e.g. `DepositRequest`, `Commit`) or are otherwise unparseable are silently skipped.
            let Some(parsed_tx) = parse_tx(tx) else {
                continue;
            };
            // Disabled in the guest (no subscriber), so the txid is never computed there.
            let _span = info_span!("asm.bridge.tx", txid = %tx.tx().compute_txid()).entered();
            match handle_parsed_tx::<C>(state, parsed_tx, verified_aux_data, relayer) {
                // `handle_parsed_tx` already emits a type-specific info log on success, so this
                // is only a coarse trace marker.
                Ok(()) => debug!("Processed bridge tx"),
                Err(e) => error!(error = %e, "Failed to process bridge tx"),
            }
        }

        // After processing all transactions, reassign expired assignments
        match state.reassign_expired_assignments(&header_vs.last_verified_block) {
            Ok(reassigned) => {
                // Only log when something actually happened, to avoid a line every block.
                if let Some(first) = reassigned.first() {
                    info!(
                        count = reassigned.len(),
                        l1_height = header_vs.last_verified_block.height(),
                        // Uniform across the batch: all entries get the same new deadline.
                        fulfillment_deadline = first.fulfillment_deadline(),
                        "Reassigned expired withdrawal assignments",
                    );
                    for assignment in &reassigned {
                        info!(
                            deposit_idx = assignment.deposit_idx(),
                            operator_idx = assignment.current_assignee(),
                            "Reassigned withdrawal to new operator",
                        );
                    }
                }
            }
            Err(e) => {
                // PANIC: Failure to reassign expired assignments indicates a violation of the
                // bridge's fundamental 1/N honesty assumption. This means no operators remain
                // available to fulfill withdrawals, representing an unrecoverable protocol breach
                // that poses significant risk of fund loss.
                error!(
                    l1_height = header_vs.last_verified_block.height(),
                    error = %e,
                    "Failed to reassign expired assignments; 1/N honesty assumption violated"
                );
                panic!("Failed to reassign expired assignments {e}");
            }
        }

        // Publish the accumulated proof of work as the bridge container's export `extra_data`,
        // so downstream consumers can read the verified L1 work directly from the export state.
        let accumulated_pow = header_vs.total_accumulated_pow().to_le_bytes();
        let extra_data_log = ExportExtraDataUpdate::new(BRIDGE_SUBPROTOCOL_ID, accumulated_pow);
        relayer.emit_log(
            AsmLogEntry::from_log(&extra_data_log)
                .expect("export extra data log encoding is infallible for fixed-size SSZ"),
        );
    }

    /// Processes incoming bridge messages
    ///
    /// This function handles messages sent to the bridge subprotocol. Currently processes:
    ///
    /// - **`DispatchWithdrawal`**: Assigns each withdrawal to an operator and a deposit, as set by
    ///   the [`AssignmentPolicy`](strata_asm_proto_bridge_state::AssignmentPolicy) of `T`.
    ///
    /// # Panics
    ///
    /// **CRITICAL**: This function panics if withdrawal assignment creation fails, as this
    /// indicates one of two catastrophic system failures:
    ///
    /// 1. **1/N Honest Assumption Violated**: No honest operators remain active, breaking the
    ///    fundamental security assumption of the bridge protocol
    /// 2. **Peg Mechanism Failure**: The bridge's peg to Bitcoin has been compromised, potentially
    ///    due to operator collusion or critical implementation bugs
    ///
    /// Both conditions represent unrecoverable protocol violations where continued operation
    /// poses significant risk of fund loss.
    fn process_msgs(state: &mut Self::State, msgs: &[Self::Msg], l1ref: &L1BlockCommitment) {
        for msg in msgs {
            match msg {
                BridgeIncomingMsg::DispatchWithdrawal(payload) => {
                    // Decompose the batch intent into per-denomination intents, then for each one
                    // create an assignment, log it, and insert it (consuming the deposit that
                    // backs it). A non-decomposable amount (not a whole multiple of the
                    // denomination) surfaces here as an amount mismatch.
                    let denomination = *state.denomination();
                    let result = payload
                        .decompose(denomination)
                        .ok_or_else(|| {
                            WithdrawalAssignmentError::DepositWithdrawalAmountMismatch(Mismatch {
                                expected: denomination.to_sat(),
                                got: payload.amt().to_sat(),
                            })
                        })
                        .and_then(|intents| {
                            for intent in intents {
                                let assignment =
                                    state.create_withdrawal_assignment(&intent, l1ref)?;
                                info!(
                                    deposit_idx = assignment.deposit_idx(),
                                    assignee = assignment.current_assignee(),
                                    amount_sat = assignment.withdrawal_output().amt().to_sat(),
                                    fulfillment_deadline = assignment.fulfillment_deadline(),
                                    selected_operator = %intent.selected_operator(),
                                    "Created withdrawal assignment",
                                );
                                state.insert_withdrawal_assignment(assignment);
                            }
                            Ok(())
                        });
                    if let Err(e) = result {
                        // PANIC: Withdrawal assignment failure indicates catastrophic system
                        // compromise.
                        error!(
                            l1_height = l1ref.height(),
                            error = %e,
                            "Failed to create withdrawal assignment"
                        );
                        panic!("Failed to create withdrawal assignment: {e}",);
                    }
                }
                BridgeIncomingMsg::UpdateOperatorSet(payload) => {
                    let add_members = &payload.add_members;
                    let remove_members = &payload.remove_members;
                    info!(
                        added = add_members.len(),
                        removed = remove_members.len(),
                        "Applying operator set update from admin subprotocol",
                    );
                    state.apply_operator_set_update(add_members, remove_members);
                }

                BridgeIncomingMsg::UpdateSafeHarborAddress(address) => {
                    // Only claim success when the update actually applied; rejection (safe harbor
                    // already activated) is warned inside `update_safe_harbor_address`.
                    if state.update_safe_harbor_address(address.clone()) {
                        info!("Updated safe harbor address from admin subprotocol");
                    }
                }

                BridgeIncomingMsg::Defcon(_) => {
                    state.activate_safe_harbor();
                    info!(
                        active_address = ?state.safe_harbor().address(),
                        "Activated safe harbor on Defcon signal from admin subprotocol"
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use strata_asm_bridge_types::{SafeHarborAddress, WithdrawalIntent};
    use strata_asm_common::{
        AsmError, HeaderVerificationState, SectionState, SectionStateExt, Subprotocol,
    };
    use strata_asm_logs::DepositLog;
    use strata_asm_proto_bridge_msgs::{BridgeIncomingMsg, DefconPayload};
    use strata_asm_proto_bridge_state::{BridgeStateV1, BridgeStateV2, OperatorTable};
    use strata_asm_proto_bridge_txs::{
        deposit_request::DrtHeaderAux,
        test_utils::{create_drt_takeback_witness, parse_sps50_tx},
    };
    use strata_btc_types::BitcoinAmount;
    use strata_identifiers::L1BlockCommitment;
    use strata_test_utils_arb::ArbitraryGenerator;

    use super::{BridgeSubprotoV1, BridgeSubprotoV2, BridgeSubprotoV3, decode_bridge_section};
    use crate::test_utils::{
        MockMsgRelayer, add_deposits, create_test_state, create_verified_aux_data,
        setup_deposit_tx_test,
    };

    /// Counts the [`DepositLog`]s emitted through `relayer`.
    fn deposit_log_count(relayer: &MockMsgRelayer) -> usize {
        relayer
            .logs()
            .iter()
            .filter(|log| log.try_into_log::<DepositLog>().is_ok())
            .count()
    }

    /// The claim version moves the export leaf, not the section. Both versions must therefore
    /// keep the same subprotocol ID and schema version, so that a spec activation between them
    /// needs no state migration and the section stays decodable under either.
    #[test]
    fn claim_versions_share_the_section_identity() {
        assert_eq!(BridgeSubprotoV1::ID, BridgeSubprotoV2::ID);
        assert_eq!(
            BridgeSubprotoV1::STATE_VERSION,
            BridgeSubprotoV2::STATE_VERSION
        );
    }

    #[test]
    fn decode_bridge_section_reads_every_layout() {
        let (state, _privkeys) = create_test_state();
        let newest =
            SectionState::from_state::<BridgeSubprotoV3>(&BridgeStateV2::from(state.clone()))
                .unwrap();

        for section in [
            SectionState::from_state::<BridgeSubprotoV1>(&state).unwrap(),
            SectionState::from_state::<BridgeSubprotoV2>(&state).unwrap(),
            newest.clone(),
        ] {
            let decoded = decode_bridge_section(&section).unwrap();
            let encoded = SectionState::from_state::<BridgeSubprotoV3>(&decoded).unwrap();
            assert_eq!(encoded, newest);
        }

        let mut unknown = newest;
        unknown.version = 2;
        assert!(matches!(
            decode_bridge_section(&unknown),
            Err(AsmError::SectionVersionMismatch { actual: 2, .. })
        ));
    }

    /// The safe harbor must start deactivated so it has no effect until the
    /// admin subprotocol explicitly triggers a defcon signal.
    #[test]
    fn safe_harbor_starts_deactivated() {
        let (state, _privkeys) = create_test_state();
        assert!(!state.safe_harbor().is_activated());
        assert_eq!(state.safe_harbor().active_address(), None);
    }

    #[test]
    fn process_msgs_update_safe_harbor_address() {
        let (mut state, _privkeys) = create_test_state();
        let l1ref: L1BlockCommitment = ArbitraryGenerator::new().generate();

        let new_address: SafeHarborAddress = ArbitraryGenerator::new().generate();
        let msgs = vec![BridgeIncomingMsg::UpdateSafeHarborAddress(
            new_address.clone(),
        )];
        BridgeSubprotoV1::process_msgs(&mut state, &msgs, &l1ref);

        assert_eq!(state.safe_harbor().address(), &new_address);
        // Address updates alone must not activate the safe harbor.
        assert!(!state.safe_harbor().is_activated());
    }

    /// A `DispatchWithdrawal` for `N * denomination` must decompose into `N` assignments, each
    /// consuming one deposit.
    #[test]
    fn process_msgs_dispatch_withdrawal_creates_assignments() {
        let (mut state, _privkeys) = create_test_state();
        let l1ref: L1BlockCommitment = ArbitraryGenerator::new().generate();

        add_deposits(&mut state, 5);

        let mut intent: WithdrawalIntent = ArbitraryGenerator::new().generate();
        intent.amt = BitcoinAmount::try_from(state.denomination().to_sat() * 3)
            .expect("test amount must be within the Bitcoin money supply");

        let msgs = vec![BridgeIncomingMsg::DispatchWithdrawal(intent)];
        BridgeSubprotoV1::process_msgs(&mut state, &msgs, &l1ref);

        assert_eq!(state.assignments().len(), 3);
        assert_eq!(state.unassigned_deposits().len(), 2);
    }

    /// A `DispatchWithdrawal` whose amount is not a whole multiple of the denomination cannot be
    /// decomposed. This surfaces as an amount mismatch and, per the peg-safety contract, panics.
    #[test]
    #[should_panic(expected = "Failed to create withdrawal assignment")]
    fn process_msgs_dispatch_non_multiple_amount_panics() {
        let (mut state, _privkeys) = create_test_state();
        let l1ref: L1BlockCommitment = ArbitraryGenerator::new().generate();

        let mut intent: WithdrawalIntent = ArbitraryGenerator::new().generate();
        intent.amt = BitcoinAmount::try_from(state.denomination().to_sat() + 1)
            .expect("test amount must be within the Bitcoin money supply");

        let msgs = vec![BridgeIncomingMsg::DispatchWithdrawal(intent)];
        BridgeSubprotoV1::process_msgs(&mut state, &msgs, &l1ref);
    }

    /// After processing transactions, `process_txs` reassigns every assignment whose deadline has
    /// passed as of the last verified block, refreshing each to the new deadline.
    #[test]
    fn process_txs_reassigns_expired_assignments() {
        let (mut state, _privkeys) = create_test_state();

        // Anchor the assignments at height 0 so their deadline is the assignment duration (144).
        let creation_block = L1BlockCommitment::new(0, ArbitraryGenerator::new().generate());
        add_deposits(&mut state, 3);
        for _ in 0..3 {
            let mut intent: WithdrawalIntent = ArbitraryGenerator::new().generate();
            intent.amt = *state.denomination();
            let assignment = state
                .create_withdrawal_assignment(&intent, &creation_block)
                .expect("creating an assignment for a matching deposit should succeed");
            state.insert_withdrawal_assignment(assignment);
        }

        // Advance well past the deadline so every assignment is expired — only
        // `last_verified_block` matters to `process_txs`.
        let current_height: u32 = 500;
        let mut header_vs = HeaderVerificationState::default();
        header_vs.last_verified_block =
            L1BlockCommitment::new(current_height, ArbitraryGenerator::new().generate());

        let aux_data = create_verified_aux_data(vec![]);
        let mut relayer = MockMsgRelayer::default();
        BridgeSubprotoV1::process_txs(&mut state, &[], &header_vs, &aux_data, &mut relayer);

        // Reassignment refreshes each deadline to `current_height + assignment_duration`.
        let expected_deadline = current_height + 144;
        assert_eq!(state.assignments().len(), 3);
        for assignment in state.assignments().assignments() {
            assert_eq!(assignment.fulfillment_deadline(), expected_deadline);
        }
    }

    /// A deposit-shaped sweep of a DRT through the depositor's takeback leaf must leave the bridge
    /// state untouched and emit no deposit log, so the index it names stays free for the
    /// operators' key-path deposit of the same DRT.
    ///
    /// This is a synthetic subprotocol-level test: the sweep is the honest deposit with only the
    /// witness of input 0 swapped for a takeback spend, and each is fed to `process_txs` on its
    /// own.
    #[test]
    fn process_txs_ignores_takeback_sweep_and_keeps_deposit_idx_free() {
        let (mut state, operators) = create_test_state();
        let drt_aux: DrtHeaderAux = ArbitraryGenerator::new().generate();
        let (aux_data, info, deposit_tx) = setup_deposit_tx_test(
            &drt_aux,
            *state.denomination(),
            state.recovery_delay(),
            &operators,
        );
        let deposit_idx = info.header_aux().deposit_idx();

        let mut sweep_tx = deposit_tx.clone();
        sweep_tx.input[0].witness = create_drt_takeback_witness(
            &drt_aux,
            state.operators().current_agg_key(),
            state.recovery_delay(),
        );

        let header_vs = HeaderVerificationState::default();

        // `BridgeStateV1` has no `PartialEq`; its `Debug` output covers every field.
        let state_before = format!("{state:?}");
        let mut relayer = MockMsgRelayer::default();
        BridgeSubprotoV1::process_txs(
            &mut state,
            &[parse_sps50_tx(&sweep_tx)],
            &header_vs,
            &aux_data,
            &mut relayer,
        );
        assert_eq!(
            format!("{state:?}"),
            state_before,
            "sweep must not touch state"
        );
        assert_eq!(
            deposit_log_count(&relayer),
            0,
            "sweep must not credit a deposit"
        );
        assert!(state.unassigned_deposits().get(deposit_idx).is_none());

        let mut relayer = MockMsgRelayer::default();
        BridgeSubprotoV1::process_txs(
            &mut state,
            &[parse_sps50_tx(&deposit_tx)],
            &header_vs,
            &aux_data,
            &mut relayer,
        );
        assert_eq!(
            deposit_log_count(&relayer),
            1,
            "honest deposit must be credited"
        );
        assert!(state.unassigned_deposits().get(deposit_idx).is_some());
    }

    /// A deposit naming an index with a live assignment is ignored, even when it is a valid
    /// key-path spend, and the next dispatch still succeeds. Once the assignment is gone the
    /// index is accepted again.
    ///
    /// Synthetic: the operators' own deposit is replayed through `process_txs`, standing in for
    /// any N/N-signed deposit that names an assigned index (an operator bug, or a takeback sweep
    /// confirmed before the key-path rule applied). Without the check, the replay would be
    /// admitted and the next dispatch would panic on the duplicate assignment.
    #[test]
    fn process_txs_ignores_deposit_at_assigned_idx() {
        let (mut state, operators) = create_test_state();
        let drt_aux: DrtHeaderAux = ArbitraryGenerator::new().generate();
        let (aux_data, info, deposit_tx) = setup_deposit_tx_test(
            &drt_aux,
            *state.denomination(),
            state.recovery_delay(),
            &operators,
        );
        let deposit_idx = info.header_aux().deposit_idx();
        let header_vs = HeaderVerificationState::default();
        let l1ref: L1BlockCommitment = ArbitraryGenerator::new().generate();
        let dispatch_one = |state: &mut BridgeStateV1| {
            let mut intent: WithdrawalIntent = ArbitraryGenerator::new().generate();
            intent.amt = *state.denomination();
            let msgs = vec![BridgeIncomingMsg::DispatchWithdrawal(intent)];
            BridgeSubprotoV1::process_msgs(state, &msgs, &l1ref);
        };

        // 1. The deposit lands and a withdrawal assigns it.
        let mut relayer = MockMsgRelayer::default();
        let txs = [parse_sps50_tx(&deposit_tx)];
        BridgeSubprotoV1::process_txs(&mut state, &txs, &header_vs, &aux_data, &mut relayer);
        dispatch_one(&mut state);
        assert!(state.assignments().get(deposit_idx).is_some());
        assert_eq!(state.unassigned_deposits().len(), 0);

        // 2. A second deposit at the assigned index is ignored.
        let state_before = format!("{state:?}");
        let mut relayer = MockMsgRelayer::default();
        BridgeSubprotoV1::process_txs(&mut state, &txs, &header_vs, &aux_data, &mut relayer);
        assert_eq!(format!("{state:?}"), state_before, "state must not change");
        assert_eq!(
            deposit_log_count(&relayer),
            0,
            "deposit must not be credited"
        );

        // 3. The next dispatch consumes a fresh deposit instead of panicking.
        add_deposits(&mut state, 1);
        dispatch_one(&mut state);
        assert_eq!(state.assignments().len(), 2);
        assert_eq!(state.unassigned_deposits().len(), 0);

        // 4. Once the assignment is removed (as fulfillment does), the index carries no state and
        //    is free again.
        state
            .remove_assignment(deposit_idx)
            .expect("assignment for the deposit is live");
        let mut relayer = MockMsgRelayer::default();
        BridgeSubprotoV1::process_txs(&mut state, &txs, &header_vs, &aux_data, &mut relayer);
        assert_eq!(deposit_log_count(&relayer), 1);
        assert!(state.unassigned_deposits().get(deposit_idx).is_some());
    }

    #[test]
    fn process_msgs_defcon_activates_safe_harbor() {
        let (mut state, _privkeys) = create_test_state();
        let l1ref: L1BlockCommitment = ArbitraryGenerator::new().generate();

        let msgs = vec![BridgeIncomingMsg::Defcon(DefconPayload::default())];
        BridgeSubprotoV1::process_msgs(&mut state, &msgs, &l1ref);

        assert!(state.safe_harbor().is_activated());
        assert_eq!(
            state.safe_harbor().active_address(),
            Some(state.safe_harbor().address())
        );
    }

    /// Once the safe harbor is activated, the address must be frozen so
    /// bridge nodes see a single sweep destination. Allowing it to change
    /// mid-sweep would split funds across two addresses with no coherent
    /// destination for the bridge node to drive the rest of the sweep to.
    #[test]
    fn process_msgs_update_after_activation_is_rejected() {
        let (mut state, _privkeys) = create_test_state();
        let l1ref: L1BlockCommitment = ArbitraryGenerator::new().generate();

        let original_address = state.safe_harbor().address().clone();

        let rejected_address: SafeHarborAddress = ArbitraryGenerator::new().generate();
        let msgs = vec![
            BridgeIncomingMsg::Defcon(DefconPayload::default()),
            BridgeIncomingMsg::UpdateSafeHarborAddress(rejected_address),
        ];
        BridgeSubprotoV1::process_msgs(&mut state, &msgs, &l1ref);

        assert!(state.safe_harbor().is_activated());
        // Address must be unchanged from before the rejected update.
        assert_eq!(state.safe_harbor().address(), &original_address);
        assert_eq!(
            state.safe_harbor().active_address(),
            Some(&original_address)
        );
    }
}
