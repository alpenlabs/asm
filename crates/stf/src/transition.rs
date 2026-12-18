//! The `asm_stf` crate implements the core Anchor State Machine state transition function (STF). It
//! glues together block‐level validation, a set of pluggable subprotocols, and the global chain
//! view into a single deterministic state transition.

use std::collections::BTreeMap;

use bitcoin::{Block, block::Header};
use ssz_types::VariableList;
use strata_asm_common::{
    AnchorState, AsmError, AsmManifest, AsmResult, AsmSpec, AuxData, ChainViewState, SubprotocolId,
    TxInputRef, VerifiedAuxData,
};
use strata_btc_verification::{
    BlockWithWtxids, TxidInclusionProof, check_block_integrity, check_block_integrity_with_wtxids,
};
use strata_identifiers::Buf32;

use crate::{
    group_txs_by_subprotocol,
    manager::SubprotoManager,
    stage::{FinishStage, LoaderStage, ProcessStage},
    tx_filter::group_non_coinbase_txs,
    types::AsmStfOutput,
};

/// Computes the next AnchorState by applying the Anchor State Machine (ASM) state transition
/// function (STF) to the given previous state and new L1 block.
///
/// This function performs the main ASM state transition by validating block integrity (merkle root,
/// witness commitment) and header continuity, loading subprotocols with auxiliary input data,
/// processing protocol-specific transactions, handling inter-protocol communication, and
/// constructing the final state with logs.
pub fn compute_asm_transition<S: AsmSpec>(
    spec: &S,
    pre_state: &AnchorState,
    block: &Block,
    aux_data: &AuxData,
    coinbase_inclusion_proof: Option<&TxidInclusionProof>,
) -> AsmResult<AsmStfOutput> {
    let wtxids_root = check_block_integrity(block, coinbase_inclusion_proof)?;
    let protocol_txs = group_txs_by_subprotocol(pre_state.magic(), block);
    apply_checked_block(
        spec,
        pre_state,
        &block.header,
        protocol_txs,
        wtxids_root,
        aux_data,
    )
}

/// Same as [`compute_asm_transition`], but uses the wtxids that `block` already carries.
pub fn compute_asm_transition_with_wtxids<S: AsmSpec>(
    spec: &S,
    pre_state: &AnchorState,
    block: &BlockWithWtxids,
    aux_data: &AuxData,
    coinbase_inclusion_proof: Option<&TxidInclusionProof>,
) -> AsmResult<AsmStfOutput> {
    let wtxids_root = check_block_integrity_with_wtxids(block, coinbase_inclusion_proof)?;
    let protocol_txs = group_non_coinbase_txs(pre_state.magic(), block.tag_candidates());
    apply_checked_block(
        spec,
        pre_state,
        block.header(),
        protocol_txs,
        wtxids_root,
        aux_data,
    )
}

/// Runs the transition for a block whose body already passed the integrity check, which returned
/// `wtxids_root`: the witness txids root (segwit) or txids root (legacy). `protocol_txs` holds its
/// SPS-50 tagged transactions, grouped by subprotocol.
fn apply_checked_block<S: AsmSpec>(
    spec: &S,
    pre_state: &AnchorState,
    header: &Header,
    protocol_txs: BTreeMap<SubprotocolId, Vec<TxInputRef<'_>>>,
    wtxids_root: Buf32,
    aux_data: &AuxData,
) -> AsmResult<AsmStfOutput> {
    // 0. Prepare compatible working state before loading subprotocols, preserving the parent.
    let pre_state = spec.prepare(pre_state);

    // 1. The caller has already checked the block body against the header.

    // 2. Validate and update PoW header continuity for the new block.
    // This ensures the block header follows proper Bitcoin consensus rules and chain continuity.
    let (mut pow_state, mut history_accumulator) = pre_state.chain_view.clone().into_parts();
    pow_state
        .check_and_update(header)
        .map_err(AsmError::InvalidL1Header)?;

    let verified_aux_data =
        VerifiedAuxData::try_new(aux_data, &pre_state.chain_view.history_accumulator)?;

    // After `check_and_update`, `last_verified_block` points to the block we
    // just validated — i.e. the L1 block whose transactions we are about to
    // feed into subprotocols.
    let current_l1ref = &pow_state.last_verified_block;

    // 3. The caller has already grouped the tagged transactions by subprotocol.

    let mut manager = SubprotoManager::new();

    // 4. LOAD: Initialize each subprotocol in the subproto manager.
    let mut loader = LoaderStage::new(&mut manager, &pre_state);
    spec.call_subprotocols(&mut loader);

    // 5. PROCESS: Feed each subprotocol its filtered transactions for execution.
    // This stage performs the actual state transitions for each subprotocol.
    let mut process_stage =
        ProcessStage::new(&mut manager, &pow_state, protocol_txs, verified_aux_data);
    spec.call_subprotocols(&mut process_stage);

    // 6. FINISH: Allow each subprotocol to process buffered inter-protocol messages.
    // This stage handles cross-protocol communication and finalizes state changes.
    // TODO(STR-2416): probably will have change this to repeat the interproto message
    // processing phase until we have no more messages to deliver, or some
    // bounded number of times
    let mut finish_stage = FinishStage::new(&mut manager, &pow_state.last_verified_block);
    spec.call_subprotocols(&mut finish_stage);

    // 7. Construct the manifest with the logs.
    let (sections, logs) = manager.export_sections_and_logs()?;
    let manifest = AsmManifest::new(
        current_l1ref.height(),
        *current_l1ref.blkid(),
        wtxids_root.into(),
        logs,
    )?;

    // 8. Append the manifest to the history accumulator
    history_accumulator.add_manifest(&manifest)?;

    // Sanity check
    assert_eq!(
        history_accumulator.last_inserted_height(),
        pow_state.last_verified_block.height as u64
    );

    // 9. Construct the final `AnchorState` and output.
    let chain_view = ChainViewState {
        pow_state,
        history_accumulator,
    };
    let state = AnchorState {
        spec_id: S::ID,
        magic: pre_state.magic,
        chain_view,
        sections: VariableList::new(sections).map_err(AsmError::TooManySections)?,
    };
    let output = AsmStfOutput { state, manifest };
    Ok(output)
}
