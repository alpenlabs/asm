use std::collections::BTreeMap;

use bitcoin::block::Header;
use strata_asm_common::{AnchorState, AsmManifest, AuxData, AuxRequests, TxInputRef};
use strata_btc_verification::{BlockWithWtxids, TxidInclusionProof};
use strata_identifiers::Buf32;
use strata_l1_txfmt::SubprotocolId;

/// Overall input to ASM STF, including opaque aux inputs.
#[derive(Debug)]
pub struct AsmStfInput<'i> {
    pub header: &'i Header,
    pub wtxids_root: Buf32,
    pub aux_data: AuxData,
    pub protocol_txs: BTreeMap<SubprotocolId, Vec<TxInputRef<'i>>>,
}

/// Output of ASM input preprocessing.
#[derive(Debug)]
pub struct AsmPreProcessOutput<'i> {
    pub txs: BTreeMap<SubprotocolId, Vec<TxInputRef<'i>>>,
    pub aux_requests: AuxRequests,
}

/// Overall output of applying ASM STF.
#[derive(Debug, Clone, PartialEq)]
pub struct AsmStfOutput {
    pub state: AnchorState,
    pub manifest: AsmManifest,
}

impl AsmStfOutput {
    pub fn new(state: AnchorState, manifest: AsmManifest) -> Self {
        Self { state, manifest }
    }
}

/// One block's input to the ASM STF.
#[derive(Debug, Clone, Copy)]
pub struct AsmBlockInput<'i> {
    pub block: &'i BlockWithWtxids,
    pub aux_data: &'i AuxData,
    pub coinbase_inclusion_proof: Option<&'i TxidInclusionProof>,
}

/// Output of applying the ASM STF to a run of consecutive blocks.
///
/// Holds one manifest per block, oldest first, and is never empty.
#[derive(Debug, Clone, PartialEq)]
pub struct AsmStfBatchOutput {
    state: AnchorState,
    manifests: Vec<AsmManifest>,
}

impl AsmStfBatchOutput {
    /// Creates an output from the state after the last block and each block's manifest, oldest
    /// first.
    ///
    /// # Panics
    ///
    /// Panics if `manifests` is empty.
    pub fn new(state: AnchorState, manifests: Vec<AsmManifest>) -> Self {
        assert!(!manifests.is_empty(), "batch output has a manifest");
        Self { state, manifests }
    }

    /// Returns the state after the last block.
    pub fn state(&self) -> &AnchorState {
        &self.state
    }

    /// Returns each block's manifest, oldest first.
    pub fn manifests(&self) -> &[AsmManifest] {
        &self.manifests
    }

    /// Returns the last block's manifest.
    pub fn last_manifest(&self) -> &AsmManifest {
        self.manifests.last().expect("batch output is never empty")
    }
}
