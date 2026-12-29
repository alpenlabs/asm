//! Host-only dispatch from chain-authorized predicates to compiled ASM specs.

use std::fmt::Debug;

use bitcoin::Block;
use strata_asm_common::{AnchorState, AsmManifest, AsmResult, AsmSpec, AuxData, SpecId};
use strata_asm_logs::extract_next_predicate_from_logs;
use strata_asm_stf::{AsmPreProcessOutput, AsmStfOutput, compute_asm_transition, pre_process_asm};
use strata_btc_verification::{BlockWithWtxids, TxidInclusionProof};
use strata_identifiers::L1BlockCommitment;
use strata_predicate::PredicateKey;

use crate::{WorkerError, WorkerResult};

/// Object-safe host adapter; guest execution continues to use a concrete [`AsmSpec`].
pub trait AsmExecutor: Debug + Send + Sync {
    /// Identifies the ruleset implemented by this target.
    fn spec_id(&self) -> SpecId;
    /// Computes witness requirements under this target's rules.
    fn preprocess<'b>(
        &self,
        state: &AnchorState,
        block: &'b Block,
    ) -> AsmResult<AsmPreProcessOutput<'b>>;
    /// Executes with the witness requested by this target.
    fn transition(
        &self,
        state: &AnchorState,
        block: &Block,
        aux: &AuxData,
        coinbase: Option<&TxidInclusionProof>,
    ) -> AsmResult<AsmStfOutput>;
}

impl<S: AsmSpec + Debug + Send + Sync> AsmExecutor for S {
    fn spec_id(&self) -> SpecId {
        S::ID
    }
    fn preprocess<'b>(
        &self,
        state: &AnchorState,
        block: &'b Block,
    ) -> AsmResult<AsmPreProcessOutput<'b>> {
        pre_process_asm(self, state, block)
    }
    fn transition(
        &self,
        state: &AnchorState,
        block: &Block,
        aux: &AuxData,
        coinbase: Option<&TxidInclusionProof>,
    ) -> AsmResult<AsmStfOutput> {
        compute_asm_transition(
            self,
            state,
            &BlockWithWtxids::from_block(block),
            aux,
            coinbase,
        )
    }
}

/// Supported implementations; entries describe capabilities, never activation authority.
///
/// Each predicate runs exactly one spec, and several predicates may run the same spec: a new
/// guest build changes the predicate even when the rules stay the same. The spec a predicate
/// runs is immutable for a chain, including across restarts.
#[derive(Debug, Default)]
pub struct ExecutionRegistry {
    targets: Vec<(PredicateKey, Box<dyn AsmExecutor>)>,
}

impl ExecutionRegistry {
    /// Registers `spec` as the rules for blocks that `predicate` authorizes.
    ///
    /// Several predicates can have the same spec ID. In that case, pass the same `spec` for each
    /// of them, built from the same params. When a block enacts no upgrade, the worker picks the
    /// rules for the next block by spec ID alone and uses the first match. If the specs differ,
    /// it can run the wrong rules. Nothing checks this.
    ///
    /// # Errors
    ///
    /// [`WorkerError::DuplicateExecutionPredicate`] if `predicate` is already registered.
    pub fn register<S: AsmSpec + Debug + Send + Sync + 'static>(
        &mut self,
        predicate: PredicateKey,
        spec: S,
    ) -> WorkerResult<()> {
        if self.targets.iter().any(|(key, _)| key == &predicate) {
            return Err(WorkerError::DuplicateExecutionPredicate);
        }
        self.targets.push((predicate, Box::new(spec)));
        Ok(())
    }

    /// Resolves the exact predicate authorized by a parent; unknown keys never fall back.
    pub fn resolve(&self, predicate: &PredicateKey) -> WorkerResult<&dyn AsmExecutor> {
        self.targets
            .iter()
            .find(|(key, _)| key == predicate)
            .map(|(_, target)| target.as_ref())
            .ok_or_else(|| WorkerError::UnsupportedExecutionPredicate(predicate.clone()))
    }

    /// Resolves the target for the block after one that ran under `spec_id`.
    ///
    /// `upgrade` is the predicate that block switched to, if it enacted an upgrade. Without one
    /// the same spec continues. Which of its predicates is active doesn't matter here, because
    /// they all run the same rules.
    pub(crate) fn resolve_next(
        &self,
        spec_id: SpecId,
        upgrade: Option<&PredicateKey>,
    ) -> WorkerResult<&dyn AsmExecutor> {
        if let Some(predicate) = upgrade {
            return self.resolve(predicate);
        }
        self.targets
            .iter()
            .find(|(_, target)| target.spec_id() == spec_id)
            .map(|(_, target)| target.as_ref())
            .ok_or(WorkerError::UnsupportedExecutionSpec(spec_id))
    }
}

/// Recovers the predicate that a committed block switched to, from its anchor and matching
/// manifest. Returns `None` if the block enacted no upgrade.
pub(crate) fn recover_upgrade(
    anchor: &AnchorState,
    manifest: &AsmManifest,
) -> WorkerResult<Option<PredicateKey>> {
    let block = anchor.last_processed_block();
    if manifest.height() != block.height() || manifest.blkid() != block.blkid() {
        return Err(WorkerError::RecoveryManifestMismatch {
            anchor: block,
            manifest: L1BlockCommitment::new(manifest.height(), *manifest.blkid()),
        });
    }
    Ok(extract_next_predicate_from_logs(manifest.logs()))
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use bitcoin::Network;
    use strata_asm_common::{
        AsmHistoryAccumulatorState, AsmLogEntry, ChainViewState, HeaderVerificationState, Stage,
    };
    use strata_asm_logs::AsmStfUpdate;
    use strata_btc_types::BlockHashExt;
    use strata_btc_verification::L1Anchor;
    use strata_identifiers::{Buf32, L1BlockId};
    use strata_test_utils_btc::BtcMainnetSegment;

    use super::*;

    #[derive(Debug)]
    struct ObservedSpec<const ID: SpecId>(Arc<AtomicUsize>);
    impl<const ID: SpecId> AsmSpec for ObservedSpec<ID> {
        const ID: SpecId = ID;
        type GenesisParams = ();
        fn prepare(&self, source: &AnchorState) -> AnchorState {
            self.0.fetch_add(1, Ordering::SeqCst);
            let mut state = source.clone();
            state.spec_id = ID;
            state
        }
        fn call_subprotocols(&self, _: &mut impl Stage) {}
        fn construct_genesis_state(&self, _: &()) -> AnchorState {
            unreachable!()
        }
        fn genesis_l1_height(&self, _: &()) -> u64 {
            unreachable!()
        }
    }

    fn parent_anchor(block: &Block) -> AnchorState {
        let height = block.bip34_block_height().unwrap() as u32 - 1;
        AnchorState {
            spec_id: 0,
            magic: AnchorState::magic_ssz((*b"test").into()),
            chain_view: ChainViewState {
                history_accumulator: AsmHistoryAccumulatorState::new(u64::from(height)),
                pow_state: HeaderVerificationState::init(L1Anchor {
                    block: L1BlockCommitment::new(
                        height,
                        block.header.prev_blockhash.to_l1_block_id(),
                    ),
                    next_target: block.header.bits.to_consensus(),
                    epoch_start_timestamp: 0,
                    network: Network::Bitcoin,
                }),
            },
            sections: vec![].try_into().unwrap(),
        }
    }

    #[test]
    fn selected_spec_drives_both_preprocessing_and_transition() {
        let block = BtcMainnetSegment::load_full_block();
        let parent = parent_anchor(&block);
        let calls0 = Arc::new(AtomicUsize::new(0));
        let calls1 = Arc::new(AtomicUsize::new(0));
        let mut registry = ExecutionRegistry::default();
        registry
            .register(
                PredicateKey::always_accept(),
                ObservedSpec::<0>(calls0.clone()),
            )
            .unwrap();
        registry
            .register(
                PredicateKey::never_accept(),
                ObservedSpec::<1>(calls1.clone()),
            )
            .unwrap();
        let selected = registry.resolve(&PredicateKey::never_accept()).unwrap();
        assert_eq!(selected.spec_id(), 1);
        selected.preprocess(&parent, &block).unwrap();
        let proof = TxidInclusionProof::generate(&block.txdata, 0);
        let output = selected
            .transition(&parent, &block, &AuxData::default(), proof.as_ref())
            .unwrap();
        assert_eq!(output.state.spec_id, 1);
        assert_eq!(parent.spec_id, 0);
        assert_eq!(calls0.load(Ordering::SeqCst), 0);
        assert_eq!(calls1.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn duplicate_predicates_are_rejected() {
        let mut registry = ExecutionRegistry::default();
        registry
            .register(
                PredicateKey::always_accept(),
                ObservedSpec::<0>(Arc::default()),
            )
            .unwrap();
        assert!(matches!(
            registry.register(
                PredicateKey::always_accept(),
                ObservedSpec::<1>(Arc::default())
            ),
            Err(WorkerError::DuplicateExecutionPredicate)
        ));
        assert!(matches!(
            registry.resolve(&PredicateKey::never_accept()),
            Err(WorkerError::UnsupportedExecutionPredicate(_))
        ));
    }

    fn manifest(anchor: &AnchorState, logs: Vec<AsmLogEntry>) -> AsmManifest {
        let block = anchor.last_processed_block();
        AsmManifest::new(
            block.height(),
            *block.blkid(),
            Buf32::from([0; 32]).into(),
            logs,
        )
        .unwrap()
    }

    #[test]
    fn resolve_next_uses_the_upgrade_or_else_the_same_spec() {
        let mut registry = ExecutionRegistry::default();
        registry
            .register(
                PredicateKey::always_accept(),
                ObservedSpec::<0>(Arc::default()),
            )
            .unwrap();
        registry
            .register(
                PredicateKey::never_accept(),
                ObservedSpec::<1>(Arc::default()),
            )
            .unwrap();
        let next = |spec_id, upgrade: Option<&PredicateKey>| {
            registry.resolve_next(spec_id, upgrade).unwrap().spec_id()
        };
        assert_eq!(next(0, Some(&PredicateKey::never_accept())), 1);
        assert_eq!(next(1, None), 1);
        assert_eq!(next(0, None), 0);
    }

    #[test]
    fn resolve_next_rejects_unregistered_specs_and_predicates() {
        let mut registry = ExecutionRegistry::default();
        assert!(matches!(
            registry.resolve_next(0, None),
            Err(WorkerError::UnsupportedExecutionSpec(0))
        ));
        registry
            .register(
                PredicateKey::always_accept(),
                ObservedSpec::<0>(Arc::default()),
            )
            .unwrap();
        // An unknown upgrade must not fall back to the spec that enacted it.
        assert!(matches!(
            registry.resolve_next(0, Some(&PredicateKey::never_accept())),
            Err(WorkerError::UnsupportedExecutionPredicate(_))
        ));
    }

    #[test]
    fn upgrade_is_recovered_only_from_the_anchors_own_manifest() {
        let anchor = parent_anchor(&BtcMainnetSegment::load_full_block());
        assert_eq!(
            recover_upgrade(&anchor, &manifest(&anchor, vec![])).unwrap(),
            None
        );
        let update =
            AsmLogEntry::from_log(&AsmStfUpdate::new(PredicateKey::never_accept())).unwrap();
        assert_eq!(
            recover_upgrade(&anchor, &manifest(&anchor, vec![update])).unwrap(),
            Some(PredicateKey::never_accept())
        );

        let mut sibling = anchor.clone();
        sibling.chain_view.pow_state.last_verified_block = L1BlockCommitment::new(
            anchor.last_processed_block().height(),
            L1BlockId::from(Buf32::from([2; 32])),
        );
        assert!(matches!(
            recover_upgrade(&sibling, &manifest(&anchor, vec![])),
            Err(WorkerError::RecoveryManifestMismatch { .. })
        ));
    }
}
