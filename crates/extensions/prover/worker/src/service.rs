//! Service framework integration for the prover worker.
//!
//! Mirrors the ASM worker (`strata-asm-worker`): a logic-only [`ProverService`]
//! ZST implements the framework traits, while all mutable data lives in
//! [`ProverServiceState`]. The service is driven by the framework's input loop,
//! fed by a [`TickingInput`](strata_service::TickingInput) that merges the Moho
//! worker's commit subscription with a periodic wakeup tick:
//!
//! - [`TickMsg::Msg`] — a newly committed block; expand it into its ASM step and Moho recursive
//!   proofs and enqueue them, and warn about queued ASM upgrades this node has no artifact for
//!   ([`upgrade_watch`]).
//! - [`TickMsg::Tick`] — reconcile in-flight remote proofs ([`reconcile`]), then acquire pending
//!   ones: schedule them on the proving backend ([`schedule`]) in generator mode, or fetch them
//!   from the peer asm-runner ([`follow`]) in follower mode.

use std::marker;

use strata_asm_prover_types::ProverStatus;
use strata_service::{AsyncService, Response, Service, TickMsg};
use tracing::{debug, error};
use zkaleido::ZkVmRemoteHost;

use crate::{
    ProverContext, config::ProverMode, errors::ProverResult, follow, message::ProverMessage,
    reconcile, schedule, state::ProverServiceState, upgrade_watch,
};

/// Prover service implementation using the service framework.
///
/// A zero-sized logic holder generic over the prover context `C` and the remote
/// host `H`; all state lives in [`ProverServiceState`].
#[derive(Debug)]
pub struct ProverService<C, H> {
    _phantom: marker::PhantomData<(C, H)>,
}

impl<C, H> Service for ProverService<C, H>
where
    C: ProverContext + Send + Sync + 'static,
    H: ZkVmRemoteHost + Send + Sync + 'static,
{
    type State = ProverServiceState<C, H>;
    type Msg = ProverMessage;
    type Status = ProverStatus;

    fn get_status(state: &Self::State) -> Self::Status {
        ProverStatus {
            pending: state.queue.len(),
            last_committed: state.last_committed,
            last_proven: state.last_proven,
        }
    }
}

impl<C, H> AsyncService for ProverService<C, H>
where
    C: ProverContext + Send + Sync + 'static,
    H: ZkVmRemoteHost + Send + Sync + 'static,
{
    async fn process_input(state: &mut Self::State, input: Self::Msg) -> anyhow::Result<Response> {
        match input {
            // A newly committed block: record the proofs it requires. Scheduling
            // happens on the next tick.
            TickMsg::Msg(block) => {
                state.enqueue_block_proofs(block);
                upgrade_watch::warn_unprovable_asm_upgrades(&state.ctx, &state.asm, &block);
            }

            // Periodic wakeup: drive reconcile + schedule. Transient failures are
            // logged and swallowed so the service keeps running, matching the
            // pre-framework orchestrator loop.
            TickMsg::Tick => {
                if let Err(e) = tick(state).await {
                    if e.is_terminal() {
                        return Err(e.into());
                    }
                    error!(?e, "prover tick failed");
                }
            }
        }
        Ok(Response::Continue)
    }
}

/// Executes one orchestration cycle: reconcile in-flight proofs, then acquire
/// pending ones per the configured [`ProverMode`].
///
/// Reconciliation runs in both modes: a follower may have local jobs in
/// flight from an earlier fallback, and it is a no-op when nothing is.
async fn tick<C, H>(state: &mut ProverServiceState<C, H>) -> ProverResult<()>
where
    C: ProverContext + Send + Sync,
    H: ZkVmRemoteHost + Send + Sync,
{
    if !state.queue.is_empty() {
        debug!(pending = state.queue.len(), "prover tick");
    }

    reconcile::reconcile_active_proofs(state).await?;
    match state.config.mode {
        ProverMode::Generator => schedule::schedule_proofs(state).await?,
        ProverMode::Follower(_) => follow::follow_proofs(state).await?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        fmt,
        path::PathBuf,
        sync::{Arc, Mutex},
        time::Duration,
    };

    use async_trait::async_trait;
    use bitcoin::{
        Block, BlockHash, CompactTarget, TxMerkleNode,
        block::{Header, Version},
        hashes::Hash,
    };
    use k256::schnorr::SigningKey;
    use moho_types::{
        ExportState, InnerStateCommitment, MohoState, MohoStateCommitment, StateRefAttestation,
        StateReference, StepMohoAttestation,
    };
    use serde::{Serialize, de::DeserializeOwned};
    use ssz::Encode;
    use strata_asm_common::{AnchorState, AuxData};
    use strata_asm_moho_storage::{MohoStateDb, SledMohoStateDb};
    use strata_asm_prover_storage::{
        ProofDb, RemoteProofMappingDb, RemoteProofMappingError, RemoteProofStatusDb,
        RemoteProofStatusError, SledProofDb,
    };
    use strata_asm_prover_types::{AsmProof, L1Range, MohoProof, ProofId, RemoteProofId};
    use strata_asm_spec::StrataAsmSpec;
    use strata_btc_types::BlockHashExt;
    use strata_identifiers::{L1BlockCommitment, L1BlockId};
    use strata_predicate::PredicateKey;
    use zkaleido::{
        ExecutionSummary, ProgramId, Proof, ProofMetadata, ProofReceipt, ProofReceiptWithMetadata,
        ProofType, PublicValues, RemoteProofFailureReason, RemoteProofStatus, VerifyingKey, ZkVm,
        ZkVmExecutor, ZkVmHost, ZkVmInputBuilder, ZkVmOutputExtractor, ZkVmProver,
        ZkVmRemoteProver, ZkVmResult, ZkVmTypedVerifier, ZkVmVkProvider,
    };
    use zkaleido_native_adapter::NativeHost;

    use super::*;
    use crate::{
        AnchorStateReader, AsmHostRegistry, AsmProofHost, AuxDataReader, InputBuilder,
        L1BlockProvider, OrchestratorConfig, ProverError, config::ArtifactSource,
        queue::PendingProofQueue,
    };

    /// Remote job id handed out by [`ScriptedHost`].
    #[derive(Debug, Clone)]
    struct JobId(Vec<u8>);

    impl fmt::Display for JobId {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(&hex::encode(&self.0))
        }
    }

    impl From<JobId> for Vec<u8> {
        fn from(id: JobId) -> Self {
            id.0
        }
    }

    impl From<Vec<u8>> for JobId {
        fn from(bytes: Vec<u8>) -> Self {
            Self(bytes)
        }
    }

    /// What the remote prover has been asked to do, and what it reports back.
    #[derive(Debug, Default)]
    struct Jobs {
        /// Every job submitted, in order.
        submitted: Vec<RemoteProofId>,
        /// Status reported for a job. A job with no entry reports `Requested`.
        reported: HashMap<Vec<u8>, RemoteProofStatus>,
    }

    /// Remote prover that records submissions and reports scripted statuses.
    ///
    /// Everything except the remote-prover calls is delegated to a [`NativeHost`], so
    /// predicate resolution and input preparation run as they do in production.
    #[derive(Debug, Clone)]
    struct ScriptedHost {
        native: NativeHost,
        jobs: Arc<Mutex<Jobs>>,
    }

    impl ScriptedHost {
        fn submitted(&self) -> Vec<RemoteProofId> {
            self.jobs.lock().unwrap().submitted.clone()
        }

        fn report(&self, job: &RemoteProofId, status: RemoteProofStatus) {
            self.jobs
                .lock()
                .unwrap()
                .reported
                .insert(job.0.clone(), status);
        }
    }

    impl ZkVmExecutor for ScriptedHost {
        type Input<'a> = <NativeHost as ZkVmExecutor>::Input<'a>;

        fn execute<'a>(
            &self,
            input: <Self::Input<'a> as ZkVmInputBuilder<'a>>::Input,
        ) -> ZkVmResult<ExecutionSummary> {
            self.native.execute(input)
        }

        fn get_elf(&self) -> &[u8] {
            self.native.get_elf()
        }

        fn program_id(&self) -> ProgramId {
            self.native.program_id()
        }

        fn save_trace(&self, trace_name: &str) {
            self.native.save_trace(trace_name)
        }
    }

    impl ZkVmProver for ScriptedHost {
        type ZkVmProofReceipt = <NativeHost as ZkVmProver>::ZkVmProofReceipt;

        fn prove_inner<'a>(
            &self,
            input: <Self::Input<'a> as ZkVmInputBuilder<'a>>::Input,
            proof_type: ProofType,
        ) -> ZkVmResult<Self::ZkVmProofReceipt> {
            self.native.prove_inner(input, proof_type)
        }
    }

    impl ZkVmTypedVerifier for ScriptedHost {
        type ZkVmProofReceipt = <NativeHost as ZkVmTypedVerifier>::ZkVmProofReceipt;

        fn verify_inner(&self, receipt: &Self::ZkVmProofReceipt) -> ZkVmResult<()> {
            self.native.verify_inner(receipt)
        }
    }

    impl ZkVmVkProvider for ScriptedHost {
        fn vk(&self) -> VerifyingKey {
            self.native.vk()
        }
    }

    impl ZkVmOutputExtractor for ScriptedHost {
        fn extract_serde_public_output<T: Serialize + DeserializeOwned>(
            public_values: &PublicValues,
        ) -> ZkVmResult<T> {
            NativeHost::extract_serde_public_output(public_values)
        }
    }

    impl ZkVmHost for ScriptedHost {
        fn zkvm(&self) -> ZkVm {
            self.native.zkvm()
        }
    }

    #[async_trait]
    impl ZkVmRemoteProver for ScriptedHost {
        type ProofId = JobId;

        async fn start_proving<'a>(
            &self,
            _input: <Self::Input<'a> as ZkVmInputBuilder<'a>>::Input,
            _proof_type: ProofType,
        ) -> ZkVmResult<JobId> {
            let mut jobs = self.jobs.lock().unwrap();
            let job = RemoteProofId(vec![jobs.submitted.len() as u8 + 1]);
            jobs.submitted.push(job.clone());
            Ok(JobId(job.0))
        }

        async fn get_status(&self, id: &JobId) -> ZkVmResult<RemoteProofStatus> {
            let jobs = self.jobs.lock().unwrap();
            Ok(jobs
                .reported
                .get(&id.0)
                .cloned()
                .unwrap_or(RemoteProofStatus::Requested))
        }

        async fn get_proof(&self, _id: &JobId) -> ZkVmResult<ProofReceiptWithMetadata> {
            unreachable!("no job completes in these tests")
        }
    }

    /// Sled-backed prover context over a one-block chain on top of genesis.
    struct TestContext {
        proofs: SledProofDb,
        moho: SledMohoStateDb,
        header: Header,
    }

    impl ProofDb for TestContext {
        type Error = sled::Error;

        async fn store_asm_proof(
            &self,
            range: L1Range,
            proof: AsmProof,
        ) -> Result<(), Self::Error> {
            self.proofs.store_asm_proof(range, proof).await
        }

        async fn get_asm_proof(&self, range: L1Range) -> Result<Option<AsmProof>, Self::Error> {
            self.proofs.get_asm_proof(range).await
        }

        async fn store_moho_proof(
            &self,
            l1ref: L1BlockCommitment,
            proof: MohoProof,
        ) -> Result<(), Self::Error> {
            self.proofs.store_moho_proof(l1ref, proof).await
        }

        async fn get_moho_proof(
            &self,
            l1ref: L1BlockCommitment,
        ) -> Result<Option<MohoProof>, Self::Error> {
            self.proofs.get_moho_proof(l1ref).await
        }

        async fn get_latest_moho_proof(
            &self,
        ) -> Result<Option<(L1BlockCommitment, MohoProof)>, Self::Error> {
            self.proofs.get_latest_moho_proof().await
        }

        async fn prune(&self, before_height: u32) -> Result<(), Self::Error> {
            ProofDb::prune(&self.proofs, before_height).await
        }
    }

    impl RemoteProofMappingDb for TestContext {
        type Error = RemoteProofMappingError;

        async fn get_remote_proof_id(
            &self,
            id: ProofId,
        ) -> Result<Option<RemoteProofId>, Self::Error> {
            self.proofs.get_remote_proof_id(id).await
        }

        async fn get_proof_id(
            &self,
            remote_id: &RemoteProofId,
        ) -> Result<Option<ProofId>, Self::Error> {
            self.proofs.get_proof_id(remote_id).await
        }

        async fn put_remote_proof_id(
            &self,
            id: ProofId,
            remote_id: RemoteProofId,
        ) -> Result<(), Self::Error> {
            self.proofs.put_remote_proof_id(id, remote_id).await
        }

        async fn clear_remote_proof_id(&self, id: ProofId) -> Result<bool, Self::Error> {
            self.proofs.clear_remote_proof_id(id).await
        }
    }

    impl RemoteProofStatusDb for TestContext {
        type Error = RemoteProofStatusError;

        async fn put_status(
            &self,
            remote_id: &RemoteProofId,
            status: RemoteProofStatus,
        ) -> Result<(), Self::Error> {
            self.proofs.put_status(remote_id, status).await
        }

        async fn update_status(
            &self,
            remote_id: &RemoteProofId,
            status: RemoteProofStatus,
        ) -> Result<(), Self::Error> {
            self.proofs.update_status(remote_id, status).await
        }

        async fn get_status(
            &self,
            remote_id: &RemoteProofId,
        ) -> Result<Option<RemoteProofStatus>, Self::Error> {
            self.proofs.get_status(remote_id).await
        }

        async fn get_all_in_progress(
            &self,
        ) -> Result<Vec<(RemoteProofId, RemoteProofStatus)>, Self::Error> {
            self.proofs.get_all_in_progress().await
        }

        async fn remove_status(&self, remote_id: &RemoteProofId) -> Result<(), Self::Error> {
            self.proofs.remove_status(remote_id).await
        }
    }

    impl MohoStateDb for TestContext {
        type Error = sled::Error;

        async fn store_moho_state(
            &self,
            l1ref: L1BlockCommitment,
            state: MohoState,
        ) -> Result<(), Self::Error> {
            self.moho.store_moho_state(l1ref, state).await
        }

        async fn get_moho_state(
            &self,
            l1ref: L1BlockCommitment,
        ) -> Result<Option<MohoState>, Self::Error> {
            self.moho.get_moho_state(l1ref).await
        }

        async fn get_latest_moho_state(
            &self,
        ) -> Result<Option<(L1BlockCommitment, MohoState)>, Self::Error> {
            self.moho.get_latest_moho_state().await
        }

        async fn prune(&self, before_height: u32) -> Result<(), Self::Error> {
            MohoStateDb::prune(&self.moho, before_height).await
        }
    }

    impl AnchorStateReader for TestContext {
        fn get_anchor_state(&self, _blockid: &L1BlockCommitment) -> ProverResult<AnchorState> {
            Err(ProverError::NotFound("anchor state not found"))
        }
    }

    impl AuxDataReader for TestContext {
        fn get_aux_data(&self, _blockid: &L1BlockCommitment) -> ProverResult<AuxData> {
            Err(ProverError::NotFound("aux data not found for block"))
        }
    }

    impl L1BlockProvider for TestContext {
        async fn get_l1_block(&self, _blockid: &L1BlockId) -> ProverResult<Block> {
            Err(ProverError::NotFound("block not found"))
        }

        async fn get_l1_block_header(&self, blockid: &L1BlockId) -> ProverResult<Header> {
            if *blockid == self.header.block_hash().to_l1_block_id() {
                Ok(self.header)
            } else {
                Err(ProverError::NotFound("header not found"))
            }
        }
    }

    fn endpoint(seed: u8) -> StateRefAttestation {
        StateRefAttestation::new(
            StateReference::new([seed; 32]),
            MohoStateCommitment::new([seed; 32]),
        )
    }

    /// A prover in generator mode whose only work is the Moho proof of block 1.
    ///
    /// The block's ASM step proof is already stored and its parent is genesis, so the
    /// Moho proof has every prerequisite and the scheduler submits it whenever it is
    /// queued and not in flight.
    async fn generator() -> (ProverServiceState<TestContext, ScriptedHost>, ProofId) {
        let db = sled::Config::new().temporary(true).open().unwrap();
        let header = Header {
            version: Version::ONE,
            prev_blockhash: BlockHash::from_byte_array([7; 32]),
            merkle_root: TxMerkleNode::all_zeros(),
            time: 0,
            bits: CompactTarget::from_consensus(0),
            nonce: 0,
        };
        let genesis = L1BlockCommitment::new(0, header.prev_blockhash.to_l1_block_id());
        let block = L1BlockCommitment::new(1, header.block_hash().to_l1_block_id());
        let ctx = TestContext {
            proofs: SledProofDb::open(&db).unwrap(),
            moho: SledMohoStateDb::open(&db).unwrap(),
            header,
        };

        ctx.store_moho_state(
            genesis,
            MohoState::new(
                InnerStateCommitment::from([0; 32]),
                PredicateKey::always_accept(),
                ExportState::new(vec![]).unwrap(),
            ),
        )
        .await
        .unwrap();
        let asm_receipt = ProofReceiptWithMetadata::new(
            ProofReceipt::new(
                Proof::new(vec![0; 64]),
                PublicValues::new(
                    StepMohoAttestation::new(endpoint(0), endpoint(1)).as_ssz_bytes(),
                ),
            ),
            ProofMetadata::new(
                ZkVm::Native,
                ProgramId([0; 32]),
                "test".to_owned(),
                ProofType::Core,
            ),
        );
        ctx.store_asm_proof(L1Range::single(block), AsmProof(asm_receipt))
            .await
            .unwrap();

        let key = SigningKey::from_slice(&[1; 32]).unwrap();
        let host = ScriptedHost {
            native: NativeHost::new(key.clone(), |_| {}),
            jobs: Arc::default(),
        };
        let asm = AsmHostRegistry::new(vec![
            AsmProofHost::bind::<StrataAsmSpec>(host.clone()).unwrap(),
        ])
        .unwrap();
        let config = OrchestratorConfig {
            tick_interval: Duration::from_secs(1),
            max_concurrent_proofs: 4,
            proof_db_path: PathBuf::new(),
            moho: ArtifactSource::Native { signing_key: key },
            asm_artifacts: Vec::new(),
            mode: ProverMode::Generator,
        };
        let state = ProverServiceState {
            ctx,
            asm,
            moho: host,
            config,
            input_builder: InputBuilder::new(genesis, PredicateKey::always_accept()),
            queue: PendingProofQueue::new(),
            last_committed: None,
            last_proven: None,
            peer: None,
        };
        (state, ProofId::Moho(block))
    }

    /// Queues `proof_id`, as the prerequisite cascade does for the next block's Moho
    /// proof, and runs one tick.
    async fn queue_and_tick(
        state: &mut ProverServiceState<TestContext, ScriptedHost>,
        id: ProofId,
    ) {
        state.queue.enqueue(id);
        ProverService::process_input(state, TickMsg::Tick)
            .await
            .unwrap();
    }

    /// A late failure from a job we have given up on must not free the proof while its
    /// newer job is still running, or the next scheduling pass submits it a third time.
    #[tokio::test]
    async fn late_failure_of_an_abandoned_job_does_not_resubmit_its_proof() {
        let (mut state, proof) = generator().await;

        queue_and_tick(&mut state, proof).await;
        let first = state.moho.submitted();
        assert_eq!(first.len(), 1);

        // The first job is stuck. An operator frees the proof with
        // `dbtool proof mapping delete`, and the next pass submits it again.
        state.ctx.clear_remote_proof_id(proof).await.unwrap();
        queue_and_tick(&mut state, proof).await;
        let submitted = state.moho.submitted();
        assert_eq!(submitted.len(), 2);
        let (stuck, newer) = (&submitted[0], &submitted[1]);

        // The stuck job finally fails while the newer one is still running.
        state.moho.report(
            stuck,
            RemoteProofStatus::Failed(RemoteProofFailureReason::Expired),
        );
        queue_and_tick(&mut state, proof).await;

        assert_eq!(state.moho.submitted(), submitted);
        assert_eq!(
            state.ctx.get_remote_proof_id(proof).await.unwrap(),
            Some(newer.clone())
        );
        assert_eq!(state.ctx.get_status(stuck).await.unwrap(), None);
    }

    /// When the job the proof is waiting on fails, the proof is freed and the next
    /// scheduling pass submits it again.
    #[tokio::test]
    async fn failure_of_the_current_job_resubmits_its_proof() {
        let (mut state, proof) = generator().await;

        queue_and_tick(&mut state, proof).await;
        let first = state.moho.submitted();
        assert_eq!(first.len(), 1);

        state.moho.report(
            &first[0],
            RemoteProofStatus::Failed(RemoteProofFailureReason::Expired),
        );
        queue_and_tick(&mut state, proof).await;

        let submitted = state.moho.submitted();
        assert_eq!(submitted.len(), 2);
        assert_eq!(
            state.ctx.get_remote_proof_id(proof).await.unwrap(),
            Some(submitted[1].clone())
        );
        assert_eq!(state.ctx.get_status(&first[0]).await.unwrap(), None);
    }
}
