//! Input preparation for proof generation.
//!
//! Builds the input each proof type's ZkVM program needs, reading every
//! dependency (proofs, Moho state, anchor state, aux data, L1 blocks) through
//! the [`ProverContext`] rather than holding concrete handles.

use moho_recursive_proof::{MohoRecursiveInput, MohoRecursiveOutput};
use moho_types::{MohoState, RecursiveMohoProof, StepMohoAttestation, StepMohoProof};
use ssz::Decode;
use strata_asm_common::AnchorState;
use strata_asm_proof_impl::{
    moho_program::single::AsmStepInput,
    program::{AsmStepFormat, AsmStfProofInput},
};
use strata_asm_prover_types::{L1Range, ProofId};
use strata_btc_types::BlockHashExt;
use strata_btc_verification::TxidInclusionProof;
use strata_identifiers::L1BlockCommitment;
use strata_merkle::{BinaryMerkleTree, MerkleProofB32, Sha256NoPrefixHasher};
use strata_predicate::PredicateKey;
use tree_hash::{Sha256Hasher as TreeSha256Hasher, TreeHash};

use crate::{
    ProverContext,
    errors::{ProverError, ProverResult},
    verify::ProofVerifier,
};

/// Leaf index of `next_predicate` in the [`MohoState`] commitment tree, whose
/// leaves are `inner_state`, `next_predicate`, `export_state`, and padding.
const NEXT_PREDICATE_LEAF_INDEX: usize = 1;

/// Builds the inputs for proof generation, dispatching by proof type.
///
/// Holds only the values that are fixed for the lifetime of the prover (the
/// genesis commitment and the Moho predicate); all per-block data is read
/// from the [`ProverContext`] passed to each method.
#[derive(Debug)]
pub struct InputBuilder {
    genesis: L1BlockCommitment,
    moho_predicate: PredicateKey,
}

/// Result of assembling a Moho recursive proof input: either the input, ready
/// to prove, or the prerequisite proofs that are still missing.
///
/// Missing prerequisites are an expected scheduling state — the scheduler
/// defers the proof and enqueues what is missing — distinct from a
/// [`ProverError`], which signals an actual failure to read or decode data.
#[derive(Debug)]
pub enum MohoInput {
    /// All inputs were available. Boxed: the assembled input carries whole
    /// proofs and dwarfs the other variant.
    Ready(Box<MohoRecursiveInput>),
    /// Prerequisite proofs not yet available, listed for the scheduler to
    /// enqueue.
    MissingPrerequisites(Vec<ProofId>),
}

/// An ASM step proof input that no host has taken yet.
///
/// Guests read different step formats, and the parent's Moho state picks the
/// host that proves the step. So this input leaves the format out, and the
/// host adds the one it declares.
#[derive(Debug)]
pub struct UnboundAsmProofInput {
    moho_pre_state: MohoState,
    anchor_pre_state: AnchorState,
    step: AsmStepInput,
}

impl UnboundAsmProofInput {
    pub(crate) fn new(
        moho_pre_state: MohoState,
        anchor_pre_state: AnchorState,
        step: AsmStepInput,
    ) -> Self {
        Self {
            moho_pre_state,
            anchor_pre_state,
            step,
        }
    }

    /// Returns the predicate the parent's Moho state authorizes for this step.
    pub fn parent_predicate(&self) -> &PredicateKey {
        self.moho_pre_state.next_predicate()
    }

    /// Completes the input for a guest that reads `format`.
    pub(crate) fn into_proof_input(self, format: AsmStepFormat) -> AsmStfProofInput {
        AsmStfProofInput::new(
            format,
            self.moho_pre_state,
            self.anchor_pre_state,
            self.step,
        )
    }
}

impl InputBuilder {
    /// Creates a new input builder.
    pub fn new(genesis: L1BlockCommitment, moho_predicate: PredicateKey) -> Self {
        Self {
            genesis,
            moho_predicate,
        }
    }

    /// Fetches the persisted [`MohoState`] for the given L1 block. The worker
    /// materializes this alongside each anchor state — see the runner's
    /// `AsmWorkerContext::store_anchor_state`.
    async fn get_moho_state<C: ProverContext>(
        &self,
        ctx: &C,
        l1_ref: L1BlockCommitment,
    ) -> ProverResult<MohoState> {
        ctx.get_moho_state(l1_ref)
            .await
            .map_err(|e| ProverError::storage("failed to fetch moho state", e))?
            .ok_or(ProverError::NotFound("moho state not found for block"))
    }

    /// The genesis block commitment the recursive Moho chain is rooted at.
    /// Proofs exist only for blocks strictly above it.
    pub(crate) fn genesis(&self) -> L1BlockCommitment {
        self.genesis
    }

    /// Whether `block` is above the genesis height. Only those blocks have
    /// proofs.
    pub(crate) fn is_above_genesis(&self, block: &L1BlockCommitment) -> bool {
        block.height() > self.genesis.height()
    }

    /// A verifier over the Moho predicate key and genesis block held here.
    ///
    /// ASM step receipts are checked against the predicate their parent's Moho
    /// state authorizes, which the verifier reads per block, so no ASM key is
    /// held here. Borrows only this builder, which lets the follower hold a
    /// verifier while the fetch loop borrows the queue mutably.
    pub(crate) fn verifier(&self) -> ProofVerifier<'_> {
        ProofVerifier::new(&self.moho_predicate, self.genesis)
    }

    /// Gathers the input for a single-block ASM proof.
    ///
    /// This fetches the Bitcoin block and auxiliary data and the parent's
    /// anchor and Moho states. The step format stays open until the host that
    /// proves the step is known.
    pub async fn build_asm_proof_input<C: ProverContext>(
        &self,
        ctx: &C,
        range: &L1Range,
    ) -> ProverResult<UnboundAsmProofInput> {
        // The current ASM input contains one block. Reject larger ranges
        // rather than proving only the first block of the requested range.
        // Future multi-block support must cover every requested block and handle
        // upgrade boundaries, where the authorized execution predicate changes:
        // split the range at those boundaries or compose proofs across programs.
        if range.start() != range.end() {
            return Err(ProverError::UnsupportedAsmRange);
        }
        let commitment = range.start();

        // 1. Fetch the Bitcoin block.
        let block = ctx.get_l1_block(commitment.blkid()).await?;

        // 2. Fetch the auxiliary data stored during STF execution.
        let aux_data = ctx.get_aux_data(&commitment)?;

        // `None` only for a block with no transactions. The guest rejects that when it re-runs
        // the STF, so there is nothing to check here.
        let coinbase_inclusion_proof = TxidInclusionProof::generate(&block.txdata, 0);

        // 3. Build the step input.
        let step = AsmStepInput::new(block, aux_data, coinbase_inclusion_proof);

        // 4. Fetch the pre-state (anchor state for the parent block).
        let parent = parent_commitment(ctx, commitment).await?;

        let anchor_state = ctx.get_anchor_state(&parent)?;

        // 5. Compute the Moho pre-state from the anchor state.
        let moho_pre_state = self.get_moho_state(ctx, parent).await?;

        Ok(UnboundAsmProofInput::new(
            moho_pre_state,
            anchor_state,
            step,
        ))
    }

    /// Assembles the [`MohoRecursiveInput`] for a Moho recursive proof at
    /// `l1_ref`, or reports which prerequisite proofs are still missing: the
    /// ASM step proof for the block and, unless the parent is genesis, the
    /// Moho recursive proof for the parent. Only Moho proofs have proof
    /// prerequisites — ASM step proofs depend solely on worker-persisted
    /// state.
    ///
    /// Only one level of prerequisites is reported. The scheduler enqueues
    /// what is missing, and the recursion continues when those entries are
    /// themselves popped and checked — walking a gap of any depth back to the
    /// last proven block without re-probing the same ancestry from every
    /// dependent proof.
    ///
    /// # Errors
    ///
    /// [`ProverError::NotAboveGenesis`] if `l1_ref` is at or below the genesis
    /// height. The walk reaches such a block only from a block that does not
    /// descend from genesis, and would otherwise go on below it.
    pub async fn build_moho_runtime_input<C: ProverContext>(
        &self,
        ctx: &C,
        l1_ref: L1BlockCommitment,
    ) -> ProverResult<MohoInput> {
        if !self.is_above_genesis(&l1_ref) {
            return Err(ProverError::NotAboveGenesis(l1_ref));
        }

        // 1. Fetch the prerequisite proofs: the inner ASM step proof for this
        // block and, unless the parent is genesis, the previous Moho proof.
        let asm_proof = ctx
            .get_asm_proof(L1Range::single(l1_ref))
            .await
            .map_err(|e| ProverError::storage("failed to fetch ASM step proof", e))?;

        let parent = parent_commitment(ctx, l1_ref).await?;
        let requires_prev = parent != self.genesis;
        let prev_moho = if requires_prev {
            ctx.get_moho_proof(parent)
                .await
                .map_err(|e| ProverError::storage("failed to fetch previous moho proof", e))?
        } else {
            None
        };

        let (asm_proof, prev_moho) = match (asm_proof, requires_prev, prev_moho) {
            (Some(asm), false, _) => (asm, None),
            (Some(asm), true, Some(prev)) => (asm, Some(prev)),
            (asm, requires_prev, prev) => {
                let mut missing = Vec::new();
                if asm.is_none() {
                    missing.push(ProofId::Asm(L1Range::single(l1_ref)));
                }
                if requires_prev && prev.is_none() {
                    missing.push(ProofId::Moho(parent));
                }
                return Ok(MohoInput::MissingPrerequisites(missing));
            }
        };

        // 2. Decode the prerequisites into the proof types the input carries.
        let asm_receipt = asm_proof.0.receipt();
        let asm_attestation = StepMohoAttestation::from_ssz_bytes(
            asm_receipt.public_values().as_bytes(),
        )
        .map_err(|source| ProverError::Decode {
            what: "ASM attestation",
            source,
        })?;
        let incremental_step_proof =
            StepMohoProof::new(asm_attestation, asm_receipt.proof().as_bytes().to_vec());

        let prev_moho_proof = prev_moho
            .map(|proof| -> ProverResult<RecursiveMohoProof> {
                let receipt = proof.0.receipt();
                let output =
                    MohoRecursiveOutput::from_ssz_bytes(receipt.public_values().as_bytes())
                        .map_err(|source| ProverError::Decode {
                            what: "moho recursive output",
                            source,
                        })?;
                Ok(RecursiveMohoProof::new(
                    output.attestation().clone(),
                    receipt.proof().as_bytes().to_vec(),
                ))
            })
            .transpose()?;

        let moho_predicate = self.moho_predicate.clone();

        // Verify this step under its parent's authority, not the startup artifact.
        let parent_state = self.get_moho_state(ctx, parent).await?;
        let step_predicate = parent_state.next_predicate().clone();

        let leaves = [
            <_ as TreeHash>::tree_hash_root::<TreeSha256Hasher>(&parent_state.inner_state)
                .into_inner(),
            <_ as TreeHash>::tree_hash_root::<TreeSha256Hasher>(&parent_state.next_predicate)
                .into_inner(),
            <_ as TreeHash>::tree_hash_root::<TreeSha256Hasher>(&parent_state.export_state)
                .into_inner(),
            [0u8; 32],
        ];

        let generic_proof = BinaryMerkleTree::from_leaves::<Sha256NoPrefixHasher>(leaves)
            .expect("valid tree")
            .gen_proof(NEXT_PREDICATE_LEAF_INDEX)
            .expect("proof exists");
        let step_predicate_merkle_proof = MerkleProofB32::from_generic(&generic_proof);

        Ok(MohoInput::Ready(Box::new(MohoRecursiveInput::new(
            moho_predicate,
            prev_moho_proof,
            incremental_step_proof,
            step_predicate,
            step_predicate_merkle_proof,
        ))))
    }
}

/// Resolves the commitment of the block `l1_ref` builds on, by reading its
/// header and pairing `prev_blockhash` with the height below it.
///
/// Shared by input assembly and verification: the ASM step proof runs over the
/// parent's state and attests to the transition out of it, so both the input
/// the guest is given and the attestation it must produce are anchored there.
///
/// Costs a chain-source round trip. Proofs are handled at L1 block cadence, so
/// it is not on any hot path.
pub(crate) async fn parent_commitment<C: ProverContext>(
    ctx: &C,
    l1_ref: L1BlockCommitment,
) -> ProverResult<L1BlockCommitment> {
    let header = ctx.get_l1_block_header(l1_ref.blkid()).await?;
    let parent_hash = header.prev_blockhash;

    let parent_height = l1_ref.height().checked_sub(1).ok_or(ProverError::NotFound(
        "block at height 0 has no parent block",
    ))?;

    Ok(L1BlockCommitment::new(
        parent_height,
        parent_hash.to_l1_block_id(),
    ))
}
