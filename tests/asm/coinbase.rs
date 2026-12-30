//! Regression tests for miner-controlled coinbase transactions.
//!
//! A miner picks the coinbase's contents freely: it spends no UTXO and carries
//! no signature, so any SPS-50 tag can be attached to it for the cost of mining
//! a block. The STF therefore skips the coinbase before grouping transactions by
//! subprotocol, and these tests pin that down.

#![allow(
    unused_crate_dependencies,
    reason = "test dependencies shared across test suite"
)]

use std::panic::catch_unwind;

use bitcoin::{
    block::{Header, Version as BlockVersion},
    hashes::Hash,
    Amount, Block, BlockHash, CompactTarget, Network, OutPoint, ScriptBuf, Transaction,
    TxMerkleNode, Witness, WitnessMerkleNode,
};
use integration_tests::harness::spec::TestSuccessor;
use rand::{rngs::StdRng, SeedableRng};
use strata_asm_common::{AnchorState, AsmError, AsmSpec, AuxData};
use strata_asm_params::AsmGenesisParams;
use strata_asm_proto_bridge_txs::{
    deposit::DepositTxHeaderAux,
    test_utils::{create_dummy_tx, TEST_MAGIC_BYTES},
    BRIDGE_SUBPROTOCOL_ID,
};
use strata_asm_spec::{construct_genesis_state, StrataAsmSpec, StrataAsmSpecV1};
use strata_asm_stf::{compute_asm_transition, pre_process_asm};
use strata_btc_types::BlockHashExt;
use strata_btc_verification::{
    compute_block_hash, L1Anchor, L1BodyError, ScannedBlock, TxidInclusionProof,
};
use strata_identifiers::L1BlockCommitment;
use strata_l1_txfmt::ParseConfig;
use strata_test_utils_arb::ArbitraryGenerator;

const GENESIS_HEIGHT: u32 = 100;

/// Regtest's easiest target, so the blocks below can be mined in-process.
fn target() -> CompactTarget {
    CompactTarget::from_consensus(0x207f_ffff)
}

/// Genesis parameters whose chain tip is `parent`, so a block built on
/// `parent` is the next block the STF expects.
fn genesis_params(parent: BlockHash) -> AsmGenesisParams {
    let mut rng = StdRng::seed_from_u64(5);
    let mut params: AsmGenesisParams = ArbitraryGenerator::new().generate_with_rng(&mut rng);
    params.magic = TEST_MAGIC_BYTES;
    params.set_anchor(L1Anchor {
        block: L1BlockCommitment::new(GENESIS_HEIGHT, parent.to_l1_block_id()),
        next_target: target().to_consensus(),
        epoch_start_timestamp: 0,
        network: Network::Regtest,
    });
    params
}

fn genesis_state(parent: BlockHash) -> AnchorState {
    construct_genesis_state(&genesis_params(parent))
}

/// Mines a child of `parent` carrying `coinbase` as its only transaction.
fn mine_child_block(parent: BlockHash, coinbase: Transaction) -> Block {
    assert!(coinbase.is_coinbase(), "txdata[0] must be a real coinbase");

    let mut block = Block {
        header: Header {
            version: BlockVersion::ONE,
            prev_blockhash: parent,
            merkle_root: TxMerkleNode::all_zeros(),
            time: 1,
            bits: target(),
            nonce: 0,
        },
        txdata: vec![coinbase],
    };
    block.header.merkle_root = block
        .compute_merkle_root()
        .expect("one in-memory transaction has a merkle root");

    while !block
        .header
        .target()
        .is_met_by(compute_block_hash(&block.header))
    {
        block.header.nonce = block.header.nonce.wrapping_add(1);
    }
    block
}

/// A plain coinbase: null prevout on input 0, no SPS-50 tag.
fn untagged_coinbase() -> Transaction {
    let mut coinbase = create_dummy_tx(1, 2);
    assert_eq!(coinbase.input[0].previous_output, OutPoint::null());
    coinbase.output[1].value = Amount::from_sat(100_000);
    coinbase
}

/// The same coinbase, with the witness commitment of a block that holds no other transaction.
fn segwit_coinbase() -> Transaction {
    let reserved_value = [0; 32];
    // The coinbase counts as zero in the witness root, and here it is the only leaf.
    let witness_root = WitnessMerkleNode::all_zeros();
    let commitment = Block::compute_witness_commitment(&witness_root, &reserved_value);

    let mut script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
    script.extend_from_slice(commitment.as_ref());

    let mut coinbase = untagged_coinbase();
    coinbase.input[0].witness = Witness::from_slice(&[reserved_value]);
    coinbase.output[0].script_pubkey = ScriptBuf::from_bytes(script);
    coinbase
}

/// The same coinbase, with a well-formed bridge Deposit tag in output 0.
fn deposit_tagged_coinbase() -> Transaction {
    let mut coinbase = untagged_coinbase();
    let tag = DepositTxHeaderAux::new(7).build_tag_data();
    coinbase.output[0].script_pubkey = ParseConfig::new(TEST_MAGIC_BYTES)
        .encode_script_buf(&tag.as_ref())
        .expect("Deposit SPS-50 tag must encode");
    coinbase.output[1].script_pubkey = ScriptBuf::new();
    coinbase
}

/// A Deposit-tagged coinbase must not reach the bridge subprotocol.
///
/// The deposit parser reads input 0's prevout as the DRT reference and the
/// bridge asks the worker to fetch that transaction. A coinbase's input 0 is the
/// null outpoint, so routing it to the bridge would make the worker fetch a txid
/// that cannot exist. That fetch has no fallback: it fails the block's
/// transition and shuts the worker down, deterministically, for every node. So
/// any miner could halt the network with a single block.
#[test]
fn tagged_coinbase_is_ignored_by_the_stf() {
    let parent = BlockHash::all_zeros();
    let genesis = genesis_state(parent);
    assert_eq!(genesis.spec_id, StrataAsmSpec::ID);
    let original_parent = genesis.clone();
    let prepared = StrataAsmSpec.prepare(&genesis);
    assert_eq!(prepared, genesis, "compatible state needs no migration");
    let prepared = StrataAsmSpec.prepare(&prepared);
    assert_eq!(prepared, genesis, "preparation must be idempotent");

    // Control: an untagged coinbase requests nothing and transitions cleanly.
    let untagged = mine_child_block(parent, untagged_coinbase());
    let control = pre_process_asm(&StrataAsmSpec, &genesis, &untagged)
        .expect("valid untagged child block preprocesses");
    assert!(control.aux_requests.bitcoin_txs().is_empty());
    let output = compute_asm_transition(
        &StrataAsmSpec,
        &genesis,
        &ScannedBlock::from_block(&untagged),
        &AuxData::default(),
        None,
    )
    .expect("valid untagged child block completes its transition");
    assert_eq!(output.state.spec_id, StrataAsmSpec::ID);

    // Both entrypoints reject a source produced by an unsupported spec.
    let mut unsupported = genesis.clone();
    unsupported.spec_id = StrataAsmSpec::ID + 1;
    assert!(catch_unwind(|| { pre_process_asm(&StrataAsmSpec, &unsupported, &untagged) }).is_err());
    assert!(catch_unwind(|| {
        compute_asm_transition(
            &StrataAsmSpec,
            &unsupported,
            &ScannedBlock::from_block(&untagged),
            &AuxData::default(),
            None,
        )
    })
    .is_err());

    // Attack: the miner puts a valid bridge Deposit tag on the coinbase.
    let malicious = mine_child_block(parent, deposit_tagged_coinbase());
    let preprocessed = pre_process_asm(&StrataAsmSpec, &genesis, &malicious)
        .expect("a tagged coinbase does not fail preprocessing");

    assert!(
        !preprocessed.txs.contains_key(&BRIDGE_SUBPROTOCOL_ID),
        "a tagged coinbase must not be routed to the bridge subprotocol",
    );
    assert!(
        preprocessed.aux_requests.bitcoin_txs().is_empty(),
        "a tagged coinbase must not make the worker fetch the null txid",
    );

    // With nothing requested, the block transitions on empty aux data instead of
    // stalling the worker on an unresolvable fetch.
    let output = compute_asm_transition(
        &StrataAsmSpec,
        &genesis,
        &ScannedBlock::from_block(&malicious),
        &AuxData::default(),
        None,
    )
    .expect("a block with a tagged coinbase still completes its transition");
    assert_eq!(output.state.spec_id, StrataAsmSpec::ID);
    assert_eq!(
        genesis, original_parent,
        "execution must preserve the parent"
    );
}

/// The header's proof of work covers the body only through the merkle root, so the STF must reject
/// a body the header does not commit to, even when the header itself is valid.
#[test]
fn body_not_committed_by_the_header_is_rejected() {
    let parent = BlockHash::all_zeros();
    let genesis = genesis_state(parent);
    let mut block = mine_child_block(parent, untagged_coinbase());
    block.txdata[0].output[1].value += Amount::ONE_SAT;

    let err = compute_asm_transition(
        &StrataAsmSpec,
        &genesis,
        &ScannedBlock::from_block(&block),
        &AuxData::default(),
        None,
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            AsmError::InvalidL1Body(L1BodyError::MerkleRootMismatch)
        ),
        "{err}"
    );
}

/// The witness commitment does not cover the coinbase itself, so in a segwit block only the
/// inclusion proof ties the coinbase to the header.
#[test]
fn segwit_coinbase_not_committed_by_the_header_is_rejected() {
    let parent = BlockHash::all_zeros();
    let genesis = genesis_state(parent);
    let mut block = mine_child_block(parent, segwit_coinbase());
    let proof = TxidInclusionProof::generate(&block.txdata, 0).expect("valid index");
    let transition = |block: &Block| {
        compute_asm_transition(
            &StrataAsmSpec,
            &genesis,
            &ScannedBlock::from_block(block),
            &AuxData::default(),
            Some(&proof),
        )
    };
    transition(&block).expect("the untampered block completes its transition");

    block.txdata[0].output[1].value += Amount::ONE_SAT;

    let err = transition(&block).unwrap_err();
    assert!(
        matches!(
            err,
            AsmError::InvalidL1Body(L1BodyError::InvalidInclusionProof)
        ),
        "{err}"
    );
}

/// A successor that retains the subprotocol schemas must be a drop-in for spec 0 everywhere
/// except where it deliberately differs. Genesis and `prepare` carry sections across untouched,
/// `prepare` is idempotent and leaves the committed parent alone, and a block carrying no
/// subprotocol transactions produces the baseline result under either ruleset.
fn assert_successor_preserves_baseline_semantics<S>(successor: S)
where
    S: AsmSpec<GenesisParams = AsmGenesisParams>,
{
    let parent = BlockHash::all_zeros();
    let params = genesis_params(parent);
    let old = StrataAsmSpec.construct_genesis_state(&params);
    let direct = successor.construct_genesis_state(&params);
    assert_eq!(direct.spec_id, S::ID);
    assert_eq!(direct.last_processed_block(), old.last_processed_block());
    assert_eq!(direct.sections, old.sections);
    assert_eq!(
        successor.genesis_l1_height(&params),
        u64::from(GENESIS_HEIGHT)
    );
    let old_snapshot = old.clone();
    let block = mine_child_block(parent, untagged_coinbase());
    let decoded = ScannedBlock::from_block(&block);
    for source in [&old, &direct] {
        let prepared = successor.prepare(source);
        assert_eq!(successor.prepare(&prepared), prepared);
        let preprocessed = pre_process_asm(&successor, source, &block).unwrap();
        assert!(preprocessed.aux_requests.bitcoin_txs().is_empty());
        let output =
            compute_asm_transition(&successor, source, &decoded, &AuxData::default(), None)
                .unwrap();
        let baseline =
            compute_asm_transition(&StrataAsmSpec, &old, &decoded, &AuxData::default(), None)
                .unwrap();
        assert_eq!(output.state.spec_id, S::ID);
        assert_eq!(output.state.sections, baseline.state.sections);
        assert_eq!(output.state.chain_view, baseline.state.chain_view);
        assert_eq!(output.manifest, baseline.manifest);
    }
    assert_eq!(
        old, old_snapshot,
        "prepare must not mutate the committed parent"
    );
}

#[test]
fn successor_genesis_and_prepare_preserve_baseline_semantics() {
    assert_successor_preserves_baseline_semantics(TestSuccessor);
    // Spec 1 changes only the bridge export leaf, so on a block with no bridge transactions it
    // must be indistinguishable from spec 0.
    assert_successor_preserves_baseline_semantics(StrataAsmSpecV1);
}
