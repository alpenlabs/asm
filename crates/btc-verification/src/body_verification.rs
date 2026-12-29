//! Block body verification.
//!
//! # Scope
//!
//! The ASM is not a Bitcoin validator. It does not check scripts, signatures, fees, value
//! conservation, or double spends. Proof of work authenticates the *header*, and the header is
//! trusted only for what it commits to.
//!
//! What this module enforces is correspondingly narrow: the rules that make a header a binding
//! commitment to one body, plus the rules that make transaction identity well defined. That set is
//! closed, and all of it is enforced here:
//!
//! - No repeated transactions that leave the merkle root unchanged, since the root would then not
//!   identify one transaction list (CVE-2012-2459). [`merkle_root`] rejects them. Other repeats
//!   leave the root unambiguous, so the header still binds the body.
//! - No witness data unless the coinbase commits to it, since the txid merkle root does not cover
//!   witness data (BIP141). See [`L1BodyError::UncommittedWitnessData`].
//! - No fake coinbase proven through a real 64-byte transaction, which hashes like an inner merkle
//!   node (CVE-2017-12842). The coinbase inclusion proof must be for leaf 0. See
//!   [`check_block_integrity`].
//!
//! Rules outside that set are left to Bitcoin: breaking one means mining a block the network then
//! orphans, so it reaches the ASM only as part of a chain that out-mines the honest one. The rules
//! above are the exceptions. A body that breaks one reuses the header of a block Bitcoin accepts,
//! so it carries the same accumulated work as the honest body and no comparison of chains separates
//! them.

use bitcoin::{
    Transaction, TxMerkleNode, WitnessCommitment, WitnessMerkleNode, Wtxid, consensus::Encodable,
    hashes::Hash, io::Write,
};
use strata_identifiers::Buf32;

use crate::{
    ScannedBlock,
    errors::{L1BodyError, MerkleRootError},
    hash::Sha256dWriter,
    inclusion_proof::TxidInclusionProof,
    merkle::merkle_root,
};

/// Checks the integrity of a block using the provided coinbase inclusion proof.
///
/// We pass the `inclusion_proof` for the coinbase transaction to avoid recalculating
/// the entire Merkle root for verifying coinbase inclusion. This optimization
/// simplifies the verification logic and improves performance, for blocks containing SegWit
/// transactions.
///
/// This function applies different validation paths depending on whether the block
/// includes segwit transactions:
///
/// 1. **Blocks with segwit transactions**
///    - Verifies that the witness commitment in the coinbase transaction matches the aggregated
///      witness data of the block’s segwit transactions.
///    - Checks the coinbase transaction’s inclusion in the block’s Merkle tree using the provided
///      `inclusion_proof`, which must be for leaf 0.
///
/// 2. **Blocks without segwit transactions**
///    - Validates the Merkle root by comparing the block header’s Merkle root with the Merkle root
///      computed from all transactions.
///
/// # Returns
///
/// On success, returns the witness transaction IDs Merkle root (`Buf32`) for SegWit blocks,
/// or the transaction Merkle root for non-SegWit blocks. For blocks without witness data
/// (pre-SegWit or legacy-only transactions), the witness Merkle root equals the transaction
/// Merkle root per Bitcoin protocol. This avoids recomputing the root downstream.
///
/// # Errors
///
/// Returns a [`L1BodyError`] if any of the integrity checks fail.
pub fn check_block_integrity(
    block: &ScannedBlock,
    coinbase_inclusion_proof: Option<&TxidInclusionProof>,
) -> Result<Buf32, L1BodyError> {
    let header = block.header();
    let coinbase = block.coinbase();
    if !coinbase.is_coinbase() {
        return Err(L1BodyError::NotCoinbase);
    }

    if let Some(commitment) = witness_commitment_from_coinbase(coinbase) {
        // If we have a witness commitment, we also need an inclusion proof.
        let proof = match coinbase_inclusion_proof {
            Some(proof) => proof,
            None => return Err(L1BodyError::MissingInclusionProof),
        };

        // Gather the witness data; it must have exactly one element of length 32 bytes.
        let witness_vec: Vec<_> = coinbase.input[0].witness.iter().collect();
        if witness_vec.len() != 1 || witness_vec[0].len() != 32 {
            return Err(L1BodyError::InvalidCoinbaseWitness);
        }

        // Compute the witness root once and reuse it for both the commitment check and return.
        let witness_root = compute_witness_root(block.wtxids())?;

        // Verify the witness commitment using the computed witness root.
        let mut writer = Sha256dWriter::new();
        witness_root
            .consensus_encode(&mut writer)
            .expect("engines don’t error");
        writer
            .write_all(witness_vec[0])
            .expect("engines don’t error");
        let computed_commitment =
            WitnessCommitment::from_byte_array(*writer.finalize_double().as_ref());
        if commitment != computed_commitment {
            return Err(L1BodyError::WitnessCommitmentMismatch);
        }

        // A 64-byte transaction hashes like an inner merkle node, so a proof could treat one as
        // the parent of a fake coinbase (CVE-2017-12842). The real coinbase is always leaf 0.
        if proof.position() != 0 {
            return Err(L1BodyError::InvalidInclusionProof);
        }
        if !proof.verify(
            coinbase,
            header.merkle_root.to_byte_array().into(),
            block.wtxids().len(),
        ) {
            return Err(L1BodyError::InvalidInclusionProof);
        }

        Ok(Buf32::from(witness_root.to_byte_array()))
    } else {
        // The merkle root commits only to txids, which exclude witness data, so it cannot detect
        // witness attached to a commitment-free block. Enforce the BIP141 rule explicitly: reject
        // any block that omits the commitment yet carries witness data. Without this, a tampered
        // witness-free block could smuggle arbitrary uncommitted witness past body verification.
        if block.has_witness() {
            return Err(L1BodyError::UncommittedWitnessData);
        }

        // No witness commitment in the coinbase. Per BIP141 the commitment may be omitted only
        // when *no* transaction carries witness data, so validate the header's merkle root against
        // the txids. Without witness data they equal the wtxids. The one exception is a transaction
        // with no inputs, which is always encoded with the segwit marker. Bitcoin rejects such a
        // transaction, and a block with one fails here.
        if compute_merkle_root(block.wtxids())? != header.merkle_root {
            return Err(L1BodyError::MerkleRootMismatch);
        }

        Ok(Buf32::from(header.merkle_root.to_byte_array()))
    }
}

/// Computes the transaction merkle root of a block with no witness data, whose wtxids are also its
/// txids.
///
/// Equivalent to [`compute_merkle_root`](bitcoin::Block::compute_merkle_root), except that it
/// rejects ambiguous transaction lists, which `bitcoin` 0.32 does not. See [`merkle_root`].
fn compute_merkle_root(wtxids: &[Wtxid]) -> Result<TxMerkleNode, MerkleRootError> {
    let leaves = wtxids
        .iter()
        .map(|wtxid| Buf32::from(wtxid.to_byte_array()))
        .collect();
    merkle_root(leaves).map(|root| TxMerkleNode::from_byte_array(root.0))
}

/// Computes the witness root of a block from the wtxids of its transactions, in block order.
///
/// Equivalent to [`witness_root`](bitcoin::Block::witness_root), except that it rejects ambiguous
/// transaction lists, which `bitcoin` 0.32 does not. See [`merkle_root`].
///
/// Two transactions that share a txid but not a wtxid are different leaves here, so they are not
/// rejected as repeats. The differing wtxid moves the witness root, so the commitment check rejects
/// them instead.
pub(crate) fn compute_witness_root(wtxids: &[Wtxid]) -> Result<WitnessMerkleNode, MerkleRootError> {
    let leaves = wtxids
        .iter()
        .enumerate()
        .map(|(i, wtxid)| {
            if i == 0 {
                // Replace the first hash with zeroes.
                Buf32::zero()
            } else {
                Buf32::from(wtxid.to_byte_array())
            }
        })
        .collect();
    merkle_root(leaves).map(|root| WitnessMerkleNode::from_byte_array(root.0))
}

/// Scans the given coinbase transaction for a witness commitment and returns it if found.
///
/// This function iterates over the outputs of the provided `coinbase` transaction from the end
/// towards the beginning, looking for an output whose `script_pubkey` starts with the "magic" bytes
/// `[0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed]`. This pattern indicates an `OP_RETURN` with an
/// embedded witness commitment header. If such an output is found, the function extracts the
/// following 32 bytes as the witness commitment and returns a [`WitnessCommitment`].
///
/// Based on: [rust-bitcoin](https://github.com/rust-bitcoin/rust-bitcoin/blob/b97be3d4974d40cf348b280718d1367b8148d1ba/bitcoin/src/blockdata/block.rs#L190-L210).
pub(crate) fn witness_commitment_from_coinbase(
    coinbase: &Transaction,
) -> Option<WitnessCommitment> {
    // Consists of OP_RETURN, OP_PUSHBYTES_36, and four "witness header" bytes.
    const MAGIC: [u8; 6] = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];

    // Commitment is in the last output that starts with magic bytes.
    if let Some(pos) = coinbase
        .output
        .iter()
        .rposition(|o| o.script_pubkey.len() >= 38 && o.script_pubkey.as_bytes()[0..6] == MAGIC)
    {
        let bytes =
            <[u8; 32]>::try_from(&coinbase.output[pos].script_pubkey.as_bytes()[6..38]).unwrap();
        Some(WitnessCommitment::from_byte_array(bytes))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::{Block, TxIn, Witness};
    use proptest::{prelude::*, sample::Index};
    use strata_test_utils_btc::BtcMainnetSegment;

    use super::*;
    use crate::{
        compute_txid,
        test_utils::{arb_bytes, arb_distinct_txs},
    };

    fn check_block_integrity(
        block: &Block,
        coinbase_inclusion_proof: Option<&TxidInclusionProof>,
    ) -> Result<Buf32, L1BodyError> {
        super::check_block_integrity(&ScannedBlock::from_block(block), coinbase_inclusion_proof)
    }

    #[test]
    fn test_block_with_valid_witness() {
        let block = BtcMainnetSegment::load_full_block();
        let coinbase_inclusion_proof =
            TxidInclusionProof::generate(&block.txdata, 0).expect("valid index");
        check_block_integrity(&block, Some(&coinbase_inclusion_proof)).unwrap();
    }

    #[test]
    fn test_block_with_invalid_coinbase_inclusion_proof() {
        let block = BtcMainnetSegment::load_full_block();
        let err = check_block_integrity(&block, None).unwrap_err();
        assert!(matches!(err, L1BodyError::MissingInclusionProof));
    }

    #[test]
    fn test_block_with_valid_inclusion_proof_of_other_tx() {
        let block = BtcMainnetSegment::load_full_block();
        let non_coinbase_inclusion_proof =
            TxidInclusionProof::generate(&block.txdata, 1).expect("valid index");
        let err = check_block_integrity(&block, Some(&non_coinbase_inclusion_proof)).unwrap_err();
        assert!(matches!(err, L1BodyError::InvalidInclusionProof));
    }

    /// Returns the mainnet block and its coinbase proof after `tamper` edits the block.
    ///
    /// `tamper` may change only witnesses. Txids do not cover those, so the proof must still
    /// verify, which leaves the witness checks as the only ones that can reject the block.
    fn block_with_tampered_witness(tamper: impl FnOnce(&mut Block)) -> (Block, TxidInclusionProof) {
        let mut block = BtcMainnetSegment::load_full_block();
        tamper(&mut block);

        let proof = TxidInclusionProof::generate(&block.txdata, 0).expect("valid index");
        assert!(
            proof.verify(
                &block.txdata[0],
                block.header.merkle_root.to_byte_array().into(),
                block.txdata.len(),
            ),
            "the header must still commit to the coinbase, or this test proves nothing"
        );
        (block, proof)
    }

    #[test]
    fn test_changed_witness_is_rejected() {
        let (block, proof) = block_with_tampered_witness(|block| {
            let input = block.txdata[1..]
                .iter_mut()
                .flat_map(|tx| &mut tx.input)
                .find(|input| !input.witness.is_empty())
                .expect("the block has a segwit spend");
            input.witness.push([0]);
        });

        let err = check_block_integrity(&block, Some(&proof)).unwrap_err();
        assert!(
            matches!(err, L1BodyError::WitnessCommitmentMismatch),
            "{err}"
        );
    }

    /// The witness root leaves out the coinbase's own wtxid, so only the commitment covers the
    /// reserved value.
    #[test]
    fn test_changed_reserved_value_is_rejected() {
        let (block, proof) = block_with_tampered_witness(|block| {
            let witness = &mut block.txdata[0].input[0].witness;
            let mut reserved_value = witness.nth(0).expect("reserved value").to_vec();
            reserved_value[0] ^= 1;
            *witness = Witness::from_slice(&[reserved_value]);
        });

        let err = check_block_integrity(&block, Some(&proof)).unwrap_err();
        assert!(
            matches!(err, L1BodyError::WitnessCommitmentMismatch),
            "{err}"
        );
    }

    #[test]
    fn test_malformed_coinbase_witness_is_rejected() {
        let cases: [&[&[u8]]; 4] = [&[], &[&[0; 32], &[0; 32]], &[&[0; 31]], &[&[0; 33]]];
        for items in cases {
            let (block, proof) = block_with_tampered_witness(|block| {
                block.txdata[0].input[0].witness = Witness::from_slice(items);
            });

            let err = check_block_integrity(&block, Some(&proof)).unwrap_err();
            assert!(
                matches!(err, L1BodyError::InvalidCoinbaseWitness),
                "items={items:?}: {err}"
            );
        }
    }

    /// The witness root leaves out the coinbase's own wtxid, so the commitment still matches when
    /// the rest of the coinbase changes. Only the inclusion proof binds the coinbase to the header.
    #[test]
    fn test_changed_coinbase_is_rejected() {
        let mut block = BtcMainnetSegment::load_full_block();
        let proof = TxidInclusionProof::generate(&block.txdata, 0).expect("valid index");
        block.txdata[0].output[0].value += bitcoin::Amount::ONE_SAT;

        let err = check_block_integrity(&block, Some(&proof)).unwrap_err();
        assert!(matches!(err, L1BodyError::InvalidInclusionProof), "{err}");
    }

    #[test]
    fn test_first_transaction_must_be_a_coinbase() {
        let mut block = BtcMainnetSegment::load_full_block();
        block.txdata.remove(0);

        let err = check_block_integrity(&block, None).unwrap_err();
        assert!(matches!(err, L1BodyError::NotCoinbase), "{err}");
    }

    /// BIP141 uses the last output that matches the commitment pattern.
    #[test]
    fn test_last_witness_commitment_is_used() {
        let mut coinbase = BtcMainnetSegment::load_full_block().txdata.remove(0);
        let expected = witness_commitment_from_coinbase(&coinbase).expect("segwit block");

        let mut decoy = coinbase
            .output
            .iter()
            .find(|output| output.script_pubkey.as_bytes().ends_with(expected.as_ref()))
            .expect("the commitment output")
            .clone();
        let mut script = decoy.script_pubkey.into_bytes();
        script[6..38].fill(0xff);
        decoy.script_pubkey = script.into();

        coinbase.output.insert(0, decoy.clone());
        assert_eq!(witness_commitment_from_coinbase(&coinbase), Some(expected));

        coinbase.output.push(decoy);
        assert_eq!(
            witness_commitment_from_coinbase(&coinbase),
            Some(WitnessCommitment::from_byte_array([0xff; 32]))
        );
    }

    #[test]
    fn test_block_without_witness_data() {
        let btc_chain = BtcMainnetSegment::load();
        let block = btc_chain.get_block_at(40321).unwrap();

        // Verify with an empty inclusion proof.
        check_block_integrity(&block, None).unwrap();

        // Verify with a valid inclusion proof.
        let valid_inclusion_proof =
            TxidInclusionProof::generate(&block.txdata, 0).expect("valid index");
        check_block_integrity(&block, Some(&valid_inclusion_proof)).unwrap();
    }

    /// Number of trailing transactions to repeat so that the merkle root does not change.
    ///
    /// Bitcoin duplicates the last node of any odd-sized level, so repeating the subtree that sits
    /// under that node reproduces the level exactly. The subtree at level `l` spans `2^l`
    /// transactions, so the answer is `2^l` for the lowest odd level `l`.
    fn mutation_width(tx_count: usize) -> usize {
        let mut width = 1;
        let mut level = tx_count;
        while level > 1 {
            if !level.is_multiple_of(2) {
                return width;
            }
            level /= 2;
            width *= 2;
        }
        panic!("every level of a {tx_count}-transaction tree is even; cannot mutate");
    }

    /// Repeats the last `mutation_width` transactions of `block`, leaving its merkle root intact.
    fn mutate(block: &Block) -> Block {
        let mut mutated = block.clone();
        let width = mutation_width(block.txdata.len());
        mutated
            .txdata
            .extend_from_within(block.txdata.len() - width..);
        mutated
    }

    /// Builds a witness-free block of `tx_count` distinct transactions with a correct merkle root.
    ///
    /// The mainnet fixtures are either a single segwit block or coinbase-only blocks, so the legacy
    /// path needs a block built by hand.
    fn legacy_block(tx_count: usize) -> Block {
        use bitcoin::{
            Amount, OutPoint, ScriptBuf, Sequence, TxOut,
            absolute::LockTime,
            block::{Header, Version},
            transaction,
        };

        let txdata: Vec<Transaction> = (0..tx_count)
            .map(|i| Transaction {
                version: transaction::Version::TWO,
                // Vary the lock time so every transaction has a distinct txid.
                lock_time: LockTime::from_height(i as u32).unwrap(),
                input: vec![TxIn {
                    // A null prevout is what makes the first transaction a coinbase; the rest get
                    // a distinct one so they are not coinbases themselves.
                    previous_output: if i == 0 {
                        OutPoint::null()
                    } else {
                        OutPoint::new(bitcoin::Txid::from_byte_array([i as u8; 32]), 0)
                    },
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(1_000),
                    script_pubkey: ScriptBuf::new(),
                }],
            })
            .collect();

        let merkle_root = {
            let hashes = txdata
                .iter()
                .map(|tx| Buf32::from(compute_txid(tx).to_byte_array()));
            TxMerkleNode::from_byte_array(merkle_root(hashes.collect()).unwrap().0)
        };

        Block {
            header: Header {
                version: Version::TWO,
                prev_blockhash: bitcoin::BlockHash::from_byte_array([0u8; 32]),
                merkle_root,
                time: 0,
                bits: bitcoin::CompactTarget::from_consensus(0x1d00_ffff),
                nonce: 0,
            },
            txdata,
        }
    }

    proptest! {
        #[test]
        fn roots_match_bitcoin(txdata in arb_distinct_txs(1..20)) {
            let mut block = legacy_block(1);
            block.txdata = txdata;
            let decoded = ScannedBlock::from_block(&block);
            prop_assert_eq!(compute_witness_root(decoded.wtxids()).ok(), block.witness_root());

            // The wtxids equal the txids only without witness data. A transaction with no inputs
            // is always encoded with the segwit marker, so its ids differ even then.
            for tx in &mut block.txdata {
                if tx.input.is_empty() {
                    tx.input.push(TxIn::default());
                }
                for input in &mut tx.input {
                    input.witness.clear();
                }
            }
            let decoded = ScannedBlock::from_block(&block);
            prop_assert_eq!(
                compute_merkle_root(decoded.wtxids()).ok(),
                block.compute_merkle_root()
            );
        }

        /// Bitcoin's own tree duplicates the last node of an odd-sized level. That duplication is
        /// normal and must not be mistaken for a mutated body. If it were, the ASM would halt on
        /// ordinary mainnet blocks, which is worse than the bug this check exists to catch.
        #[test]
        fn honest_legacy_block_is_accepted(tx_count in 1..100usize) {
            let block = legacy_block(tx_count);
            let root = check_block_integrity(&block, None).expect("the honest block verifies");
            prop_assert_eq!(root.0, block.header.merkle_root.to_byte_array());
        }

        /// Without a witness commitment, the merkle root is all that binds the body to the header.
        #[test]
        fn changed_legacy_tx_is_rejected(tx_count in 1..20usize, idx in any::<Index>()) {
            let mut block = legacy_block(tx_count);
            block.txdata[idx.index(tx_count)].output[0].value += bitcoin::Amount::ONE_SAT;

            let err = check_block_integrity(&block, None).unwrap_err();
            prop_assert!(matches!(err, L1BodyError::MerkleRootMismatch), "{}", err);
        }

        /// CVE-2012-2459 on the legacy path: repeating the trailing transactions leaves the merkle
        /// root untouched, so the root check cannot tell the mutated body from the honest one.
        #[test]
        fn merkle_mutation_is_rejected_legacy(
            // Every level of a power-of-two tree is even, so there is nothing to repeat.
            tx_count in (3..100usize).prop_filter("power of two", |n| !n.is_power_of_two()),
        ) {
            let block = legacy_block(tx_count);
            let mutated = mutate(&block);
            prop_assert!(mutated.txdata.len() > tx_count, "the body grew");

            // The premise of the attack: the header still commits to the mutated body, so nothing
            // about the root gives it away.
            prop_assert_eq!(
                mutated.compute_merkle_root(),
                Some(block.header.merkle_root),
                "the mutation must not change the merkle root, or this test proves nothing"
            );

            // Which leaves the duplicate check as the only thing that can reject it.
            let err = check_block_integrity(&mutated, None).unwrap_err();
            prop_assert!(
                matches!(err, L1BodyError::MerkleRoot(MerkleRootError::EqualSiblings)),
                "{}",
                err
            );
        }

        /// BIP141 lets a coinbase omit the witness commitment only if the block has no witness
        /// data. Txids exclude witness data, so attaching some to a legacy block leaves the
        /// header's merkle root valid. Only the explicit `UncommittedWitnessData` guard can catch
        /// it.
        #[test]
        fn uncommitted_witness_data_is_rejected(
            tx_count in 1..20usize,
            idx in any::<Index>(),
            witness_item in arb_bytes(),
        ) {
            let mut block = legacy_block(tx_count);
            block.txdata[idx.index(tx_count)].input[0].witness.push(witness_item);

            prop_assert_eq!(
                block.compute_merkle_root(),
                Some(block.header.merkle_root),
                "witness edits must not change the txid merkle root"
            );

            let err = check_block_integrity(&block, None).unwrap_err();
            prop_assert!(matches!(err, L1BodyError::UncommittedWitnessData), "{}", err);
        }
    }

    /// The same mutation on the segwit path, which never compares the txid merkle root directly.
    ///
    /// Every other check still passes on the mutated body — the witness commitment matches and the
    /// coinbase inclusion proof verifies against the real header — so the duplicate check is the
    /// only thing standing between the ASM and a body Bitcoin would reject.
    #[test]
    fn test_merkle_mutation_rejected_segwit() {
        let block = BtcMainnetSegment::load_full_block();
        let proof = TxidInclusionProof::generate(&block.txdata, 0).expect("valid index");
        check_block_integrity(&block, Some(&proof)).expect("the honest block verifies");

        let mutated = mutate(&block);
        assert!(mutated.txdata.len() > block.txdata.len(), "the body grew");

        // The coinbase inclusion proof is unchanged and still verifies at the new transaction
        // count: the mutation leaves the tree depth alone, because an odd node count is never a
        // power of two.
        assert!(
            proof.verify(
                &mutated.txdata[0],
                mutated.header.merkle_root.to_byte_array().into(),
                mutated.txdata.len(),
            ),
            "the mutated body must still satisfy the coinbase inclusion proof"
        );

        let err = check_block_integrity(&mutated, Some(&proof)).unwrap_err();
        assert!(
            matches!(err, L1BodyError::MerkleRoot(MerkleRootError::EqualSiblings)),
            "{err}"
        );
    }

    /// A coinbase proof for any leaf but 0 is rejected, even when it verifies against the header.
    ///
    /// The real attack (CVE-2017-12842) needs a grind to build such a proof. This test skips the
    /// grind: the header commits to the honest transactions with the coinbase moved to leaf 1.
    #[test]
    fn test_coinbase_proof_at_nonzero_position_rejected() {
        let mut block = BtcMainnetSegment::load_full_block();

        let mut reordered = block.txdata.clone();
        reordered.swap(0, 1);
        let reordered_root = {
            let hashes = reordered
                .iter()
                .map(|tx| Buf32::from(compute_txid(tx).to_byte_array()));
            merkle_root(hashes.collect()).unwrap()
        };
        block.header.merkle_root = TxMerkleNode::from_byte_array(reordered_root.0);

        let proof = TxidInclusionProof::generate(&reordered, 1).expect("valid index");
        assert!(
            proof.verify(&block.txdata[0], reordered_root, block.txdata.len()),
            "the proof must verify against the header, or this test proves nothing"
        );

        let err = check_block_integrity(&block, Some(&proof)).unwrap_err();
        assert!(matches!(err, L1BodyError::InvalidInclusionProof), "{err}");
    }
}
