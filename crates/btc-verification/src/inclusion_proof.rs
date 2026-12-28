//! Merkle inclusion proofs for Bitcoin transactions.
//!
//! Provides [`TxidInclusionProof`] for generating and verifying that a transaction is included
//! in a block by reconstructing the Merkle root from sibling hashes.

use bitcoin::Transaction;
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use strata_btc_types::TxidExt;
use strata_identifiers::Buf32;

use crate::{
    compute_txid,
    merkle::{merkle_path, merkle_root_from_path, merkle_tree_depth},
};

/// A Merkle inclusion proof for a Bitcoin transaction, consisting of the transaction's position
/// in the block and the sibling hashes at each tree level needed to reconstruct the Merkle root.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode, Serialize, Deserialize)]
pub struct TxidInclusionProof {
    /// The 0-based position (index) of the transaction within the block's transaction list
    /// for which this proof is generated.
    position: u32,

    /// The sibling hashes needed to reconstruct the Merkle root when combined with the target
    /// transaction's own ID. These are the Merkle tree nodes at each level that pair with the
    /// current hash (either on the left or the right) to produce the next level of the tree.
    siblings: Vec<Buf32>,
}

impl TxidInclusionProof {
    /// Creates a new inclusion proof from a transaction's position and its Merkle siblings.
    pub fn new(position: u32, siblings: Vec<Buf32>) -> Self {
        Self { position, siblings }
    }

    /// Returns the sibling hashes that form the proof path from the leaf to the root.
    pub fn siblings(&self) -> &[Buf32] {
        &self.siblings
    }

    /// Returns the 0-based index of the transaction within the block.
    pub fn position(&self) -> u32 {
        self.position
    }

    /// Generates a Merkle inclusion proof for the transaction at `idx` within the given
    /// `transactions` list.
    ///
    /// Computes all transaction IDs via [`compute_txid`], then walks the Merkle tree to extract
    /// the sibling hashes needed to reconstruct the root from the target transaction's position.
    ///
    /// Bitcoin's Merkle tree duplicates the last element when a level has an odd number of nodes.
    ///
    /// Returns `None` if `idx` is out of bounds for `transactions`, which includes the case of an
    /// empty list. The bound is checked before any transaction is hashed, so a bad index costs
    /// nothing.
    pub fn generate(transactions: &[Transaction], idx: u32) -> Option<Self> {
        if idx as usize >= transactions.len() {
            return None;
        }

        let txids = transactions
            .iter()
            .map(|tx| compute_txid(tx).to_buf32())
            .collect();
        let siblings = merkle_path(txids, idx)?;

        Some(TxidInclusionProof::new(idx, siblings))
    }

    /// Computes the Merkle root for the given `transaction` by hashing it with each sibling
    /// in sequence, using the proof's stored position to determine left/right ordering at
    /// each tree level.
    pub fn compute_root(&self, transaction: &Transaction) -> Buf32 {
        merkle_root_from_path(
            compute_txid(transaction).to_buf32(),
            self.siblings.iter().copied(),
            self.position,
        )
    }

    /// Verifies the inclusion proof of the given `transaction` against the provided Merkle `root`.
    ///
    /// `tx_count` is the number of transactions in the block the `root` commits to. It must come
    /// from a source the `root` authenticates, never from the proof itself.
    ///
    /// The proof is rejected unless:
    ///
    /// - `tx_count` is non-zero;
    /// - [`position`](Self::position) is a valid leaf index (`< tx_count`); and
    /// - the number of siblings equals the tree depth `ceil(log2(tx_count))`.
    ///
    /// The depth check stops a 64-byte transaction from being used as an inner node
    /// (CVE-2017-12842) only when `tx_count` is the real count. A count taken from an unverified
    /// body can be chosen to fit a forged proof.
    pub fn verify(&self, transaction: &Transaction, root: Buf32, tx_count: usize) -> bool {
        if tx_count == 0 || self.position as usize >= tx_count {
            return false;
        }
        if self.siblings.len() != merkle_tree_depth(tx_count) {
            return false;
        }
        self.compute_root(transaction) == root
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::{TxMerkleNode, hashes::Hash, merkle_tree};
    use proptest::{prelude::*, sample::Index};
    use strata_test_utils_btc::BtcMainnetSegment;

    use super::*;
    use crate::test_utils::arb_distinct_txs;

    fn bitcoin_txid_root(txs: &[Transaction]) -> Buf32 {
        let txids = txs
            .iter()
            .map(|tx| TxMerkleNode::from_raw_hash(tx.compute_txid().to_raw_hash()));
        let root = merkle_tree::calculate_root(txids).expect("transactions are not empty");
        Buf32::from(root.to_byte_array())
    }

    proptest! {
        #[test]
        fn proof_verifies_for_every_position(txs in arb_distinct_txs(1..20)) {
            let root = bitcoin_txid_root(&txs);
            for (idx, tx) in txs.iter().enumerate() {
                let proof = TxidInclusionProof::generate(&txs, idx as u32).expect("valid index");
                prop_assert!(proof.verify(tx, root, txs.len()), "idx={}", idx);
            }
        }

        #[test]
        fn altered_proof_is_rejected(
            txs in arb_distinct_txs(2..20),
            idx in any::<Index>(),
            other_position in prop_oneof![0..32u32, any::<u32>()],
            level in any::<Index>(),
            flipped_byte in 0..32usize,
            flipped_bits in 1..=u8::MAX,
        ) {
            let root = bitcoin_txid_root(&txs);
            let idx = idx.index(txs.len());
            let tx = &txs[idx];
            let proof = TxidInclusionProof::generate(&txs, idx as u32).expect("valid index");
            let siblings = proof.siblings().to_vec();

            if other_position != proof.position() {
                let moved = TxidInclusionProof::new(other_position, siblings.clone());
                prop_assert!(!moved.verify(tx, root, txs.len()));
            }

            let mut corrupted = siblings.clone();
            corrupted[level.index(siblings.len())].0[flipped_byte] ^= flipped_bits;
            let corrupted = TxidInclusionProof::new(proof.position(), corrupted);
            prop_assert!(!corrupted.verify(tx, root, txs.len()));

            let shortened = siblings[..siblings.len() - 1].to_vec();
            let shortened = TxidInclusionProof::new(proof.position(), shortened);
            // Checked against the root it does reach, so only the depth check can reject it.
            prop_assert!(!shortened.verify(tx, shortened.compute_root(tx), txs.len()));
        }
    }

    #[test]
    fn test_l1_tx_proof() {
        let btc_chain = BtcMainnetSegment::load();
        let block = btc_chain.get_block_at(40_321).unwrap();
        let merkle_root: Buf32 = block.header.merkle_root.to_byte_array().into();
        let txs = &block.txdata;

        for (idx, tx) in txs.iter().enumerate() {
            let proof = TxidInclusionProof::generate(txs, idx as u32).expect("valid index");
            assert!(proof.verify(tx, merkle_root, txs.len()));
        }
    }

    /// Guards against the inclusion-proof forgery: binding the proof to the block's tree depth and
    /// leaf count makes wrong-length proofs and out-of-range positions unverifiable.
    #[test]
    fn test_forged_inclusion_proof_is_rejected() {
        let block = BtcMainnetSegment::load_full_block();
        let merkle_root: Buf32 = block.header.merkle_root.to_byte_array().into();
        let txs = &block.txdata;
        let tx_count = txs.len();
        assert!(tx_count > 1, "need a multi-transaction block");

        let coinbase = &txs[0];

        // Forgery 1: a zero-length proof that claims the coinbase's own txid is the Merkle root.
        // Rejected because the sibling count no longer matches the tree depth. This is the
        // primitive behind the 64-byte node/tx second-preimage attack: an internal Merkle node
        // presented as a leaf produces a proof shorter than the true tree depth.
        let empty_proof = TxidInclusionProof::new(0, vec![]);
        let coinbase_txid = compute_txid(coinbase).to_buf32();
        assert!(!empty_proof.verify(coinbase, coinbase_txid, tx_count));

        // Forgery 2: an out-of-range position that verifies against the real Merkle root because
        // only the low `siblings.len()` bits feed left/right ordering. Rejected by the leaf-index
        // bound.
        let valid = TxidInclusionProof::generate(txs, 0).expect("valid index");
        let depth = valid.siblings().len();
        let bogus_position = 1usize << depth;
        assert!(
            bogus_position >= tx_count,
            "position should be out of range"
        );
        let forged_position =
            TxidInclusionProof::new(bogus_position as u32, valid.siblings().to_vec());
        assert!(!forged_position.verify(coinbase, merkle_root, tx_count));

        // The genuine proof still verifies.
        assert!(valid.verify(coinbase, merkle_root, tx_count));
    }

    /// An out-of-range index has no proof to return. The empty-list case matters most: the worker
    /// asks for index 0 on every block, so a block with no transactions must yield `None` instead
    /// of taking down the process.
    #[test]
    fn test_generate_rejects_out_of_range_index() {
        let block = BtcMainnetSegment::load_full_block();
        let txs = &block.txdata;

        assert!(TxidInclusionProof::generate(txs, txs.len() as u32).is_none());
        assert!(TxidInclusionProof::generate(txs, u32::MAX).is_none());
        assert!(TxidInclusionProof::generate(&[], 0).is_none());
    }
}
