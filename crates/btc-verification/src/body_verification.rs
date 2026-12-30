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
//! - The txids of all transactions give the merkle root in the header.
//! - No repeated transactions that leave the merkle root unchanged, since the root would then not
//!   identify one transaction list (CVE-2012-2459). [`merkle_root`](crate::merkle_root) rejects
//!   them. Other repeats leave the root unambiguous, so the header still binds the body.
//! - No tree nodes passed off as transactions, or the reverse. Both are 64 bytes when a transaction
//!   is that small (CVE-2017-12842). All leaves of a tree are at the same depth, so either trick
//!   has to turn the first leaf into something else too, and that has to be a coinbase. A coinbase
//!   starts with a null outpoint, so faking one takes a txid with about 27 fixed bytes.
//! - No witness data that the coinbase does not commit to, since the txid merkle root does not
//!   cover witness data (BIP141). This covers the witness data in a [`ScannedBlock`], which is that
//!   of the coinbase and the selected transactions.
//!
//! The last rule says nothing about the witness data that a [`ScannedBlock`] leaves out. A prover
//! can run the ASM on a block whose left-out witness data is missing or wrong, but the result is
//! the same as for the correct block, which has the same header. The native worker is stricter,
//! because [`EncodedBlock::new`](crate::EncodedBlock::new) computes the witness root from all of
//! it.
//!
//! Rules outside that set are left to Bitcoin: breaking one means mining a block the network then
//! orphans, so it reaches the ASM only as part of a chain that out-mines the honest one. The rules
//! above are the exceptions. A body that breaks one reuses the header of a block Bitcoin accepts,
//! so it carries the same accumulated work as the honest body and no comparison of chains separates
//! them.

use bitcoin::{Transaction, WitnessCommitment, consensus::serialize, hashes::Hash};
use strata_btc_sha256d::Sha256d;
use strata_identifiers::Buf32;

use crate::{
    ScannedBlock,
    block::WitnessProof,
    errors::L1BodyError,
    inclusion_proof::TxidInclusionProof,
    merkle::{digest_merkle_root, merkle_root_from_shared_proof},
};

/// Checks that `block` is the body its header commits to.
///
/// The txids of all transactions must give the header's merkle root. That covers everything but
/// witness data. If the coinbase has a witness commitment, the witness data in `block` is checked
/// against it, and `coinbase_inclusion_proof` must be valid. If it has none, there must be no
/// witness data.
///
/// # Returns
///
/// The root of the block's wtxid tree. A block without a witness commitment has no witness data, so
/// that is the header's merkle root. The coinbase counts as zero in the tree only if there is a
/// commitment.
///
/// # Errors
///
/// Returns a [`L1BodyError`] if any of the integrity checks fail.
pub fn check_block_integrity(
    block: &ScannedBlock,
    coinbase_inclusion_proof: Option<&TxidInclusionProof>,
) -> Result<Buf32, L1BodyError> {
    let coinbase = block.coinbase();
    if !coinbase.is_coinbase() {
        return Err(L1BodyError::NotCoinbase);
    }

    let merkle_root = block.header().merkle_root.to_byte_array();
    if digest_merkle_root(block.txids().to_vec())?.to_bytes() != merkle_root {
        return Err(L1BodyError::MerkleRootMismatch);
    }

    match (
        witness_commitment_from_coinbase(coinbase),
        block.witness_proof(),
    ) {
        (Some(commitment), Some(proof)) => {
            check_witness_data(block, commitment, proof)?;
            check_coinbase_inclusion(block, coinbase_inclusion_proof)?;
            Ok(proof.root)
        }
        (Some(_), None) => Err(L1BodyError::MissingWitnessData),
        // Per BIP141 a block may omit the commitment only when no transaction has witness data.
        (None, Some(_)) => Err(L1BodyError::UncommittedWitnessData),
        (None, None) => Ok(merkle_root.into()),
    }
}

/// Checks that `proof` puts the coinbase of `block` at leaf 0 of the header's merkle tree.
fn check_coinbase_inclusion(
    block: &ScannedBlock,
    proof: Option<&TxidInclusionProof>,
) -> Result<(), L1BodyError> {
    let proof = proof.ok_or(L1BodyError::MissingInclusionProof)?;
    let root = block.header().merkle_root.to_byte_array().into();
    if proof.position() != 0 || !proof.verify(block.coinbase(), root, block.txids().len()) {
        return Err(L1BodyError::InvalidInclusionProof);
    }
    Ok(())
}

/// Checks the witness data in `block` against `commitment`, which must come from its coinbase.
///
/// The txids must be checked against the header first. They fix the number of transactions and the
/// position of each one, which this relies on.
fn check_witness_data(
    block: &ScannedBlock,
    commitment: WitnessCommitment,
    proof: &WitnessProof,
) -> Result<(), L1BodyError> {
    // The coinbase's witness must have exactly one element of 32 bytes.
    let witness: Vec<_> = block.coinbase().input[0].witness.iter().collect();
    let [reserved_value] = witness[..] else {
        return Err(L1BodyError::InvalidCoinbaseWitness);
    };
    let reserved_value: [u8; 32] = reserved_value
        .try_into()
        .map_err(|_| L1BodyError::InvalidCoinbaseWitness)?;

    // The commitment hashes the root, so it is enough to check the claimed root here.
    let mut hasher = Sha256d::new();
    let computed_commitment = hasher.hash_pair(&proof.root.0.into(), &reserved_value.into());
    if commitment.to_byte_array() != computed_commitment.to_bytes() {
        return Err(L1BodyError::WitnessCommitmentMismatch);
    }

    if block.selected_txs().is_empty() {
        return Ok(());
    }
    let wtxids = block
        .selected_txs()
        .iter()
        .zip(&proof.positions)
        .map(|(tx, position)| (*position, hasher.hash(&serialize(tx))))
        .collect();
    let root = merkle_root_from_shared_proof(block.txids().len(), wtxids, &proof.siblings);
    if root.is_none_or(|root| root.to_bytes() != proof.root.0) {
        return Err(L1BodyError::InvalidWitnessProof);
    }
    Ok(())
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
    use bitcoin::{Block, Script, TxIn, TxMerkleNode, Witness, consensus::Decodable};
    use proptest::{prelude::*, sample::Index};
    use strata_test_utils_btc::BtcMainnetSegment;

    use super::*;
    use crate::{
        block::{EncodedBlock, EncodedWitness, RawBytes},
        compute_txid,
        errors::MerkleRootError,
        merkle_root,
        test_utils::{
            add_missing_inputs, arb_bytes, arb_distinct_txs, encode, scan, starts_with_op_return,
        },
    };

    fn check_block_integrity(block: &Block) -> Result<Buf32, L1BodyError> {
        let proof = TxidInclusionProof::generate(&block.txdata, 0);
        super::check_block_integrity(&scan(block), proof.as_ref())
    }

    #[test]
    fn test_block_with_valid_witness() {
        let block = BtcMainnetSegment::load_full_block();
        let root = check_block_integrity(&block).unwrap();
        assert_eq!(root.0, block.witness_root().unwrap().to_byte_array());
    }

    #[test]
    fn test_bad_coinbase_inclusion_proof_is_rejected() {
        let block = BtcMainnetSegment::load_full_block();
        let err = super::check_block_integrity(&scan(&block), None).unwrap_err();
        assert!(matches!(err, L1BodyError::MissingInclusionProof), "{err}");

        let other_tx = TxidInclusionProof::generate(&block.txdata, 1);
        let err = super::check_block_integrity(&scan(&block), other_tx.as_ref()).unwrap_err();
        assert!(matches!(err, L1BodyError::InvalidInclusionProof), "{err}");
    }

    /// Returns the mainnet block after `tamper` edits it.
    ///
    /// `tamper` may change only witnesses. Txids do not cover those, so the merkle root must still
    /// match, which leaves the witness checks as the only ones that can reject the block.
    fn block_with_tampered_witness(tamper: impl FnOnce(&mut Block)) -> Block {
        let mut block = BtcMainnetSegment::load_full_block();
        tamper(&mut block);
        assert!(
            block.check_merkle_root(),
            "the header must still commit to the txids, or this test proves nothing"
        );
        block
    }

    /// Checks the mainnet block as a dishonest prover would encode it.
    fn check_forged(tamper: impl FnOnce(&mut EncodedWitness)) -> Result<Buf32, L1BodyError> {
        let block = BtcMainnetSegment::load_full_block();
        let proof = TxidInclusionProof::generate(&block.txdata, 0);
        let mut encoded = encode(&block);
        tamper(encoded.witness.as_mut().expect("segwit block"));
        super::check_block_integrity(&scan_encoded(&encoded), proof.as_ref())
    }

    fn scan_encoded(encoded: &EncodedBlock) -> ScannedBlock {
        ScannedBlock::scan(encoded, Script::is_op_return).expect("well-formed encoding")
    }

    #[test]
    fn test_forged_witness_root_is_rejected() {
        let err = check_forged(|witness| witness.root.0[0] ^= 1).unwrap_err();
        assert!(
            matches!(err, L1BodyError::WitnessCommitmentMismatch),
            "{err}"
        );
    }

    #[test]
    fn test_forged_selected_witness_is_rejected() {
        let last = encode(&BtcMainnetSegment::load_full_block())
            .witness
            .expect("segwit block")
            .selected
            .len()
            - 1;
        for idx in [0, last] {
            // The witness of the first input is dropped, or gets an element if it has none.
            let err = check_forged(|witness| {
                let bytes = &mut witness.selected[idx].0;
                let mut rest = bytes.as_slice();
                let mut first = Witness::consensus_decode_from_finite_reader(&mut rest).unwrap();
                if first.is_empty() {
                    first.push([1]);
                } else {
                    first.clear();
                }
                *bytes = [serialize(&first).as_slice(), rest].concat();
            })
            .unwrap_err();
            assert!(
                matches!(err, L1BodyError::InvalidWitnessProof),
                "at {idx}: {err}"
            );
        }
    }

    #[test]
    fn test_forged_witness_proof_is_rejected() {
        let forgeries: [fn(&mut Vec<Buf32>); 4] = [
            |siblings| siblings[0].0[0] ^= 1,
            |siblings| siblings.truncate(siblings.len() - 1),
            |siblings| siblings.push(Buf32::zero()),
            |siblings| siblings.clear(),
        ];
        for (case, forge) in forgeries.into_iter().enumerate() {
            let err = check_forged(|witness| forge(&mut witness.siblings)).unwrap_err();
            assert!(
                matches!(err, L1BodyError::InvalidWitnessProof),
                "case {case}: {err}"
            );
        }
    }

    #[test]
    fn test_missing_witness_data_is_rejected() {
        let mut encoded = encode(&BtcMainnetSegment::load_full_block());
        encoded.witness = None;
        let err = super::check_block_integrity(&scan_encoded(&encoded), None).unwrap_err();
        assert!(matches!(err, L1BodyError::MissingWitnessData), "{err}");
    }

    /// Covers a transaction whose witness is not part of the encoding, so only the witness root
    /// that [`EncodedBlock::new`] computes can give it away.
    #[test]
    fn test_changed_witness_is_rejected() {
        let block = block_with_tampered_witness(|block| {
            let input = block.txdata[1..]
                .iter_mut()
                .filter(|tx| !starts_with_op_return(tx))
                .flat_map(|tx| &mut tx.input)
                .find(|input| !input.witness.is_empty())
                .expect("the block has a segwit spend");
            input.witness.push([0]);
        });

        let err = check_block_integrity(&block).unwrap_err();
        assert!(
            matches!(err, L1BodyError::WitnessCommitmentMismatch),
            "{err}"
        );
    }

    /// The witness root leaves out the coinbase's own wtxid, so only the commitment covers the
    /// reserved value.
    #[test]
    fn test_changed_reserved_value_is_rejected() {
        let block = block_with_tampered_witness(|block| {
            let witness = &mut block.txdata[0].input[0].witness;
            let mut reserved_value = witness.nth(0).expect("reserved value").to_vec();
            reserved_value[0] ^= 1;
            *witness = Witness::from_slice(&[reserved_value]);
        });

        let err = check_block_integrity(&block).unwrap_err();
        assert!(
            matches!(err, L1BodyError::WitnessCommitmentMismatch),
            "{err}"
        );
    }

    #[test]
    fn test_malformed_coinbase_witness_is_rejected() {
        let cases: [&[&[u8]]; 4] = [&[], &[&[0; 32], &[0; 32]], &[&[0; 31]], &[&[0; 33]]];
        for items in cases {
            let block = block_with_tampered_witness(|block| {
                block.txdata[0].input[0].witness = Witness::from_slice(items);
            });

            let err = check_block_integrity(&block).unwrap_err();
            assert!(
                matches!(err, L1BodyError::InvalidCoinbaseWitness),
                "items={items:?}: {err}"
            );
        }
    }

    /// The witness root leaves out the coinbase's own wtxid, so the commitment still matches when
    /// the rest of the coinbase changes. Only the merkle root binds the coinbase to the header.
    #[test]
    fn test_changed_coinbase_is_rejected() {
        let mut block = BtcMainnetSegment::load_full_block();
        block.txdata[0].output[0].value += bitcoin::Amount::ONE_SAT;

        let err = check_block_integrity(&block).unwrap_err();
        assert!(matches!(err, L1BodyError::MerkleRootMismatch), "{err}");
    }

    #[test]
    fn test_first_transaction_must_be_a_coinbase() {
        let mut block = BtcMainnetSegment::load_full_block();
        block.txdata.remove(0);

        let err = check_block_integrity(&block).unwrap_err();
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

        let root = check_block_integrity(&block).unwrap();
        assert_eq!(root.0, block.header.merkle_root.to_byte_array());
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
        fn txid_root_matches_bitcoin(mut txdata in arb_distinct_txs(1..20)) {
            add_missing_inputs(&mut txdata);
            let mut block = legacy_block(1);
            block.txdata = txdata;
            let scanned = scan(&block);
            prop_assert_eq!(
                digest_merkle_root(scanned.txids().to_vec()).unwrap().to_bytes(),
                block.compute_merkle_root().unwrap().to_byte_array()
            );
        }

        /// Bitcoin's own tree duplicates the last node of an odd-sized level. That duplication is
        /// normal and must not be mistaken for a mutated body. If it were, the ASM would halt on
        /// ordinary mainnet blocks, which is worse than the bug this check exists to catch.
        #[test]
        fn honest_legacy_block_is_accepted(tx_count in 1..100usize) {
            let block = legacy_block(tx_count);
            let root = check_block_integrity(&block).expect("the honest block verifies");
            prop_assert_eq!(root.0, block.header.merkle_root.to_byte_array());
        }

        /// Without a witness commitment, the merkle root is all that binds the body to the header.
        #[test]
        fn changed_legacy_tx_is_rejected(tx_count in 1..20usize, idx in any::<Index>()) {
            let mut block = legacy_block(tx_count);
            block.txdata[idx.index(tx_count)].output[0].value += bitcoin::Amount::ONE_SAT;

            let err = check_block_integrity(&block).unwrap_err();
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
            let err = check_block_integrity(&mutated).unwrap_err();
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

            let err = check_block_integrity(&block).unwrap_err();
            prop_assert!(matches!(err, L1BodyError::UncommittedWitnessData), "{}", err);
        }
    }

    /// The same mutation on a block with a witness commitment.
    #[test]
    fn test_merkle_mutation_rejected_segwit() {
        let block = BtcMainnetSegment::load_full_block();
        check_block_integrity(&block).expect("the honest block verifies");

        let mutated = mutate(&block);
        assert!(mutated.txdata.len() > block.txdata.len(), "the body grew");
        assert!(
            mutated.check_merkle_root(),
            "the mutation must not change the merkle root, or this test proves nothing"
        );

        let err = check_block_integrity(&mutated).unwrap_err();
        assert!(
            matches!(err, L1BodyError::MerkleRoot(MerkleRootError::EqualSiblings)),
            "{err}"
        );
    }

    /// CVE-2017-12842: the nodes one level above the leaves give the same root, and each is hashed
    /// from 64 bytes, so a prover could try to pass those off as transactions. They do not parse as
    /// ones, since the first would need a null outpoint inside a txid.
    #[test]
    fn test_inner_nodes_do_not_pass_as_transactions() {
        let block = legacy_block(8);
        let txids: Vec<_> = block.txdata.iter().map(compute_txid).collect();
        let nodes: Vec<Vec<u8>> = txids
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| [pair[0].to_byte_array(), pair[1].to_byte_array()].concat())
            .collect();
        let mut hasher = Sha256d::new();
        let parents = nodes.iter().map(|node| hasher.hash(node)).collect();
        assert_eq!(
            digest_merkle_root(parents).unwrap().to_bytes(),
            block.header.merkle_root.to_byte_array(),
            "the nodes must give the header's root, or this test proves nothing"
        );

        let mut stripped_block = serialize(&block.header);
        stripped_block.push(nodes.len() as u8);
        stripped_block.extend(nodes.concat());
        let encoded = EncodedBlock {
            stripped_block: RawBytes(stripped_block),
            witness: None,
        };
        let err = ScannedBlock::scan(&encoded, Script::is_op_return).unwrap_err();
        assert!(matches!(err, L1BodyError::Malformed(_)), "{err}");
    }
}
