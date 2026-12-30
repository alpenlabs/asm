//! Reads an encoded block without decoding all of it.
//!
//! [`EncodedBlock`] is a block that nothing has looked at yet. [`ScannedBlock`] checks and hashes
//! every transaction in one, but decodes only those the caller asks for.

use bitcoin::{
    Block, Script, Transaction, Witness,
    block::Header,
    consensus::{
        Decodable, Encodable,
        encode::{Error as EncodeError, VarInt, deserialize, serialize},
    },
};
use ssz::{Decode, DecodeError};
use ssz_derive::{Decode, Encode};
use strata_btc_sha256d::{Digest, Sha256d};
use strata_identifiers::Buf32;

use crate::{
    errors::L1BodyError, hash::encode_without_witness, merkle::shared_merkle_proof,
    tx_scanner::TxScanner,
};

/// The smallest encoding of a transaction, with one input, one output, and empty scripts.
const MIN_TX_SIZE: usize = 60;

/// A block with only the witness data that its reader needs.
///
/// That is the witness data of the coinbase and of the transactions the reader selects. Witness
/// data is about half of a full block, so leaving the rest out spares the guest from hashing it.
///
/// Nothing in here is trusted. [`ScannedBlock::scan`] rejects a malformed block, and
/// [`check_block_integrity`](crate::check_block_integrity) checks the content against the header.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct EncodedBlock {
    /// The block's consensus encoding, with every transaction encoded without witness data.
    pub(crate) stripped_block: RawBytes,
    /// `None` if no transaction has witness data.
    pub(crate) witness: Option<EncodedWitness>,
}

/// The witness data in an [`EncodedBlock`], with its proof.
///
/// A transaction's witness data is the consensus encoding of each input's witness, in order.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub(crate) struct EncodedWitness {
    /// The root of the block's wtxid tree.
    pub(crate) root: Buf32,
    pub(crate) coinbase: RawBytes,
    /// The witness data of each selected transaction, in block order.
    pub(crate) selected: Vec<RawBytes>,
    /// One Merkle proof for all selected transactions.
    pub(crate) siblings: Vec<Buf32>,
}

/// Bytes that encode in SSZ like a `Vec<u8>`, but decode with one copy.
///
/// A `Vec<u8>` decodes one byte at a time, which is slow in the guest.
#[derive(Clone, Debug, PartialEq, Eq, Encode)]
#[ssz(struct_behaviour = "transparent")]
pub(crate) struct RawBytes(pub(crate) Vec<u8>);

impl Decode for RawBytes {
    fn is_ssz_fixed_len() -> bool {
        false
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        Ok(Self(bytes.to_vec()))
    }
}

/// A block scanned for the parts its caller reads.
///
/// Those are the header, the coinbase, the txid of each transaction, and the transactions the
/// caller selects. Decoding the rest is most of the cost of reading a block in the guest, so they
/// are only checked and hashed.
///
/// It can only be built from an [`EncodedBlock`]. The native worker and the guest both build it
/// this way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannedBlock {
    header: Header,
    coinbase: Transaction,
    selected_txs: Vec<Transaction>,
    txids: Vec<Digest>,
    witness_proof: Option<WitnessProof>,
}

/// What ties the witness data in a [`ScannedBlock`] to the witness commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WitnessProof {
    /// The claimed root of the block's wtxid tree.
    pub(crate) root: Buf32,
    /// The index of each selected transaction in the block. The scan finds these, so the encoding
    /// does not have them.
    pub(crate) positions: Vec<usize>,
    /// The claimed proof that the selected transactions are in that tree.
    pub(crate) siblings: Vec<Buf32>,
}

impl EncodedBlock {
    /// Encodes `block`, with the witness data of the coinbase and of each transaction whose first
    /// output script `select` accepts.
    ///
    /// `select` must be the rule that the block is later scanned with. The block is rejected if the
    /// two select different transactions.
    ///
    /// This computes the witness root from all of the block's witness data. So
    /// [`check_block_integrity`](crate::check_block_integrity) rejects the result if any of it is
    /// wrong, not only the parts that are kept.
    pub fn new(block: &Block, select: impl Fn(&Script) -> bool) -> Self {
        let mut stripped_block = serialize(&block.header);
        VarInt::from(block.txdata.len())
            .consensus_encode(&mut stripped_block)
            .expect("writing to a Vec cannot fail");
        for tx in &block.txdata {
            encode_without_witness(tx, &mut stripped_block);
        }

        Self {
            stripped_block: RawBytes(stripped_block),
            witness: block
                .txdata
                .iter()
                .any(has_witness)
                .then(|| EncodedWitness::new(&block.txdata, select)),
        }
    }

    /// Decodes the block header, and nothing after it.
    pub fn header(&self) -> Result<Header, EncodeError> {
        Header::consensus_decode_from_finite_reader(&mut self.stripped_block.0.as_slice())
    }
}

impl EncodedWitness {
    /// # Panics
    ///
    /// Panics if `txs` is empty.
    fn new(txs: &[Transaction], select: impl Fn(&Script) -> bool) -> Self {
        let mut hasher = Sha256d::new();
        let mut wtxids: Vec<_> = txs.iter().map(|tx| hasher.hash(&serialize(tx))).collect();
        // BIP141: the coinbase counts as zero, since it holds the commitment to this tree.
        wtxids[0] = [0; 32].into();

        let (positions, selected) = txs
            .iter()
            .enumerate()
            .skip(1)
            .filter(|(_, tx)| first_output_script(tx).is_some_and(&select))
            .map(|(position, tx)| (position, RawBytes(encode_witness(tx))))
            .unzip();
        let (root, siblings) = shared_merkle_proof(wtxids, positions);

        Self {
            root: root.to_bytes().into(),
            coinbase: RawBytes(encode_witness(&txs[0])),
            selected,
            siblings,
        }
    }
}

impl ScannedBlock {
    /// Scans `block`, and decodes the transactions whose first output script `select` accepts.
    ///
    /// The coinbase is always decoded and never selected. A transaction with no outputs is not
    /// selected either.
    ///
    /// # Errors
    ///
    /// Returns an error if the block or its witness data is malformed, or if the witness data is
    /// not for as many transactions as `select` accepts.
    pub fn scan(
        block: &EncodedBlock,
        select: impl Fn(&Script) -> bool,
    ) -> Result<Self, L1BodyError> {
        let StrippedBlock {
            header,
            mut coinbase,
            mut selected_txs,
            positions,
            txids,
        } = scan_stripped_block(&block.stripped_block.0, select)?;

        let mut witness_proof = None;
        if let Some(witness) = &block.witness {
            if witness.selected.len() != selected_txs.len() {
                return Err(L1BodyError::WitnessCountMismatch {
                    expected: selected_txs.len(),
                    found: witness.selected.len(),
                });
            }
            decode_witness(&mut coinbase, &witness.coinbase.0)?;
            for (tx, bytes) in selected_txs.iter_mut().zip(&witness.selected) {
                decode_witness(tx, &bytes.0)?;
            }
            witness_proof = Some(WitnessProof {
                root: witness.root,
                positions,
                siblings: witness.siblings.clone(),
            });
        }

        Ok(Self {
            header,
            coinbase,
            selected_txs,
            txids,
            witness_proof,
        })
    }

    /// Returns the block header.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// Returns the first transaction. Nothing has checked yet that it is a valid coinbase.
    pub fn coinbase(&self) -> &Transaction {
        &self.coinbase
    }

    /// Returns the transactions that the scan selected, in block order.
    ///
    /// Their witness data is only trusted after
    /// [`check_block_integrity`](crate::check_block_integrity).
    pub fn selected_txs(&self) -> &[Transaction] {
        &self.selected_txs
    }

    /// Returns the txid of each transaction, in block order.
    pub(crate) fn txids(&self) -> &[Digest] {
        &self.txids
    }

    /// Returns the proof for the block's witness data, or `None` if it came without any.
    pub(crate) fn witness_proof(&self) -> Option<&WitnessProof> {
        self.witness_proof.as_ref()
    }
}

/// What a scan finds in [`EncodedBlock::stripped_block`].
struct StrippedBlock {
    header: Header,
    coinbase: Transaction,
    selected_txs: Vec<Transaction>,
    /// The index of each selected transaction in the block.
    positions: Vec<usize>,
    txids: Vec<Digest>,
}

/// Scans a block whose transactions are encoded without witness data.
///
/// Each txid is the double SHA-256 of the transaction's own bytes in `bytes`. That equals
/// [`compute_txid`](crate::compute_txid), since every encoding the scanner accepts is the one the
/// transaction encodes to.
fn scan_stripped_block(
    bytes: &[u8],
    select: impl Fn(&Script) -> bool,
) -> Result<StrippedBlock, EncodeError> {
    let mut body = bytes;
    let header = Header::consensus_decode_from_finite_reader(&mut body)?;
    let tx_count = VarInt::consensus_decode_from_finite_reader(&mut body)?.0;

    if tx_count == 0 {
        return Err(EncodeError::ParseFailed("block has no transactions"));
    }

    let mut scanner = TxScanner::new(body);
    let mut hasher = Sha256d::new();
    // The count is not checked yet, so cap it by what fits in `body`.
    let mut txids = Vec::with_capacity((tx_count as usize).min(body.len() / MIN_TX_SIZE));

    let coinbase = scanner.scan_tx()?;
    txids.push(hasher.hash(coinbase.bytes));
    let coinbase = deserialize(coinbase.bytes)?;

    let mut selected_txs = Vec::new();
    let mut positions = Vec::new();
    for _ in 1..tx_count {
        let tx = scanner.scan_tx()?;
        if tx.first_output_script.is_some_and(&select) {
            selected_txs.push(deserialize(tx.bytes)?);
            positions.push(txids.len());
        }
        txids.push(hasher.hash(tx.bytes));
    }
    if !scanner.remaining().is_empty() {
        return Err(EncodeError::ParseFailed(
            "data not consumed entirely when explicitly deserializing",
        ));
    }

    Ok(StrippedBlock {
        header,
        coinbase,
        selected_txs,
        positions,
        txids,
    })
}

fn first_output_script(tx: &Transaction) -> Option<&Script> {
    tx.output
        .first()
        .map(|output| output.script_pubkey.as_script())
}

fn has_witness(tx: &Transaction) -> bool {
    tx.input.iter().any(|input| !input.witness.is_empty())
}

fn encode_witness(tx: &Transaction) -> Vec<u8> {
    tx.input
        .iter()
        .flat_map(|input| serialize(&input.witness))
        .collect()
}

/// Sets the witness of each input of `tx` from the encoding [`encode_witness`] gives.
fn decode_witness(tx: &mut Transaction, mut bytes: &[u8]) -> Result<(), EncodeError> {
    for input in &mut tx.input {
        input.witness = Witness::consensus_decode_from_finite_reader(&mut bytes)?;
    }
    if !bytes.is_empty() {
        return Err(EncodeError::ParseFailed("witness data has trailing bytes"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use bitcoin::hashes::Hash;
    use proptest::prelude::*;
    use ssz::Encode;
    use strata_test_utils_btc::BtcMainnetSegment;

    use super::*;
    use crate::{
        compute_txid,
        test_utils::{arb_block, arb_damage, encode, scan, starts_with_op_return},
    };

    fn without_witness(block: &Block) -> Block {
        let mut block = block.clone();
        for input in block.txdata.iter_mut().flat_map(|tx| &mut tx.input) {
            input.witness.clear();
        }
        block
    }

    /// Checks every part of the scanned block against the block it came from.
    fn assert_scans(block: &Block) {
        let scanned = scan(block);
        let txs = &block.txdata;
        let (positions, selected): (Vec<_>, Vec<_>) = txs
            .iter()
            .enumerate()
            .skip(1)
            .filter(|(_, tx)| starts_with_op_return(tx))
            .map(|(position, tx)| (position, tx.clone()))
            .unzip();
        let txids: Vec<Digest> = txs
            .iter()
            .map(|tx| compute_txid(tx).to_byte_array().into())
            .collect();

        assert_eq!(scanned.header(), &block.header);
        assert_eq!(scanned.coinbase(), &txs[0]);
        assert_eq!(scanned.selected_txs(), selected);
        assert_eq!(scanned.txids(), txids);
        assert_eq!(
            scanned.witness_proof().is_some(),
            txs.iter().any(has_witness)
        );
        if let Some(proof) = scanned.witness_proof() {
            let root = block.witness_root().expect("the block has transactions");
            assert_eq!(proof.root.0, root.to_byte_array());
            assert_eq!(proof.positions, positions);
        }
    }

    #[test]
    fn test_mainnet_blocks_scan() {
        let block = BtcMainnetSegment::load_full_block();
        let scanned = scan(&block);
        assert!(scanned.selected_txs().iter().any(has_witness));
        assert!(
            encode(&block).ssz_bytes_len() < block.total_size() * 6 / 10,
            "most witness data is left out"
        );
        assert_scans(&block);
        assert_scans(&without_witness(&block));
        assert_scans(&BtcMainnetSegment::load_blocks()[&40_321]);
    }

    /// The guest reads this encoding, so a change here needs a new guest.
    #[test]
    fn test_encoding_layout() {
        let block = BtcMainnetSegment::load_full_block();
        let encoded = encode(&block);
        let bytes = encoded.as_ssz_bytes();
        let stripped = serialize(&without_witness(&block));
        assert_eq!(encoded.stripped_block.0, stripped);

        let witness_at = 8 + stripped.len();
        assert_eq!(bytes[..4], 8u32.to_le_bytes());
        assert_eq!(bytes[4..8], (witness_at as u32).to_le_bytes());
        assert_eq!(bytes[8..witness_at], stripped);
        // The option's tag, then the root.
        assert_eq!(bytes[witness_at], 1);
        assert_eq!(
            bytes[witness_at + 1..][..32],
            block.witness_root().unwrap().to_byte_array()
        );

        // Without witness data, only the option's tag follows the block.
        let bytes = encode(&without_witness(&block)).as_ssz_bytes();
        assert_eq!(bytes[8..], [stripped.as_slice(), &[0]].concat());
    }

    fn scan_encoded(encoded: &EncodedBlock) -> Result<ScannedBlock, L1BodyError> {
        ScannedBlock::scan(encoded, Script::is_op_return)
    }

    #[test]
    fn test_malformed_blocks_are_rejected() {
        let block = BtcMainnetSegment::load_full_block();
        let stripped = encode(&block).stripped_block.0;
        let rejects = |stripped_block: Vec<u8>| {
            let witness = None;
            assert!(
                scan_encoded(&EncodedBlock {
                    stripped_block: RawBytes(stripped_block),
                    witness
                })
                .is_err()
            );
        };

        rejects([stripped.as_slice(), &[0]].concat());
        rejects(stripped[..stripped.len() - 1].to_vec());
        rejects(serialize(&block)); // still has witness data
        rejects([&stripped[..80], &[0]].concat()); // no transactions
        let first_tx = {
            let mut bytes = Vec::new();
            encode_without_witness(&block.txdata[0], &mut bytes);
            bytes
        };
        rejects([&stripped[..80], &[0], first_tx.as_slice()].concat());
        // A count that is not minimal.
        rejects([&stripped[..80], &[0xfd, 1, 0], first_tx.as_slice()].concat());
        assert!(
            scan_encoded(&EncodedBlock {
                stripped_block: RawBytes([&stripped[..80], &[1], first_tx.as_slice()].concat()),
                witness: None,
            })
            .is_ok()
        );
    }

    #[test]
    fn test_malformed_witness_data_is_rejected() {
        let block = BtcMainnetSegment::load_full_block();
        let rejects = |tamper: fn(&mut EncodedWitness)| {
            let mut encoded = encode(&block);
            tamper(encoded.witness.as_mut().expect("segwit block"));
            assert!(scan_encoded(&encoded).is_err());
        };

        rejects(|witness| drop(witness.selected.pop()));
        rejects(|witness| witness.selected.push(RawBytes(vec![0])));
        rejects(|witness| witness.coinbase.0.push(0));
        rejects(|witness| witness.coinbase.0.clear());
        rejects(|witness| witness.selected[0].0.push(0));
        rejects(|witness| witness.selected[0].0.clear());
    }

    proptest! {
        #[test]
        fn arbitrary_blocks_scan(block in arb_block()) {
            assert_scans(&block);
        }

        #[test]
        fn ssz_roundtrips(block in arb_block()) {
            let header = block.header;
            let block = encode(&block);
            let bytes = block.as_ssz_bytes();
            prop_assert_eq!(block.ssz_bytes_len(), bytes.len());
            prop_assert_eq!(block.header().unwrap(), header);
            prop_assert_eq!(EncodedBlock::from_ssz_bytes(&bytes).unwrap(), block);
        }

        /// The scan must agree with rust-bitcoin on damaged blocks too, whether or not they still
        /// decode. A transaction with a zero input count is the one case where only rust-bitcoin
        /// may accept, since it takes the zero for the segwit marker.
        #[test]
        fn damaged_block_scans_like_rust_bitcoin(block in arb_block(), damage in arb_damage()) {
            let mut stripped_block = encode(&block).stripped_block.0;
            damage.apply(&mut stripped_block);
            let theirs = deserialize::<Block>(&stripped_block);
            match scan_stripped_block(&stripped_block, Script::is_op_return) {
                Ok(ours) => {
                    let theirs = theirs.expect("rust-bitcoin accepts what the scan accepts");
                    prop_assert_eq!(serialize(&theirs), stripped_block);
                    prop_assert_eq!(ours.header, theirs.header);
                    let txids: Vec<Digest> = theirs
                        .txdata
                        .iter()
                        .map(|tx| compute_txid(tx).to_byte_array().into())
                        .collect();
                    prop_assert_eq!(ours.txids, txids);
                }
                Err(err) => {
                    let is_ours_alone = matches!(
                        err,
                        EncodeError::ParseFailed(
                            "transaction has no inputs" | "block has no transactions"
                        )
                    );
                    prop_assert!(theirs.is_err() || is_ours_alone, "{}", err);
                }
            }
        }
    }
}
