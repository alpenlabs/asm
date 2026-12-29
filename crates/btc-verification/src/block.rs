//! Reads an encoded block without decoding all of it.
//!
//! [`ScannedBlock`] checks and hashes every transaction, but decodes only the ones the ASM reads.

use bitcoin::{
    Block, Transaction,
    block::Header,
    consensus::{
        Decodable,
        encode::{Error as EncodeError, VarInt, deserialize, serialize},
    },
};
use ssz::{Decode, DecodeError, Encode};
use strata_btc_sha256d::{Digest, Sha256d};

use crate::tx_scanner::TxScanner;

/// The smallest encoding of a transaction, with one input, one output, and empty scripts.
const MIN_TX_SIZE: usize = 60;

/// A block scanned for the parts the ASM reads.
///
/// Those are the header, the coinbase, the wtxid of each transaction, and the transactions that
/// can carry an SPS-50 tag, which have an `OP_RETURN` first output. Decoding the rest is most of
/// the cost of reading a block in the guest, so they are only checked and hashed.
///
/// It can only be built from a block's consensus encoding, so all parts always match. The native
/// worker and the guest both build it this way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannedBlock {
    bytes: Vec<u8>,
    header: Header,
    coinbase: Transaction,
    tag_candidates: Vec<Transaction>,
    wtxids: Vec<Digest>,
    has_witness: bool,
}

impl ScannedBlock {
    /// Decodes a consensus-encoded block.
    ///
    /// Accepts exactly the bytes [`bitcoin::consensus::deserialize`] accepts, except that a block
    /// with no transactions is rejected, since every block has a coinbase. Each wtxid is the
    /// double SHA-256 of the transaction's own bytes in `bytes`. That equals
    /// [`compute_wtxid`](crate::compute_wtxid), since every encoding the decoder accepts is the one
    /// it re-encodes to.
    pub fn decode(bytes: &[u8]) -> Result<Self, EncodeError> {
        let mut body = bytes;
        let header = Header::consensus_decode_from_finite_reader(&mut body)?;
        let tx_count = VarInt::consensus_decode_from_finite_reader(&mut body)?.0;

        if tx_count == 0 {
            return Err(EncodeError::ParseFailed("block has no transactions"));
        }

        let mut scanner = TxScanner::new(body);
        let mut hasher = Sha256d::new();
        // The count is not checked yet, so cap it by what fits in `body`.
        let mut wtxids = Vec::with_capacity((tx_count as usize).min(body.len() / MIN_TX_SIZE));

        let coinbase = scanner.scan_tx()?;
        wtxids.push(hasher.hash(coinbase.bytes));
        let mut has_witness = coinbase.has_witness;
        let coinbase = deserialize(coinbase.bytes)?;

        let mut tag_candidates = Vec::new();
        for _ in 1..tx_count {
            let tx = scanner.scan_tx()?;
            wtxids.push(hasher.hash(tx.bytes));
            has_witness |= tx.has_witness;
            if tx.starts_with_op_return {
                tag_candidates.push(deserialize(tx.bytes)?);
            }
        }
        if !scanner.remaining().is_empty() {
            return Err(EncodeError::ParseFailed(
                "data not consumed entirely when explicitly deserializing",
            ));
        }

        Ok(Self {
            bytes: bytes.to_vec(),
            header,
            coinbase,
            tag_candidates,
            wtxids,
            has_witness,
        })
    }

    /// Encodes `block` and decodes the result.
    ///
    /// # Panics
    ///
    /// Panics if `block` has no transactions, or a witness over the decoder's 4 MB limit. Neither
    /// happens for a block from a Bitcoin node.
    pub fn from_block(block: &Block) -> Self {
        Self::decode(&serialize(block)).expect("the block has a coinbase and decodable witnesses")
    }

    /// Decodes every transaction and returns the full block.
    pub fn to_block(&self) -> Block {
        deserialize(&self.bytes).expect("the bytes were checked when this was built")
    }

    /// Returns the block header.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// Returns the first transaction. Nothing has checked yet that it is a valid coinbase.
    pub fn coinbase(&self) -> &Transaction {
        &self.coinbase
    }

    /// Returns the transactions that can carry an SPS-50 tag, in block order.
    ///
    /// These are the ones whose first output script starts with `OP_RETURN`. The coinbase is left
    /// out even if it has one.
    pub fn tag_candidates(&self) -> &[Transaction] {
        &self.tag_candidates
    }

    /// Returns the wtxid of each transaction, in block order.
    pub(crate) fn wtxids(&self) -> &[Digest] {
        &self.wtxids
    }

    /// Returns whether any transaction has witness data.
    pub fn has_witness(&self) -> bool {
        self.has_witness
    }
}

/// Encodes as the block's consensus bytes. The other fields are left out, since decoding computes
/// them.
impl Encode for ScannedBlock {
    fn is_ssz_fixed_len() -> bool {
        false
    }

    fn ssz_bytes_len(&self) -> usize {
        self.bytes.len()
    }

    fn ssz_append(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.bytes);
    }
}

/// Decodes with [`ScannedBlock::decode`].
impl Decode for ScannedBlock {
    fn is_ssz_fixed_len() -> bool {
        false
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        Self::decode(bytes).map_err(|err| DecodeError::BytesInvalid(err.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        Amount, ScriptBuf, TxIn, TxOut, Witness,
        absolute::LockTime,
        consensus::{deserialize, serialize},
        hashes::Hash,
        transaction::Version,
    };
    use proptest::prelude::*;
    use strata_test_utils_btc::BtcMainnetSegment;

    use super::*;
    use crate::{
        compute_wtxid,
        test_utils::{arb_block, arb_damage, starts_with_op_return},
    };

    /// Decodes `bytes` with [`ScannedBlock::decode`] and with rust-bitcoin, and checks that
    /// both accept or both reject, and agree on every part of the block. A block with no
    /// transactions is the one case where only rust-bitcoin accepts.
    fn assert_decodes_like_rust_bitcoin(bytes: &[u8]) -> bool {
        match (ScannedBlock::decode(bytes), deserialize::<Block>(bytes)) {
            (Ok(ours), Ok(theirs)) => {
                let txs = &theirs.txdata;
                let tag_candidates: Vec<_> = txs
                    .iter()
                    .skip(1)
                    .filter(|tx| starts_with_op_return(tx))
                    .cloned()
                    .collect();
                let has_witness = txs
                    .iter()
                    .flat_map(|tx| &tx.input)
                    .any(|input| !input.witness.is_empty());
                assert_eq!(ours.header(), &theirs.header);
                assert_eq!(ours.coinbase(), &txs[0]);
                assert_eq!(ours.tag_candidates(), tag_candidates);
                assert_eq!(
                    ours.wtxids(),
                    txs.iter()
                        .map(|tx| compute_wtxid(tx).to_byte_array().into())
                        .collect::<Vec<Digest>>()
                );
                assert_eq!(ours.has_witness(), has_witness);
                assert_eq!(ours.to_block(), theirs);
                true
            }
            (Err(_), Err(_)) => false,
            (Err(_), Ok(theirs)) if theirs.txdata.is_empty() => false,
            (ours, theirs) => panic!("decoders disagree: {ours:?} vs {theirs:?}"),
        }
    }

    fn block_bytes(header: &Header, tx_count: &[u8], txs: &[&[u8]]) -> Vec<u8> {
        let mut bytes = serialize(header);
        bytes.extend_from_slice(tx_count);
        for tx in txs {
            bytes.extend_from_slice(tx);
        }
        bytes
    }

    fn tx(input: Vec<TxIn>) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input,
            output: vec![TxOut {
                value: Amount::from_sat(1),
                script_pubkey: ScriptBuf::new(),
            }],
        }
    }

    #[test]
    fn test_scanned_block_decode() {
        let block = BtcMainnetSegment::load_full_block();
        let header = block.header;
        let bytes = serialize(&block);
        assert!(assert_decodes_like_rust_bitcoin(&bytes));

        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(!assert_decodes_like_rust_bitcoin(&trailing));
        assert!(!assert_decodes_like_rust_bitcoin(&bytes[..bytes.len() - 1]));

        // The second one has a transaction after a count of zero.
        let first_tx = serialize(&block.txdata[0]);
        assert!(!assert_decodes_like_rust_bitcoin(&block_bytes(
            &header,
            &[0],
            &[]
        )));
        assert!(!assert_decodes_like_rust_bitcoin(&block_bytes(
            &header,
            &[0],
            &[&first_tx]
        )));

        let zero_inputs = serialize(&tx(vec![]));
        assert!(assert_decodes_like_rust_bitcoin(&block_bytes(
            &header,
            &[1],
            &[&zero_inputs]
        )));

        let empty_witness_element = serialize(&tx(vec![TxIn {
            witness: Witness::from_slice(&[Vec::<u8>::new()]),
            ..TxIn::default()
        }]));
        assert!(assert_decodes_like_rust_bitcoin(&block_bytes(
            &header,
            &[1],
            &[&empty_witness_element]
        )));

        let legacy = serialize(&tx(vec![TxIn::default()]));
        assert!(!assert_decodes_like_rust_bitcoin(&block_bytes(
            &header,
            &[0xfd, 1, 0],
            &[&legacy]
        )));

        let mut unsupported_flag = zero_inputs;
        unsupported_flag[5] = 2;
        assert!(!assert_decodes_like_rust_bitcoin(&block_bytes(
            &header,
            &[1],
            &[&unsupported_flag]
        )));

        // Marker and flag inserted after the version, then one empty witness per input.
        let mut flag_without_witness = legacy[..4].to_vec();
        flag_without_witness.extend_from_slice(&[0, 1]);
        flag_without_witness.extend_from_slice(&legacy[4..legacy.len() - 4]);
        flag_without_witness.push(0);
        flag_without_witness.extend_from_slice(&legacy[legacy.len() - 4..]);
        assert!(!assert_decodes_like_rust_bitcoin(&block_bytes(
            &header,
            &[1],
            &[&flag_without_witness]
        )));
    }

    proptest! {
        #[test]
        fn ssz_roundtrips_as_the_consensus_encoding(block in arb_block()) {
            let consensus_bytes = serialize(&block);
            let block = ScannedBlock::from_block(&block);

            prop_assert_eq!(block.ssz_bytes_len(), consensus_bytes.len());
            prop_assert_eq!(&block.as_ssz_bytes(), &consensus_bytes);
            prop_assert_eq!(ScannedBlock::from_ssz_bytes(&consensus_bytes).unwrap(), block);
        }

        /// Some damaged blocks still decode, for example when only a script byte changed. Both
        /// decoders have to agree either way.
        #[test]
        fn damaged_block_decodes_like_rust_bitcoin(block in arb_block(), damage in arb_damage()) {
            let mut bytes = serialize(&block);
            damage.apply(&mut bytes);
            assert_decodes_like_rust_bitcoin(&bytes);
        }
    }
}
