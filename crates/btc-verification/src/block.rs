//! Reads an encoded block without decoding all of it.
//!
//! [`EncodedBlock`] is a block that nothing has looked at yet. [`ScannedBlock`] checks and hashes
//! every transaction in one, but decodes only those the caller asks for.

use bitcoin::{
    Block, Script, Transaction,
    block::Header,
    consensus::{
        Decodable,
        encode::{Error as EncodeError, VarInt, deserialize, serialize},
    },
};
use ssz::{Decode, DecodeError, Encode};
use strata_btc_sha256d::{Digest, Sha256d};

use crate::{errors::L1BodyError, tx_scanner::TxScanner};

/// The smallest encoding of a transaction, with one input, one output, and empty scripts.
const MIN_TX_SIZE: usize = 60;

/// A block in its consensus encoding.
///
/// This is the form a block has before anything looks inside it, so it may hold any bytes.
/// [`ScannedBlock::scan`] is what rejects malformed ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedBlock {
    bytes: Vec<u8>,
}

impl EncodedBlock {
    /// Encodes `block`.
    pub fn new(block: &Block) -> Self {
        Self {
            bytes: serialize(block),
        }
    }

    /// Decodes the block header, and nothing after it.
    pub fn header(&self) -> Result<Header, EncodeError> {
        Header::consensus_decode_from_finite_reader(&mut self.bytes.as_slice())
    }
}

/// Encodes as the block's consensus bytes, with no length prefix.
impl Encode for EncodedBlock {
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

/// Accepts any bytes, since only a scan checks them.
impl Decode for EncodedBlock {
    fn is_ssz_fixed_len() -> bool {
        false
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }
}

/// A block scanned for the parts its caller reads.
///
/// Those are the header, the coinbase, the wtxid of each transaction, and the transactions the
/// caller selects. Decoding the rest is most of the cost of reading a block in the guest, so they
/// are only checked and hashed.
///
/// It can only be built from an [`EncodedBlock`], so all parts always match. The native worker and
/// the guest both build it this way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannedBlock {
    header: Header,
    coinbase: Transaction,
    selected_txs: Vec<Transaction>,
    wtxids: Vec<Digest>,
    has_witness: bool,
}

impl ScannedBlock {
    /// Scans `block`, and decodes the transactions whose first output script `select` accepts.
    ///
    /// The coinbase is always decoded and never selected. A transaction with no outputs is not
    /// selected either.
    ///
    /// Accepts exactly the bytes [`bitcoin::consensus::deserialize`] accepts, except that a block
    /// with no transactions is rejected, since every block has a coinbase. Each wtxid is the
    /// double SHA-256 of the transaction's own bytes in `block`. That equals
    /// [`compute_wtxid`](crate::compute_wtxid), since every encoding the scan accepts is the one
    /// it re-encodes to.
    ///
    /// # Errors
    ///
    /// Returns [`L1BodyError::Malformed`](crate::L1BodyError::Malformed) if `block` is not a valid
    /// encoding.
    pub fn scan(
        block: &EncodedBlock,
        select: impl Fn(&Script) -> bool,
    ) -> Result<Self, L1BodyError> {
        Ok(Self::scan_bytes(&block.bytes, select)?)
    }

    fn scan_bytes(bytes: &[u8], select: impl Fn(&Script) -> bool) -> Result<Self, EncodeError> {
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

        let mut selected_txs = Vec::new();
        for _ in 1..tx_count {
            let tx = scanner.scan_tx()?;
            wtxids.push(hasher.hash(tx.bytes));
            has_witness |= tx.has_witness;
            if tx.first_output_script.is_some_and(&select) {
                selected_txs.push(deserialize(tx.bytes)?);
            }
        }
        if !scanner.remaining().is_empty() {
            return Err(EncodeError::ParseFailed(
                "data not consumed entirely when explicitly deserializing",
            ));
        }

        Ok(Self {
            header,
            coinbase,
            selected_txs,
            wtxids,
            has_witness,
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
    pub fn selected_txs(&self) -> &[Transaction] {
        &self.selected_txs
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

    /// Decodes `bytes` with [`ScannedBlock::scan`] and with rust-bitcoin, and checks that
    /// both accept or both reject, and agree on every part of the block. A block with no
    /// transactions is the one case where only rust-bitcoin accepts.
    fn assert_decodes_like_rust_bitcoin(bytes: &[u8]) -> bool {
        match (
            ScannedBlock::scan_bytes(bytes, Script::is_op_return),
            deserialize::<Block>(bytes),
        ) {
            (Ok(ours), Ok(theirs)) => {
                let txs = &theirs.txdata;
                let selected_txs: Vec<_> = txs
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
                assert_eq!(ours.selected_txs(), selected_txs);
                assert_eq!(
                    ours.wtxids(),
                    txs.iter()
                        .map(|tx| compute_wtxid(tx).to_byte_array().into())
                        .collect::<Vec<Digest>>()
                );
                assert_eq!(ours.has_witness(), has_witness);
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
    fn test_scanned_block() {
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
            let header = block.header;
            let block = EncodedBlock::new(&block);

            prop_assert_eq!(block.ssz_bytes_len(), consensus_bytes.len());
            prop_assert_eq!(&block.as_ssz_bytes(), &consensus_bytes);
            prop_assert_eq!(block.header().unwrap(), header);
            prop_assert_eq!(EncodedBlock::from_ssz_bytes(&consensus_bytes).unwrap(), block);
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
