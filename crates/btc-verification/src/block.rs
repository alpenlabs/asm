//! A block bundled with the wtxids of its transactions.

use std::{cmp, ops::Deref};

use bitcoin::{
    Block, Transaction, Wtxid,
    block::Header,
    consensus::{
        Decodable, Encodable,
        encode::{Error as EncodeError, VarInt, serialize},
    },
    hashes::Hash,
    io::Cursor,
};
use ssz::{Decode, DecodeError, Encode};

use crate::hash::sha256d;

/// A block and the [`Wtxid`] of each of its transactions.
///
/// It can only be built from a block's consensus encoding, so the wtxids always match the
/// transactions. The native worker and the guest both build it this way. It dereferences to the
/// [`Block`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockWithWtxids {
    block: Block,
    wtxids: Vec<Wtxid>,
}

impl BlockWithWtxids {
    /// Decodes a consensus-encoded block.
    ///
    /// Accepts exactly the bytes [`bitcoin::consensus::deserialize`] accepts, except that a block
    /// with no transactions is rejected, since every block has a coinbase. Each wtxid is the
    /// double SHA-256 of the transaction's own bytes in `bytes`. That equals
    /// [`compute_wtxid`](crate::compute_wtxid), since every encoding the decoder accepts is the one
    /// it re-encodes to.
    pub fn decode(bytes: &[u8]) -> Result<Self, EncodeError> {
        let mut cursor = Cursor::new(bytes);
        let header = Header::consensus_decode_from_finite_reader(&mut cursor)?;
        let len = VarInt::consensus_decode_from_finite_reader(&mut cursor)?.0;
        if len == 0 {
            return Err(EncodeError::ParseFailed("block has no transactions"));
        }

        let capacity = cmp::min(len as usize, bytes.len() / 60);
        let mut txdata = Vec::with_capacity(capacity);
        let mut wtxids = Vec::with_capacity(capacity);
        for _ in 0..len {
            let start = cursor.position() as usize;
            let tx = Transaction::consensus_decode_from_finite_reader(&mut cursor)?;
            let end = cursor.position() as usize;
            wtxids.push(Wtxid::from_byte_array(sha256d(&bytes[start..end]).0));
            txdata.push(tx);
        }
        if cursor.position() as usize != bytes.len() {
            return Err(EncodeError::ParseFailed(
                "data not consumed entirely when explicitly deserializing",
            ));
        }
        Ok(Self {
            block: Block { header, txdata },
            wtxids,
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

    /// Returns a copy of the full block.
    pub fn to_block(&self) -> Block {
        self.block.clone()
    }

    /// Returns the block header.
    pub fn header(&self) -> &Header {
        &self.block.header
    }

    /// Returns the first transaction. Nothing has checked yet that it is a valid coinbase.
    pub fn coinbase(&self) -> &Transaction {
        &self.block.txdata[0]
    }

    /// Returns the wtxid of each transaction, in block order.
    pub fn wtxids(&self) -> &[Wtxid] {
        &self.wtxids
    }

    /// Returns whether any transaction has witness data.
    pub fn has_witness(&self) -> bool {
        self.block
            .txdata
            .iter()
            .flat_map(|tx| &tx.input)
            .any(|input| !input.witness.is_empty())
    }
}

impl Deref for BlockWithWtxids {
    type Target = Block;

    fn deref(&self) -> &Block {
        &self.block
    }
}

/// Encodes as the block's consensus bytes. The wtxids are left out, since decoding computes them.
impl Encode for BlockWithWtxids {
    fn is_ssz_fixed_len() -> bool {
        false
    }

    fn ssz_bytes_len(&self) -> usize {
        self.block.total_size()
    }

    fn ssz_append(&self, buf: &mut Vec<u8>) {
        self.block
            .consensus_encode(buf)
            .expect("writing to a Vec doesn't fail");
    }
}

/// Decodes with [`BlockWithWtxids::decode`].
impl Decode for BlockWithWtxids {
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
        transaction::Version,
    };
    use proptest::{prelude::*, sample::Index};
    use strata_test_utils_btc::BtcMainnetSegment;

    use super::*;
    use crate::{compute_wtxid, test_utils::arb_block};

    /// Decodes `bytes` with [`BlockWithWtxids::decode`] and with rust-bitcoin, and checks that
    /// both accept or both reject, and agree on the block and its wtxids. A block with no
    /// transactions is the one case where only rust-bitcoin accepts.
    fn assert_decodes_like_rust_bitcoin(bytes: &[u8]) -> bool {
        match (BlockWithWtxids::decode(bytes), deserialize::<Block>(bytes)) {
            (Ok(ours), Ok(theirs)) => {
                let txs = &theirs.txdata;
                let has_witness = txs
                    .iter()
                    .flat_map(|tx| &tx.input)
                    .any(|input| !input.witness.is_empty());
                assert_eq!(ours.header(), &theirs.header);
                assert_eq!(ours.coinbase(), &txs[0]);
                assert_eq!(
                    ours.wtxids(),
                    txs.iter().map(compute_wtxid).collect::<Vec<_>>()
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
    fn test_block_with_wtxids_decode() {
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

    /// One way to damage an encoded block.
    #[derive(Clone, Debug)]
    enum Damage {
        Truncate(Index),
        Overwrite(Index, u8),
        Insert(Index, u8),
    }

    impl Damage {
        fn apply(self, bytes: &mut Vec<u8>) {
            match self {
                Self::Truncate(at) => bytes.truncate(at.index(bytes.len())),
                Self::Overwrite(at, byte) => {
                    let at = at.index(bytes.len());
                    bytes[at] = byte;
                }
                Self::Insert(at, byte) => bytes.insert(at.index(bytes.len() + 1), byte),
            }
        }
    }

    fn arb_damage() -> impl Strategy<Value = Damage> {
        prop_oneof![
            any::<Index>().prop_map(Damage::Truncate),
            any::<(Index, u8)>().prop_map(|(at, byte)| Damage::Overwrite(at, byte)),
            any::<(Index, u8)>().prop_map(|(at, byte)| Damage::Insert(at, byte)),
        ]
    }

    proptest! {
        #[test]
        fn ssz_roundtrips_as_the_consensus_encoding(block in arb_block()) {
            let consensus_bytes = serialize(&block);
            let block = BlockWithWtxids::from_block(&block);

            prop_assert_eq!(block.ssz_bytes_len(), consensus_bytes.len());
            prop_assert_eq!(&block.as_ssz_bytes(), &consensus_bytes);
            prop_assert_eq!(BlockWithWtxids::from_ssz_bytes(&consensus_bytes).unwrap(), block);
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
