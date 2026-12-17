use std::cmp;

use bitcoin::{
    Block, BlockHash, Transaction, Txid, Wtxid,
    block::Header,
    consensus::{
        Decodable, Encodable,
        encode::{Error as EncodeError, VarInt},
    },
    hashes::Hash,
    io::{Cursor, Result as IoResult, Write},
};
use sha2::{Digest, Sha256};
use strata_crypto::hash::sha256d;
use strata_identifiers::Buf32;

/// A [`Write`] sink that feeds everything written to it straight into a SHA-256 hasher.
///
/// Consensus encoding writes into any [`Write`], so encoding into this instead of a `Vec`
/// hashes the bytes as they are produced and skips the intermediate buffer. That buffer is
/// pure overhead inside the zkVM, where the transaction data is written once, copied once
/// more into the hasher, and then dropped.
pub(crate) struct Sha256dWriter(Sha256);

impl Sha256dWriter {
    pub(crate) fn new() -> Self {
        Self(Sha256::new())
    }

    /// Returns `SHA256(SHA256(bytes written))`.
    pub(crate) fn finalize_double(mut self) -> Buf32 {
        let first = self.0.finalize_reset();
        self.0.update(first);
        Buf32::from(<[u8; 32]>::from(self.0.finalize()))
    }
}

impl Write for Sha256dWriter {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> IoResult<()> {
        Ok(())
    }
}

/// Returns the block hash.
///
/// Equivalent to [`compute_block_hash`](Header::block_hash)
/// but internally uses [RustCrypto's SHA-2 crate](https://github.com/RustCrypto/hashes/tree/master/sha2),
/// because it has patches available from both
/// [Risc0](https://github.com/risc0/RustCrypto-hashes)
/// and [Sp1](https://github.com/sp1-patches/RustCrypto-hashes)
pub fn compute_block_hash(header: &Header) -> BlockHash {
    let mut buf = [0u8; 80];
    let mut writer = &mut buf[..];
    header
        .consensus_encode(&mut writer)
        .expect("engines don't error");
    BlockHash::from_byte_array(sha256d(&buf).0)
}

/// Computes the [`Txid`] using [RustCrypto's SHA-2 crate](https://github.com/RustCrypto/hashes/tree/master/sha2)
/// for the underlying `sha256d` hash function.
///
/// Equivalent to [`compute_txid`](bitcoin::Transaction::compute_txid)
///
/// This function hashes the transaction **excluding** the segwit data (i.e., the marker, flag
/// bytes, and the witness fields themselves). For non-segwit transactions, which do not have any
/// segwit data, this will be equal to [`compute_wtxid`].
pub fn compute_txid(tx: &Transaction) -> Txid {
    let mut writer = Sha256dWriter::new();

    tx.version.consensus_encode(&mut writer).unwrap();
    tx.input.consensus_encode(&mut writer).unwrap();
    tx.output.consensus_encode(&mut writer).unwrap();
    tx.lock_time.consensus_encode(&mut writer).unwrap();

    Txid::from_byte_array(writer.finalize_double().0)
}

/// Computes the [`Wtxid`] using [RustCrypto's SHA-2 crate](https://github.com/RustCrypto/hashes/tree/master/sha2)
///
/// Equivalent to [`compute_wtxid`](bitcoin::Transaction::compute_wtxid)
///
/// Hashes the transaction **including** all segwit data (i.e. the marker, flag bytes, and the
/// witness fields themselves). For non-segwit transactions which do not have any segwit data,
/// this will be equal to [`compute_txid`].
pub fn compute_wtxid(tx: &Transaction) -> Wtxid {
    let mut writer = Sha256dWriter::new();
    tx.consensus_encode(&mut writer)
        .expect("engines don't error");
    Wtxid::from_byte_array(writer.finalize_double().0)
}

/// A block and the [`Wtxid`] of each of its transactions.
///
/// It can only be built by decoding consensus bytes or from a block, so the wtxids always match
/// the transactions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockWithWtxids {
    block: Block,
    wtxids: Vec<Wtxid>,
}

impl BlockWithWtxids {
    /// Decodes a consensus-encoded block.
    ///
    /// Accepts exactly the bytes [`bitcoin::consensus::deserialize`] accepts. Each wtxid is the
    /// double SHA-256 of the transaction's own bytes in `bytes`. That equals [`compute_wtxid`],
    /// since every encoding the decoder accepts is the one it re-encodes to.
    pub fn decode(bytes: &[u8]) -> Result<Self, EncodeError> {
        let mut cursor = Cursor::new(bytes);
        let header = Header::consensus_decode_from_finite_reader(&mut cursor)?;
        let len = VarInt::consensus_decode_from_finite_reader(&mut cursor)?.0;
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

    /// Computes the wtxids of `block`'s transactions.
    pub fn from_block(block: Block) -> Self {
        let wtxids = block.txdata.iter().map(compute_wtxid).collect();
        Self { block, wtxids }
    }

    /// Returns the block.
    pub fn block(&self) -> &Block {
        &self.block
    }

    /// Returns the wtxid of each transaction, in block order.
    pub fn wtxids(&self) -> &[Wtxid] {
        &self.wtxids
    }
}

/// Hashes two 32-byte nodes together (SHA-256d of their concatenation).
fn hash_pair(h1: &Buf32, h2: &Buf32) -> Buf32 {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(h1.as_ref());
    buf[32..].copy_from_slice(h2.as_ref());
    sha256d(&buf)
}

/// Calculates the merkle root of an iterator of *hashes* using [RustCrypto's SHA-2 crate](https://github.com/RustCrypto/hashes/tree/master/sha2).
///
/// Equivalent to [`calculate_root`](bitcoin::merkle_tree::calculate_root)
///
/// # Returns
///
/// - `None` if `hashes` is empty. The merkle root of an empty tree of hashes is undefined.
/// - `Some(hash)` if `hashes` contains one element. A single hash is by definition the merkle root.
/// - `Some(merkle_root)` if length of `hashes` is greater than one.
pub(crate) fn calculate_root<I>(mut hashes: I) -> Option<Buf32>
where
    I: ExactSizeIterator<Item = Buf32>,
{
    let alloc_capacity = match hashes.len() {
        0 => return None,
        1 => return hashes.next(),
        n => n.div_ceil(2),
    };

    // We need a local copy to pass to `merkle_root_r`. It's more efficient to do the first loop of
    // processing as we make the copy instead of copying the whole iterator.
    let mut alloc = Vec::with_capacity(alloc_capacity);

    while let Some(hash1) = hashes.next() {
        // If the size is odd, use the last element twice.
        let hash2 = hashes.next().unwrap_or(hash1);
        alloc.push(hash_pair(&hash1, &hash2));
    }

    Some(merkle_root_r(&mut alloc))
}

/// Recursively computes the Merkle root from a list of hashes.
///
/// `hashes` must contain at least one hash.
fn merkle_root_r(hashes: &mut [Buf32]) -> Buf32 {
    if hashes.len() == 1 {
        return hashes[0];
    }

    for idx in 0..hashes.len().div_ceil(2) {
        let idx1 = 2 * idx;
        let idx2 = cmp::min(idx1 + 1, hashes.len() - 1);
        let (a, b) = (hashes[idx1], hashes[idx2]);
        hashes[idx] = hash_pair(&a, &b);
    }
    let half_len = hashes.len() / 2 + hashes.len() % 2;

    merkle_root_r(&mut hashes[0..half_len])
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        Amount, ScriptBuf, TxIn, TxMerkleNode, TxOut, Witness,
        absolute::LockTime,
        consensus::{deserialize, serialize},
        merkle_tree,
        transaction::Version,
    };
    use rand::Rng;
    use strata_test_utils_btc::BtcMainnetSegment;

    use super::*;

    #[test]
    fn test_compute_block_hash() {
        let btc_block = BtcMainnetSegment::load_full_block();
        assert_eq!(
            compute_block_hash(&btc_block.header),
            btc_block.block_hash()
        );
    }

    #[test]
    fn test_txid() {
        let block = BtcMainnetSegment::load_full_block();
        for tx in &block.txdata {
            assert_eq!(tx.compute_txid(), compute_txid(tx))
        }
    }

    #[test]
    fn test_wtxid() {
        let block = BtcMainnetSegment::load_full_block();
        for tx in &block.txdata {
            assert_eq!(tx.compute_wtxid(), compute_wtxid(tx))
        }
    }

    /// Decodes `bytes` with [`BlockWithWtxids::decode`] and with rust-bitcoin, and checks that
    /// both accept or both reject, and agree on the block and its wtxids.
    fn assert_decodes_like_rust_bitcoin(bytes: &[u8]) -> bool {
        match (BlockWithWtxids::decode(bytes), deserialize::<Block>(bytes)) {
            (Ok(ours), Ok(theirs)) => {
                assert_eq!(ours, BlockWithWtxids::from_block(theirs));
                true
            }
            (Err(_), Err(_)) => false,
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

    #[test]
    fn test_merkle_root() {
        let mut rng = rand::thread_rng();
        let n = rng.gen_range(1..1_000);
        let mut btc_hashes = Vec::with_capacity(n);
        let mut hashes = Vec::with_capacity(n);

        for _ in 0..n {
            let random_bytes: [u8; 32] = rng.r#gen();
            btc_hashes.push(TxMerkleNode::from_byte_array(random_bytes));
            let hash = Buf32::from(random_bytes);
            hashes.push(hash);
        }

        let expected = Buf32::from(
            merkle_tree::calculate_root(&mut btc_hashes.into_iter())
                .unwrap()
                .to_byte_array(),
        );
        let actual = calculate_root(hashes.into_iter()).unwrap();
        assert_eq!(expected, actual);
    }
}
