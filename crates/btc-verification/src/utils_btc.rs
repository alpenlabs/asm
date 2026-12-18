use std::{borrow::Cow, cmp};

use bitcoin::{
    Block, BlockHash, Transaction, Txid, Wtxid,
    block::Header,
    consensus::{
        Decodable, Encodable,
        encode::{Error as EncodeError, MAX_VEC_SIZE, VarInt, deserialize, serialize},
    },
    hashes::Hash,
    io::{self, Cursor, Result as IoResult, Write},
    opcodes::all::OP_RETURN,
};
use sha2::{Digest, Sha256};
use strata_crypto::hash::sha256d;
use strata_identifiers::Buf32;

use crate::body_verification::witness_commitment_from_coinbase;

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
#[derive(Clone, Debug)]
pub struct BlockWithWtxids {
    body: Body,
    wtxids: Vec<Wtxid>,
}

#[derive(Clone, Debug)]
enum Body {
    /// Every transaction, decoded.
    Full(Block),
    /// The coinbase commits to the witness data, so the integrity check needs only the wtxids
    /// and the coinbase. Of the other transactions, only those whose first output starts with
    /// `OP_RETURN` are decoded, since no other transaction can carry an SPS-50 tag.
    Committed {
        header: Header,
        coinbase: Transaction,
        op_return_txs: Vec<Transaction>,
        raw: Vec<u8>,
    },
}

impl BlockWithWtxids {
    /// Decodes a consensus-encoded block.
    ///
    /// Accepts exactly the bytes [`bitcoin::consensus::deserialize`] accepts. Each wtxid is the
    /// double SHA-256 of the transaction's own bytes in `bytes`. That equals [`compute_wtxid`],
    /// since every encoding the decoder accepts is the one it re-encodes to.
    ///
    /// If the coinbase carries a witness commitment, the other transactions are checked with
    /// [`TxScanner`] and only those whose first output starts with `OP_RETURN` are decoded.
    pub fn decode(bytes: &[u8]) -> Result<Self, EncodeError> {
        let mut cursor = Cursor::new(bytes);
        let header = Header::consensus_decode_from_finite_reader(&mut cursor)?;
        let len = VarInt::consensus_decode_from_finite_reader(&mut cursor)?.0;
        let capacity = cmp::min(len as usize, bytes.len() / 60);
        let mut wtxids = Vec::with_capacity(capacity);

        let mut decode_tx = |cursor: &mut Cursor<&[u8]>| {
            let start = cursor.position() as usize;
            let tx = Transaction::consensus_decode_from_finite_reader(cursor)?;
            let end = cursor.position() as usize;
            wtxids.push(hash_tx_bytes(&bytes[start..end]));
            Ok::<_, EncodeError>(tx)
        };

        let coinbase = match len {
            0 => None,
            _ => Some(decode_tx(&mut cursor)?),
        };
        let body = match coinbase {
            Some(coinbase) if witness_commitment_from_coinbase(&coinbase).is_some() => {
                let mut scanner = TxScanner {
                    bytes,
                    pos: cursor.position() as usize,
                };
                let mut op_return_txs = Vec::new();
                for _ in 1..len {
                    let start = scanner.pos;
                    let first_output_is_op_return = scanner.tx()?;
                    let tx_bytes = &bytes[start..scanner.pos];
                    wtxids.push(hash_tx_bytes(tx_bytes));
                    if first_output_is_op_return {
                        op_return_txs.push(deserialize::<Transaction>(tx_bytes)?);
                    }
                }
                cursor.set_position(scanner.pos as u64);
                Body::Committed {
                    header,
                    coinbase,
                    op_return_txs,
                    raw: bytes.to_vec(),
                }
            }
            coinbase => {
                let mut txdata = Vec::with_capacity(capacity);
                txdata.extend(coinbase);
                for _ in txdata.len() as u64..len {
                    txdata.push(decode_tx(&mut cursor)?);
                }
                Body::Full(Block { header, txdata })
            }
        };

        if cursor.position() as usize != bytes.len() {
            return Err(EncodeError::ParseFailed(
                "data not consumed entirely when explicitly deserializing",
            ));
        }
        Ok(Self { body, wtxids })
    }

    /// Computes the wtxids of `block`'s transactions.
    pub fn from_block(block: Block) -> Self {
        let wtxids = block.txdata.iter().map(compute_wtxid).collect();
        Self {
            body: Body::Full(block),
            wtxids,
        }
    }

    /// Returns the consensus encoding of the block.
    pub fn to_bytes(&self) -> Cow<'_, [u8]> {
        match &self.body {
            Body::Full(block) => Cow::Owned(serialize(block)),
            Body::Committed { raw, .. } => Cow::Borrowed(raw),
        }
    }

    /// Returns the block, if every transaction was decoded.
    pub fn block(&self) -> Option<&Block> {
        match &self.body {
            Body::Full(block) => Some(block),
            Body::Committed { .. } => None,
        }
    }

    /// Returns the block header.
    pub fn header(&self) -> &Header {
        match &self.body {
            Body::Full(block) => &block.header,
            Body::Committed { header, .. } => header,
        }
    }

    /// Returns the coinbase, or `None` if the block has no transactions.
    pub fn coinbase(&self) -> Option<&Transaction> {
        match &self.body {
            Body::Full(block) => block.txdata.first(),
            Body::Committed { coinbase, .. } => Some(coinbase),
        }
    }

    /// Returns every transaction, if all of them were decoded.
    ///
    /// They always are when the coinbase has no witness commitment.
    pub fn txdata(&self) -> Option<&[Transaction]> {
        self.block().map(|block| block.txdata.as_slice())
    }

    /// Returns the non-coinbase transactions that may carry an SPS-50 tag, in block order.
    ///
    /// Includes every non-coinbase transaction whose first output starts with `OP_RETURN`, and
    /// possibly others.
    pub fn tag_candidates(&self) -> &[Transaction] {
        match &self.body {
            Body::Full(block) => block.txdata.get(1..).unwrap_or_default(),
            Body::Committed { op_return_txs, .. } => op_return_txs,
        }
    }

    /// Returns the wtxid of each transaction, in block order.
    pub fn wtxids(&self) -> &[Wtxid] {
        &self.wtxids
    }
}

impl PartialEq for BlockWithWtxids {
    fn eq(&self, other: &Self) -> bool {
        self.wtxids == other.wtxids && self.to_bytes() == other.to_bytes()
    }
}

impl Eq for BlockWithWtxids {}

fn hash_tx_bytes(bytes: &[u8]) -> Wtxid {
    Wtxid::from_byte_array(sha256d(bytes).0)
}

/// Walks consensus-encoded transactions without decoding them.
///
/// [`TxScanner::tx`] accepts exactly the transaction encodings that
/// [`Transaction::consensus_decode_from_finite_reader`] accepts, applying the same checks: minimal
/// varints, a segwit flag of 1, the witness size limit, and at least one non-empty witness when
/// the segwit flag is set on a transaction with inputs.
struct TxScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> TxScanner<'a> {
    /// Skips one transaction and returns whether its first output's script starts with
    /// `OP_RETURN`.
    fn tx(&mut self) -> Result<bool, EncodeError> {
        self.skip(4)?; // version
        let mut inputs = self.var_int()?;
        let segwit = inputs == 0;
        if segwit {
            match self.take(1)?[0] {
                1 => {}
                flag => return Err(EncodeError::UnsupportedSegwitFlag(flag)),
            }
            inputs = self.var_int()?;
        }
        for _ in 0..inputs {
            self.skip(36)?; // previous output
            self.var_bytes()?; // script_sig
            self.skip(4)?; // sequence
        }
        let outputs = self.var_int()?;
        let mut first_output_is_op_return = false;
        for i in 0..outputs {
            self.skip(8)?; // value
            let script = self.var_bytes()?;
            if i == 0 {
                first_output_is_op_return = script.first() == Some(&OP_RETURN.to_u8());
            }
        }
        if segwit {
            let mut any_witness = false;
            for _ in 0..inputs {
                any_witness |= self.witness()?;
            }
            if inputs > 0 && !any_witness {
                return Err(EncodeError::ParseFailed(
                    "witness flag set but no witnesses present",
                ));
            }
        }
        self.skip(4)?; // lock time
        Ok(first_output_is_op_return)
    }

    /// Skips one witness and returns whether it has any elements.
    fn witness(&mut self) -> Result<bool, EncodeError> {
        let elements = self.var_int()?;
        if elements > MAX_VEC_SIZE as u64 {
            return Err(EncodeError::OversizedVectorAllocation {
                requested: elements as usize,
                max: MAX_VEC_SIZE,
            });
        }
        // Mirrors the decoder's limit on the encoded size of the elements read so far.
        let mut size: u64 = 0;
        for _ in 0..elements {
            let start = self.pos;
            let len = self.var_int()?;
            size = size
                .checked_add((self.pos - start) as u64)
                .and_then(|size| size.checked_add(len))
                .filter(|size| *size <= MAX_VEC_SIZE as u64)
                .ok_or(EncodeError::OversizedVectorAllocation {
                    requested: usize::MAX,
                    max: MAX_VEC_SIZE,
                })?;
            self.skip(len)?;
        }
        Ok(elements > 0)
    }

    fn var_int(&mut self) -> Result<u64, EncodeError> {
        let mut rest = &self.bytes[self.pos..];
        let value = VarInt::consensus_decode_from_finite_reader(&mut rest)?.0;
        self.pos = self.bytes.len() - rest.len();
        Ok(value)
    }

    fn var_bytes(&mut self) -> Result<&'a [u8], EncodeError> {
        let len = self.var_int()?;
        self.take(len)
    }

    fn skip(&mut self, len: u64) -> Result<(), EncodeError> {
        self.take(len).map(|_| ())
    }

    fn take(&mut self, len: u64) -> Result<&'a [u8], EncodeError> {
        let rest = &self.bytes[self.pos..];
        let len = usize::try_from(len)
            .ok()
            .filter(|len| *len <= rest.len())
            .ok_or_else(|| EncodeError::Io(io::ErrorKind::UnexpectedEof.into()))?;
        self.pos += len;
        Ok(&rest[..len])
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
        consensus::{deserialize, encode::deserialize_partial, serialize},
        merkle_tree,
        transaction::Version,
    };
    use rand::{Rng, SeedableRng, rngs::StdRng};
    use strata_test_utils_btc::BtcMainnetSegment;

    use super::*;
    use crate::TxidInclusionProof;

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
                assert_eq!(ours.header(), &theirs.header);
                assert_eq!(ours.coinbase(), theirs.txdata.first());
                if ours.txdata().is_none() {
                    let op_return_txs: Vec<_> = theirs.txdata[1..]
                        .iter()
                        .filter(|tx| first_output_is_op_return(tx))
                        .cloned()
                        .collect();
                    assert_eq!(ours.tag_candidates(), op_return_txs);
                }
                assert_eq!(ours, BlockWithWtxids::from_block(theirs));
                true
            }
            (Err(_), Err(_)) => false,
            (ours, theirs) => panic!("decoders disagree: {ours:?} vs {theirs:?}"),
        }
    }

    fn first_output_is_op_return(tx: &Transaction) -> bool {
        tx.output
            .first()
            .is_some_and(|out| out.script_pubkey.as_bytes().first() == Some(&OP_RETURN.to_u8()))
    }

    /// Scans `bytes` with [`TxScanner`] and decodes it with rust-bitcoin, and checks that both
    /// accept or both reject, and agree on the length of the transaction and its first output.
    fn assert_scans_like_rust_bitcoin(bytes: &[u8]) -> bool {
        let mut scanner = TxScanner { bytes, pos: 0 };
        match (scanner.tx(), deserialize_partial::<Transaction>(bytes)) {
            (Ok(op_return), Ok((tx, consumed))) => {
                assert_eq!(scanner.pos, consumed, "length differs for {bytes:02x?}");
                assert_eq!(op_return, first_output_is_op_return(&tx));
                true
            }
            (Err(_), Err(_)) => false,
            (ours, theirs) => panic!("decoders disagree on {bytes:02x?}: {ours:?} vs {theirs:?}"),
        }
    }

    /// Applies a few random edits that favour the bytes the transaction grammar branches on.
    fn mutate(rng: &mut StdRng, bytes: &mut Vec<u8>) {
        const INTERESTING: [u8; 8] = [0x00, 0x01, 0x02, 0x6a, 0xfc, 0xfd, 0xfe, 0xff];
        for _ in 0..rng.gen_range(1..=4) {
            let at = rng.gen_range(0..=bytes.len());
            match rng.gen_range(0..6) {
                0 if at < bytes.len() => bytes[at] = rng.r#gen(),
                1 if at < bytes.len() => {
                    bytes[at] = INTERESTING[rng.gen_range(0..INTERESTING.len())]
                }
                2 => bytes.insert(at, INTERESTING[rng.gen_range(0..INTERESTING.len())]),
                3 if at < bytes.len() => {
                    bytes.remove(at);
                }
                4 => bytes.truncate(at),
                _ => {
                    let len = rng.gen_range(0..=8).min(bytes.len() - at);
                    let chunk = bytes[at..at + len].to_vec();
                    bytes.splice(at..at, chunk);
                }
            }
        }
    }

    /// A small random transaction, so that mutations land on structure rather than script bytes.
    fn random_tx(rng: &mut StdRng) -> Transaction {
        let script = |rng: &mut StdRng| {
            let mut bytes = vec![0u8; rng.gen_range(0..4)];
            rng.fill(&mut bytes[..]);
            if rng.gen_bool(0.3) && !bytes.is_empty() {
                bytes[0] = OP_RETURN.to_u8();
            }
            ScriptBuf::from_bytes(bytes)
        };
        let input = (0..rng.gen_range(0..3))
            .map(|_| TxIn {
                script_sig: script(rng),
                witness: Witness::from_slice(
                    &(0..rng.gen_range(0..3))
                        .map(|_| vec![7u8; rng.gen_range(0..3)])
                        .collect::<Vec<_>>(),
                ),
                ..TxIn::default()
            })
            .collect();
        let output = (0..rng.gen_range(0..3))
            .map(|_| TxOut {
                value: Amount::from_sat(rng.r#gen()),
                script_pubkey: script(rng),
            })
            .collect();
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input,
            output,
        }
    }

    #[test]
    fn test_scanner_matches_rust_bitcoin_on_mainnet_txs() {
        let block = BtcMainnetSegment::load_full_block();
        let mut op_returns = 0;
        for (i, tx) in block.txdata.iter().enumerate() {
            let bytes = serialize(tx);
            assert!(assert_scans_like_rust_bitcoin(&bytes));
            op_returns += usize::from(first_output_is_op_return(tx));
            if i < 50 {
                for end in 0..bytes.len() {
                    assert!(!assert_scans_like_rust_bitcoin(&bytes[..end]));
                }
            }
        }
        assert!(op_returns > 0, "the fixture exercises the OP_RETURN path");
    }

    #[test]
    fn test_scanner_matches_rust_bitcoin_on_mutations() {
        let mut rng = StdRng::seed_from_u64(0x5ca1ab1e);
        let block = BtcMainnetSegment::load_full_block();
        let (mut accepted, mut rejected) = (0, 0);
        for i in 0..200_000 {
            let mut bytes = if i % 4 == 0 {
                serialize(&block.txdata[rng.gen_range(0..block.txdata.len())])
            } else {
                serialize(&random_tx(&mut rng))
            };
            mutate(&mut rng, &mut bytes);
            if assert_scans_like_rust_bitcoin(&bytes) {
                accepted += 1;
            } else {
                rejected += 1;
            }
        }
        assert!(
            accepted > 10_000 && rejected > 10_000,
            "{accepted} / {rejected}"
        );
    }

    #[test]
    fn test_scanner_matches_rust_bitcoin_on_witness_limits() {
        let segwit = |elements: Vec<Vec<u8>>| {
            serialize(&tx(vec![TxIn {
                witness: Witness::from_slice(&elements),
                ..TxIn::default()
            }]))
        };

        // One element: its length prefix takes 5 bytes, so 3,999,995 bytes fill the limit.
        assert!(assert_scans_like_rust_bitcoin(&segwit(vec![vec![
            0;
            3_999_995
        ]])));
        assert!(!assert_scans_like_rust_bitcoin(&segwit(vec![
            vec![0; 3_999_996]
        ])));

        // Many elements: the limit applies to their combined encoded size.
        let half = vec![0; 1_999_995];
        assert!(assert_scans_like_rust_bitcoin(&segwit(vec![
            half.clone(),
            half.clone()
        ])));
        assert!(!assert_scans_like_rust_bitcoin(&segwit(vec![
            half.clone(),
            half,
            vec![]
        ])));
        assert!(assert_scans_like_rust_bitcoin(&segwit(vec![
            vec![];
            4_000_000
        ])));
        assert!(!assert_scans_like_rust_bitcoin(&segwit(vec![
            vec![];
            4_000_001
        ])));

        // An element count over the limit is rejected before any element is read.
        let mut huge_count = segwit(vec![vec![]]);
        let witness_at = huge_count.len() - 4 - 2;
        huge_count.splice(
            witness_at..witness_at + 1,
            [0xfe, 0x01, 0x09, 0x3d, 0x00], // 4,000,001
        );
        assert!(!assert_scans_like_rust_bitcoin(&huge_count));

        // Non-minimal varints are rejected wherever they appear.
        let legacy = serialize(&tx(vec![TxIn::default()]));
        let mut non_minimal = legacy[..4].to_vec();
        non_minimal.extend_from_slice(&[0xfd, 0x01, 0x00]);
        non_minimal.extend_from_slice(&legacy[5..]);
        assert!(!assert_scans_like_rust_bitcoin(&non_minimal));
    }

    #[test]
    fn test_selective_decode_on_mainnet_block() {
        let block = BtcMainnetSegment::load_full_block();
        let bytes = serialize(&block);
        let decoded = BlockWithWtxids::decode(&bytes).unwrap();
        assert!(
            decoded.txdata().is_none(),
            "the coinbase commits to witness data"
        );
        assert!(!decoded.tag_candidates().is_empty());
        assert_eq!(decoded.to_bytes().as_ref(), bytes.as_slice());

        let proof = TxidInclusionProof::generate(&block.txdata, 0);
        assert_eq!(
            crate::check_block_integrity_with_wtxids(&decoded, proof.as_ref()).unwrap(),
            crate::check_block_integrity(&block, proof.as_ref()).unwrap(),
        );
    }

    #[test]
    fn test_selective_decode_matches_rust_bitcoin_on_mutations() {
        let mut rng = StdRng::seed_from_u64(0xb10c);
        let block = BtcMainnetSegment::load_full_block();
        let header_and_coinbase = serialize(&block.header).len() + 3 + block.txdata[0].total_size();
        let bytes = serialize(&block);
        let (mut accepted, mut rejected) = (0, 0);
        for _ in 0..300 {
            // Mutate a window of the body after the coinbase, keeping the rest of the block.
            let at = rng.gen_range(header_and_coinbase..bytes.len());
            let end = (at + 64).min(bytes.len());
            let mut window = bytes[at..end].to_vec();
            mutate(&mut rng, &mut window);
            let mut mutated = bytes[..at].to_vec();
            mutated.extend_from_slice(&window);
            mutated.extend_from_slice(&bytes[end..]);
            if assert_decodes_like_rust_bitcoin(&mutated) {
                accepted += 1;
            } else {
                rejected += 1;
            }
        }
        assert!(accepted > 10 && rejected > 10, "{accepted} / {rejected}");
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

        assert!(assert_decodes_like_rust_bitcoin(&block_bytes(
            &header,
            &[0],
            &[]
        )));
        assert!(!assert_decodes_like_rust_bitcoin(&block_bytes(
            &header,
            &[0, 0],
            &[]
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
