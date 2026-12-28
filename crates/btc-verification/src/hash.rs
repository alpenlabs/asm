//! Bitcoin double SHA-256, and the block and transaction IDs built on it.
//!
//! The [`bitcoin`] crate can compute all of these, but it hashes with `bitcoin_hashes`, which our
//! guest build does not patch. In the guest that would run SHA-256 as ordinary instructions. We
//! hash with [`sha2`] instead, which the guest build swaps for a version that uses SP1's SHA-256
//! precompile. The results are the same, and the tests check them against [`bitcoin`].
//!
//! Code that runs in the guest should use these functions, not the methods on the [`bitcoin`]
//! types.

use bitcoin::{
    BlockHash, Transaction, Txid, Wtxid,
    block::Header,
    consensus::Encodable,
    hashes::Hash,
    io::{Result as IoResult, Write},
};
use sha2::{Digest, Sha256};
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

/// Returns `SHA256(SHA256(buf))`.
pub(crate) fn sha256d(buf: &[u8]) -> Buf32 {
    let mut writer = Sha256dWriter::new();
    writer.0.update(buf);
    writer.finalize_double()
}

/// Computes the [`BlockHash`] of `header`.
///
/// Equivalent to [`Header::block_hash`], but uses [`sha2`] so the guest can use SP1's SHA-256
/// precompile.
pub fn compute_block_hash(header: &Header) -> BlockHash {
    let mut buf = [0u8; 80];
    let mut writer = &mut buf[..];
    header
        .consensus_encode(&mut writer)
        .expect("engines don't error");
    BlockHash::from_byte_array(sha256d(&buf).0)
}

/// Computes the [`Txid`] of `tx`.
///
/// Equivalent to [`Transaction::compute_txid`], but uses [`sha2`] so the guest can use SP1's
/// SHA-256 precompile.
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

/// Computes the [`Wtxid`] of `tx`.
///
/// Equivalent to [`Transaction::compute_wtxid`], but uses [`sha2`] so the guest can use SP1's
/// SHA-256 precompile.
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

#[cfg(test)]
mod tests {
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
}
