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
///
/// The guest runs this for every Merkle node, so the code around the hash adds up. Inlining it,
/// and keeping one local hasher instead of going through [`Sha256dWriter`], saves over a million
/// cycles on a full block. Check the `prover-perf` report before changing either.
#[inline(always)]
pub(crate) fn sha256d(buf: &[u8]) -> Buf32 {
    let mut hasher = Sha256::new();
    hasher.update(buf);
    let first = hasher.finalize_reset();
    hasher.update(first);
    Buf32::from(<[u8; 32]>::from(hasher.finalize()))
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
    use bitcoin::{
        CompactTarget, TxMerkleNode, block::Version, hashes::sha256d::Hash as BitcoinSha256d,
    };
    use proptest::prelude::*;

    use super::*;
    use crate::test_utils::{arb_bytes, arb_tx};

    prop_compose! {
        fn arb_header()(
            version in any::<i32>(),
            prev_blockhash in any::<[u8; 32]>(),
            merkle_root in any::<[u8; 32]>(),
            time in any::<u32>(),
            bits in any::<u32>(),
            nonce in any::<u32>(),
        ) -> Header {
            Header {
                version: Version::from_consensus(version),
                prev_blockhash: BlockHash::from_byte_array(prev_blockhash),
                merkle_root: TxMerkleNode::from_byte_array(merkle_root),
                time,
                bits: CompactTarget::from_consensus(bits),
                nonce,
            }
        }
    }

    proptest! {
        #[test]
        fn sha256d_matches_bitcoin(bytes in arb_bytes()) {
            prop_assert_eq!(sha256d(&bytes).0, BitcoinSha256d::hash(&bytes).to_byte_array());
        }

        #[test]
        fn block_hash_matches_bitcoin(header in arb_header()) {
            prop_assert_eq!(compute_block_hash(&header), header.block_hash());
        }

        #[test]
        fn txid_matches_bitcoin(tx in arb_tx()) {
            prop_assert_eq!(compute_txid(&tx), tx.compute_txid());
        }

        #[test]
        fn wtxid_matches_bitcoin(tx in arb_tx()) {
            prop_assert_eq!(compute_wtxid(&tx), tx.compute_wtxid());
        }
    }
}
