//! A parser that walks transactions without building them.

use bitcoin::{
    Script,
    consensus::{
        Decodable,
        encode::{Error as EncodeError, VarInt},
    },
    io::ErrorKind,
};

/// What [`TxScanner::scan_tx`] learns about a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ScannedTx<'a> {
    /// The transaction's own encoding.
    pub(crate) bytes: &'a [u8],
    /// The first output's script, if there are any outputs.
    pub(crate) first_output_script: Option<&'a Script>,
}

/// Walks consecutive transactions that are encoded without witness data, the way a txid hashes
/// them.
///
/// Building a [`Transaction`](bitcoin::Transaction) allocates and copies every script, which is
/// most of the cost of decoding a block in the guest. This only finds where each transaction ends.
///
/// It accepts exactly the encodings without a segwit marker that `Transaction`'s [`Decodable`]
/// accepts. The marker is a zero where the input count goes, so a transaction with no inputs is
/// rejected too. Bitcoin rejects those as well.
#[derive(Debug)]
pub(crate) struct TxScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> TxScanner<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    /// Returns the bytes that are not scanned yet.
    pub(crate) fn remaining(&self) -> &'a [u8] {
        &self.bytes[self.pos..]
    }

    /// Scans the next transaction.
    pub(crate) fn scan_tx(&mut self) -> Result<ScannedTx<'a>, EncodeError> {
        let start = self.pos;
        self.take(4)?; // version

        let input_count = self.read_var_int()?;
        if input_count == 0 {
            return Err(EncodeError::ParseFailed("transaction has no inputs"));
        }
        for _ in 0..input_count {
            self.take(36)?; // previous output
            self.take_var_bytes()?; // script sig
            self.take(4)?; // sequence
        }

        let output_count = self.read_var_int()?;
        let mut first_output_script = None;
        for i in 0..output_count {
            self.take(8)?; // value
            let script_pubkey = self.take_var_bytes()?;
            if i == 0 {
                first_output_script = Some(Script::from_bytes(script_pubkey));
            }
        }

        self.take(4)?; // lock time

        Ok(ScannedTx {
            bytes: &self.bytes[start..self.pos],
            first_output_script,
        })
    }

    /// Reads a length prefix. Almost all of them are one byte, which is its own value below `0xfd`,
    /// so that case skips the decoder. This runs several times per transaction in the guest.
    #[inline(always)]
    fn read_var_int(&mut self) -> Result<u64, EncodeError> {
        if let Some(&len) = self.bytes.get(self.pos)
            && len < 0xfd
        {
            self.pos += 1;
            return Ok(len.into());
        }
        self.read_long_var_int()
    }

    fn read_long_var_int(&mut self) -> Result<u64, EncodeError> {
        let mut rest = self.remaining();
        let value = VarInt::consensus_decode_from_finite_reader(&mut rest)?.0;
        self.pos = self.bytes.len() - rest.len();
        Ok(value)
    }

    fn take_var_bytes(&mut self) -> Result<&'a [u8], EncodeError> {
        let len = self.read_var_int()?;
        self.take(len)
    }

    fn take(&mut self, len: u64) -> Result<&'a [u8], EncodeError> {
        let taken = usize::try_from(len)
            .ok()
            .and_then(|len| self.remaining().get(..len))
            .ok_or_else(|| EncodeError::Io(ErrorKind::UnexpectedEof.into()))?;
        self.pos += taken.len();
        Ok(taken)
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        Transaction, TxIn, TxOut,
        absolute::LockTime,
        consensus::{encode::deserialize_partial, serialize},
        transaction::Version,
    };
    use proptest::{collection::vec, prelude::*};
    use strata_test_utils_btc::BtcMainnetSegment;

    use super::*;
    use crate::{
        hash::encode_without_witness,
        test_utils::{arb_damage, arb_small_tx, arb_tx},
    };

    fn encode(tx: &Transaction) -> Vec<u8> {
        let mut bytes = Vec::new();
        encode_without_witness(tx, &mut bytes);
        bytes
    }

    /// Scans `bytes` and decodes it with rust-bitcoin, and checks that both accept or both reject,
    /// and agree on the transaction. A zero input count, which rust-bitcoin reads as the segwit
    /// marker, is the one case where only rust-bitcoin may accept. Returns whether we accept.
    fn assert_scans_like_rust_bitcoin(bytes: &[u8]) -> bool {
        let scanned = TxScanner::new(bytes).scan_tx();
        if bytes.get(4) == Some(&0) {
            assert!(scanned.is_err(), "accepted a zero input count");
            return false;
        }
        match (scanned, deserialize_partial::<Transaction>(bytes)) {
            (Ok(scanned), Ok((tx, consumed))) => {
                let expected = ScannedTx {
                    bytes: &bytes[..consumed],
                    first_output_script: tx
                        .output
                        .first()
                        .map(|output| output.script_pubkey.as_script()),
                };
                assert_eq!(scanned, expected);
                true
            }
            (Err(_), Err(_)) => false,
            (ours, theirs) => panic!("decoders disagree: {ours:?} vs {theirs:?}"),
        }
    }

    #[test]
    fn test_mainnet_txs_scan_like_rust_bitcoin() {
        let block = BtcMainnetSegment::load_full_block();
        for tx in &block.txdata {
            assert!(assert_scans_like_rust_bitcoin(&encode(tx)));
        }
    }

    #[test]
    fn test_segwit_encoding_is_rejected() {
        let block = BtcMainnetSegment::load_full_block();
        let segwit = block
            .txdata
            .iter()
            .find(|tx| tx.input.iter().any(|input| !input.witness.is_empty()))
            .expect("the fixture has a segwit transaction");
        assert!(!assert_scans_like_rust_bitcoin(&serialize(segwit)));
    }

    /// Replaces a length prefix with `prefix`, at each place the format has one.
    fn assert_rejected_at_every_length(prefix: &[u8]) {
        // Version, input count, outpoint, script sig, sequence, output count, value, script.
        let bytes = encode(&Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![TxOut::NULL],
        });
        for at in [4, 4 + 1 + 36, 4 + 1 + 36 + 1 + 4, bytes.len() - 5] {
            let mut bytes = bytes.clone();
            bytes.splice(at..at + 1, prefix.iter().copied());
            assert!(!assert_scans_like_rust_bitcoin(&bytes), "prefix at {at}");
        }
    }

    #[test]
    fn test_bad_length_prefixes_are_rejected() {
        assert_rejected_at_every_length(&[0xfd, 1, 0]); // not minimal
        assert_rejected_at_every_length(&[0xff; 9]); // u64::MAX
    }

    proptest! {
        #[test]
        fn txs_scan_like_rust_bitcoin(tx in arb_tx()) {
            prop_assert_eq!(assert_scans_like_rust_bitcoin(&encode(&tx)), !tx.input.is_empty());
        }

        #[test]
        fn truncated_tx_is_rejected(tx in arb_small_tx()) {
            let bytes = encode(&tx);
            for end in 0..bytes.len() {
                prop_assert!(!assert_scans_like_rust_bitcoin(&bytes[..end]));
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(20_000))]

        /// Uses small transactions so that damage lands on the structure, not on script bytes.
        #[test]
        fn damaged_tx_scans_like_rust_bitcoin(
            tx in arb_small_tx(),
            damages in vec(arb_damage(), 1..4),
        ) {
            let mut bytes = encode(&tx);
            for damage in damages {
                damage.apply(&mut bytes);
            }
            assert_scans_like_rust_bitcoin(&bytes);
        }
    }
}
