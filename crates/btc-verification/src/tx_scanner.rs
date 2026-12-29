//! A parser that walks consensus-encoded transactions without building them.

use bitcoin::{
    Wtxid,
    consensus::{
        Decodable,
        encode::{Error as EncodeError, MAX_VEC_SIZE, VarInt},
    },
    hashes::Hash,
    io::ErrorKind,
    opcodes::all::OP_RETURN,
};

use crate::hash::sha256d;

/// What [`TxScanner::scan_tx`] learns about a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ScannedTx<'a> {
    /// The transaction's own encoding.
    pub(crate) bytes: &'a [u8],
    /// Whether any input has a non-empty witness.
    pub(crate) has_witness: bool,
    /// Whether the first output's script starts with `OP_RETURN`.
    pub(crate) starts_with_op_return: bool,
}

impl ScannedTx<'_> {
    pub(crate) fn compute_wtxid(&self) -> Wtxid {
        Wtxid::from_byte_array(sha256d(self.bytes).0)
    }
}

/// Walks consecutive consensus-encoded transactions.
///
/// Building a [`Transaction`](bitcoin::Transaction) allocates and copies every script and witness,
/// which is most of the cost of decoding a block in the guest. This only finds where each
/// transaction ends.
///
/// It accepts exactly the encodings that `Transaction`'s [`Decodable`] accepts, so it applies the
/// same checks: minimal length prefixes, a segwit flag of 1, the witness size limit, and at least
/// one non-empty witness if the flag is set and there are inputs.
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

        let mut input_count = self.read_var_int()?;
        let is_segwit = input_count == 0;
        if is_segwit {
            match self.take(1)?[0] {
                1 => {}
                flag => return Err(EncodeError::UnsupportedSegwitFlag(flag)),
            }
            input_count = self.read_var_int()?;
        }
        for _ in 0..input_count {
            self.take(36)?; // previous output
            self.take_var_bytes()?; // script sig
            self.take(4)?; // sequence
        }

        let output_count = self.read_var_int()?;
        let mut starts_with_op_return = false;
        for i in 0..output_count {
            self.take(8)?; // value
            let script_pubkey = self.take_var_bytes()?;
            if i == 0 {
                starts_with_op_return = script_pubkey.first() == Some(&OP_RETURN.to_u8());
            }
        }

        let mut has_witness = false;
        if is_segwit {
            for _ in 0..input_count {
                has_witness |= self.skip_witness()?;
            }
            if input_count > 0 && !has_witness {
                return Err(EncodeError::ParseFailed(
                    "witness flag set but no witnesses present",
                ));
            }
        }
        self.take(4)?; // lock time

        Ok(ScannedTx {
            bytes: &self.bytes[start..self.pos],
            has_witness,
            starts_with_op_return,
        })
    }

    /// Skips one input's witness and returns whether it has any elements.
    fn skip_witness(&mut self) -> Result<bool, EncodeError> {
        let element_count = self.read_var_int()?;
        if element_count > MAX_VEC_SIZE as u64 {
            return Err(oversized_witness());
        }
        // The decoder limits the total encoded size of the elements, length prefixes included. It
        // checks the limit before it reads each element.
        let start = self.pos;
        for _ in 0..element_count {
            let len = self.read_var_int()?;
            let size = ((self.pos - start) as u64).checked_add(len);
            if size.is_none_or(|size| size > MAX_VEC_SIZE as u64) {
                return Err(oversized_witness());
            }
            self.take(len)?;
        }
        Ok(element_count > 0)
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

fn oversized_witness() -> EncodeError {
    EncodeError::OversizedVectorAllocation {
        requested: usize::MAX,
        max: MAX_VEC_SIZE,
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        Transaction, TxIn, Witness,
        absolute::LockTime,
        consensus::{encode::deserialize_partial, serialize},
        transaction::Version,
    };
    use proptest::{collection::vec, prelude::*};
    use strata_test_utils_btc::BtcMainnetSegment;

    use super::*;
    use crate::test_utils::{arb_damage, arb_small_tx, arb_tx, starts_with_op_return};

    /// Scans `bytes` and decodes it with rust-bitcoin, and checks that both accept or both reject,
    /// and agree on the transaction. Returns whether they accept.
    fn assert_scans_like_rust_bitcoin(bytes: &[u8]) -> bool {
        let scanned = TxScanner::new(bytes).scan_tx();
        match (scanned, deserialize_partial::<Transaction>(bytes)) {
            (Ok(scanned), Ok((tx, consumed))) => {
                let expected = ScannedTx {
                    bytes: &bytes[..consumed],
                    has_witness: tx.input.iter().any(|input| !input.witness.is_empty()),
                    starts_with_op_return: starts_with_op_return(&tx),
                };
                assert_eq!(scanned, expected);
                assert_eq!(scanned.compute_wtxid(), tx.compute_wtxid());
                true
            }
            (Err(_), Err(_)) => false,
            (ours, theirs) => panic!("decoders disagree: {ours:?} vs {theirs:?}"),
        }
    }

    fn tx_with_witness(elements: &[Vec<u8>]) -> Vec<u8> {
        serialize(&Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                witness: Witness::from_slice(elements),
                ..TxIn::default()
            }],
            output: vec![],
        })
    }

    #[test]
    fn test_mainnet_txs_scan_like_rust_bitcoin() {
        let block = BtcMainnetSegment::load_full_block();
        for tx in &block.txdata {
            assert!(assert_scans_like_rust_bitcoin(&serialize(tx)));
        }
        assert!(
            block.txdata.iter().any(starts_with_op_return),
            "the fixture has an OP_RETURN transaction"
        );
    }

    /// The witness limit counts each element's length prefix, which is 5 bytes for the long
    /// elements here.
    #[test]
    fn test_witness_limits_match_rust_bitcoin() {
        let at_limit = [
            vec![vec![0; MAX_VEC_SIZE - 5]],
            vec![vec![0; MAX_VEC_SIZE / 2 - 5]; 2],
            vec![vec![]; MAX_VEC_SIZE],
        ];
        for mut elements in at_limit {
            assert!(assert_scans_like_rust_bitcoin(&tx_with_witness(&elements)));
            elements.push(vec![]);
            assert!(!assert_scans_like_rust_bitcoin(&tx_with_witness(&elements)));
        }
    }

    /// Replaces a length prefix with `prefix`, at each place the format has one.
    fn assert_rejected_at_every_length(prefix: &[u8]) {
        // Version, marker and flag, input count, outpoint, script sig, sequence, output count,
        // witness element count, element length.
        let bytes = tx_with_witness(&[vec![]]);
        for at in [
            6,
            6 + 1 + 36,
            6 + 1 + 36 + 1 + 4,
            bytes.len() - 6,
            bytes.len() - 5,
        ] {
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
            prop_assert!(assert_scans_like_rust_bitcoin(&serialize(&tx)));
        }

        #[test]
        fn truncated_tx_is_rejected(tx in arb_small_tx()) {
            let bytes = serialize(&tx);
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
            let mut bytes = serialize(&tx);
            for damage in damages {
                damage.apply(&mut bytes);
            }
            assert_scans_like_rust_bitcoin(&bytes);
        }
    }
}
