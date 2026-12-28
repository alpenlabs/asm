//! Proptest strategies shared by the tests in this crate.

use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
    absolute::LockTime, hashes::Hash, transaction::Version,
};
use proptest::{
    collection::{SizeRange, vec},
    prelude::*,
};

/// Goes past 252 bytes, where the length prefix grows from one byte to three.
pub(crate) fn arb_bytes() -> impl Strategy<Value = Vec<u8>> {
    vec(any::<u8>(), 0..300)
}

prop_compose! {
    fn arb_input()(
        txid in any::<[u8; 32]>(),
        vout in any::<u32>(),
        script_sig in arb_bytes(),
        sequence in any::<u32>(),
        witness in vec(arb_bytes(), 0..3),
    ) -> TxIn {
        TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array(txid), vout),
            script_sig: ScriptBuf::from_bytes(script_sig),
            sequence: Sequence::from_consensus(sequence),
            witness: Witness::from_slice(&witness),
        }
    }
}

prop_compose! {
    fn arb_output()(value in any::<u64>(), script_pubkey in arb_bytes()) -> TxOut {
        TxOut {
            value: Amount::from_sat(value),
            script_pubkey: ScriptBuf::from_bytes(script_pubkey),
        }
    }
}

prop_compose! {
    /// Covers transactions with and without witness data, and ones with no inputs, which have
    /// their own encoding.
    pub(crate) fn arb_tx()(
        version in any::<i32>(),
        lock_time in any::<u32>(),
        input in vec(arb_input(), 0..4),
        output in vec(arb_output(), 0..4),
    ) -> Transaction {
        Transaction {
            version: Version(version),
            lock_time: LockTime::from_consensus(lock_time),
            input,
            output,
        }
    }
}

/// Transactions that all have different txids, as in a real block.
pub(crate) fn arb_distinct_txs(
    count: impl Into<SizeRange>,
) -> impl Strategy<Value = Vec<Transaction>> {
    vec(arb_tx(), count).prop_map(|mut txs| {
        for (idx, tx) in txs.iter_mut().enumerate() {
            tx.lock_time = LockTime::from_consensus(idx as u32);
        }
        txs
    })
}
