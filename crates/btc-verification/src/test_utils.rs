//! Proptest strategies shared by the tests in this crate.

use bitcoin::{
    Amount, Block, BlockHash, CompactTarget, OutPoint, Script, ScriptBuf, Sequence, Transaction,
    TxIn, TxMerkleNode, TxOut, Txid, Witness,
    absolute::LockTime,
    block::{Header, Version as BlockVersion},
    hashes::Hash,
    opcodes::all::OP_RETURN,
    transaction::Version,
};
use proptest::{
    collection::{SizeRange, vec},
    prelude::*,
    sample::{Index, select},
};

use crate::{EncodedBlock, ScannedBlock};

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

/// Often starts with `OP_RETURN`, which is what [`scan`] selects.
fn arb_script_pubkey() -> impl Strategy<Value = Vec<u8>> {
    (any::<bool>(), arb_bytes()).prop_map(|(op_return, mut script)| {
        if op_return {
            script.insert(0, OP_RETURN.to_u8());
        }
        script
    })
}

/// Returns whether the first output's script starts with `OP_RETURN`.
pub(crate) fn starts_with_op_return(tx: &Transaction) -> bool {
    tx.output
        .first()
        .is_some_and(|output| output.script_pubkey.is_op_return())
}

prop_compose! {
    fn arb_output()(value in any::<u64>(), script_pubkey in arb_script_pubkey()) -> TxOut {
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

/// Like [`arb_tx`], but with every script and witness element cut to a few bytes.
pub(crate) fn arb_small_tx() -> impl Strategy<Value = Transaction> {
    fn shorten(bytes: &[u8]) -> Vec<u8> {
        bytes[..bytes.len().min(3)].to_vec()
    }

    arb_tx().prop_map(|mut tx| {
        for input in &mut tx.input {
            input.script_sig = shorten(input.script_sig.as_bytes()).into();
            let elements: Vec<_> = input.witness.iter().map(shorten).collect();
            input.witness = Witness::from_slice(&elements);
        }
        for output in &mut tx.output {
            output.script_pubkey = shorten(output.script_pubkey.as_bytes()).into();
        }
        tx
    })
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

prop_compose! {
    pub(crate) fn arb_header()(
        version in any::<i32>(),
        prev_blockhash in any::<[u8; 32]>(),
        merkle_root in any::<[u8; 32]>(),
        time in any::<u32>(),
        bits in any::<u32>(),
        nonce in any::<u32>(),
    ) -> Header {
        Header {
            version: BlockVersion::from_consensus(version),
            prev_blockhash: BlockHash::from_byte_array(prev_blockhash),
            merkle_root: TxMerkleNode::from_byte_array(merkle_root),
            time,
            bits: CompactTarget::from_consensus(bits),
            nonce,
        }
    }
}

prop_compose! {
    /// A block that can be scanned but breaks consensus rules, such as the merkle root.
    pub(crate) fn arb_block()(
        header in arb_header(),
        mut txdata in vec(arb_tx(), 1..5),
    ) -> Block {
        add_missing_inputs(&mut txdata);
        Block { header, txdata }
    }
}

/// Gives an input to each transaction that has none, since a block with one cannot be scanned.
pub(crate) fn add_missing_inputs(txs: &mut [Transaction]) {
    for tx in txs.iter_mut().filter(|tx| tx.input.is_empty()) {
        tx.input.push(TxIn::default());
    }
}

/// Encodes `block`, selecting the transactions with an `OP_RETURN` first output.
pub(crate) fn encode(block: &Block) -> EncodedBlock {
    EncodedBlock::new(block, Script::is_op_return)
}

/// Encodes and scans `block`, with the same rule as [`encode`].
pub(crate) fn scan(block: &Block) -> ScannedBlock {
    ScannedBlock::scan(&encode(block), Script::is_op_return).expect("the block can be scanned")
}

/// One way to damage encoded bytes.
#[derive(Clone, Debug)]
pub(crate) enum Damage {
    Truncate(Index),
    Overwrite(Index, u8),
    Insert(Index, u8),
}

impl Damage {
    pub(crate) fn apply(self, bytes: &mut Vec<u8>) {
        match self {
            Self::Truncate(at) => bytes.truncate(at.index(bytes.len() + 1)),
            Self::Overwrite(at, byte) => {
                if !bytes.is_empty() {
                    let at = at.index(bytes.len());
                    bytes[at] = byte;
                }
            }
            Self::Insert(at, byte) => bytes.insert(at.index(bytes.len() + 1), byte),
        }
    }
}

/// Favours the byte values that the transaction format gives a meaning.
pub(crate) fn arb_damage() -> impl Strategy<Value = Damage> {
    let byte = || {
        prop_oneof![
            any::<u8>(),
            select(vec![0, 1, 2, OP_RETURN.to_u8(), 0xfc, 0xfd, 0xfe, 0xff]),
        ]
    };
    prop_oneof![
        1 => any::<Index>().prop_map(Damage::Truncate),
        4 => (any::<Index>(), byte()).prop_map(|(at, byte)| Damage::Overwrite(at, byte)),
        4 => (any::<Index>(), byte()).prop_map(|(at, byte)| Damage::Insert(at, byte)),
    ]
}
