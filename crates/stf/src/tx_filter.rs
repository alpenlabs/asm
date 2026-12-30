use std::collections::BTreeMap;

use bitcoin::{Block, Script, Transaction};
use strata_asm_common::{SubprotocolId, TxInputRef};
use strata_btc_verification::EncodedBlock;
use strata_l1_txfmt::{MagicBytes, ParseConfig};

/// Returns the rule for which transactions the STF reads, given the script of their first output:
/// those with an SPS-50 tag for `magic`.
///
/// It uses the parser that [`group_txs_by_subprotocol`] uses, so the two always agree on what a tag
/// is.
pub(crate) fn has_tag(magic: MagicBytes) -> impl Fn(&Script) -> bool {
    let parser = ParseConfig::new(magic);
    // The parser needs an owned script. The first check avoids that copy for most transactions.
    move |script| script.is_op_return() && parser.try_parse_script(&script.to_owned()).is_ok()
}

/// Encodes `block` in the form [`compute_asm_transition`](crate::compute_asm_transition) takes,
/// with only the witness data it reads.
///
/// `magic` must be the one in the state before `block`. The transition takes it from there, and
/// rejects the block if it was encoded for other transactions.
pub fn encode_block(magic: MagicBytes, block: &Block) -> EncodedBlock {
    EncodedBlock::new(block, has_tag(magic))
}

/// Groups the SPS-50 tagged transactions in `txs` by the subprotocol they
/// target.
///
/// Transactions that lack a valid SPS-50 header — wrong magic, no OP_RETURN in
/// the first output, or too short a payload — are filtered out. A caller may
/// therefore leave out any of those, but must keep the rest in block order.
///
/// `txs` must not include the coinbase, because a miner picks its contents
/// freely: it spends no UTXO and carries no signature, so grouping it would let
/// any miner feed every subprotocol parser an unauthenticated transaction for
/// the cost of mining a block. Leaving it out also means every grouped
/// transaction spends a real UTXO, since Bitcoin consensus allows the null
/// outpoint only in a coinbase. A parser can therefore treat an input's previous
/// output as naming a transaction that exists.
///
/// # Returns
///
/// One entry per subprotocol that has at least one tagged transaction, holding
/// references to the transactions wrapped in [`TxInputRef`].
pub fn group_txs_by_subprotocol<'b>(
    magic: MagicBytes,
    txs: impl IntoIterator<Item = &'b Transaction>,
) -> BTreeMap<SubprotocolId, Vec<TxInputRef<'b>>> {
    let parser = ParseConfig::new(magic);
    let mut map: BTreeMap<SubprotocolId, Vec<TxInputRef<'b>>> = BTreeMap::new();

    for tx in txs {
        if let Ok(payload) = parser.try_parse_tx(tx) {
            map.entry(payload.subproto_id())
                .or_default()
                .push(TxInputRef::new(tx, payload));
        }
    }

    map
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        Amount, BlockHash, CompactTarget, OutPoint, ScriptBuf, TxIn, TxMerkleNode, TxOut, Txid,
        Witness,
        absolute::LockTime,
        block::{Header, Version as BlockVersion},
        hashes::Hash,
        transaction::Version,
    };
    use strata_btc_verification::{L1BodyError, ScannedBlock};
    use strata_l1_txfmt::TagData;

    use super::*;

    const MAGIC: MagicBytes = MagicBytes::new(*b"ALPN");
    const OTHER_MAGIC: MagicBytes = MagicBytes::new(*b"OTHR");

    fn tag_script(magic: MagicBytes) -> ScriptBuf {
        let tag = TagData::new(1, 2, vec![3; 4]).expect("valid tag");
        ParseConfig::new(magic)
            .encode_script_buf(&tag.as_ref())
            .expect("valid script")
    }

    /// Returns a segwit spend whose first output has `script_pubkey`.
    fn spend(script_pubkey: ScriptBuf) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::all_zeros(), 0),
                witness: Witness::from_slice(&[[7; 64]]),
                ..TxIn::default()
            }],
            output: vec![TxOut {
                value: Amount::ZERO,
                script_pubkey,
            }],
        }
    }

    fn block(first_output_scripts: Vec<ScriptBuf>) -> Block {
        Block {
            header: Header {
                version: BlockVersion::TWO,
                prev_blockhash: BlockHash::all_zeros(),
                merkle_root: TxMerkleNode::all_zeros(),
                time: 0,
                bits: CompactTarget::from_consensus(0),
                nonce: 0,
            },
            // The first one stands in for the coinbase, which is never selected.
            txdata: [tag_script(MAGIC)]
                .into_iter()
                .chain(first_output_scripts)
                .map(spend)
                .collect(),
        }
    }

    #[test]
    fn scan_selects_the_transactions_that_grouping_keeps() {
        let tagged = tag_script(MAGIC);
        // The same tag pushed with OP_PUSHDATA1, which is not the shortest way to push it.
        let long_push = [&[0x6a, 0x4c], &tagged.as_bytes()[1..]].concat();
        let block = block(vec![
            ScriptBuf::new(),
            tagged.clone(),
            tag_script(OTHER_MAGIC),
            ScriptBuf::new_op_return([]),
            ScriptBuf::new_op_return(*b"ALPN"),
            long_push.into(),
            ScriptBuf::from_bytes(tagged.as_bytes()[1..].to_vec()),
            ScriptBuf::from_bytes(tagged.as_bytes()[..tagged.len() - 1].to_vec()),
            tagged,
        ]);

        let parser = ParseConfig::new(MAGIC);
        let expected: Vec<_> = block.txdata[1..]
            .iter()
            .filter(|tx| parser.try_parse_tx(tx).is_ok())
            .cloned()
            .collect();
        assert!(expected.contains(&block.txdata[2]) && expected.contains(&block.txdata[9]));
        assert!(!expected.contains(&block.txdata[3]), "it has another magic");

        let scanned = ScannedBlock::scan(&encode_block(MAGIC, &block), has_tag(MAGIC)).unwrap();
        assert_eq!(scanned.selected_txs(), expected);
    }

    /// The scan finds the tagged transactions itself, so a host cannot hide one by encoding the
    /// block as if it had another magic.
    #[test]
    fn block_encoded_for_another_magic_is_rejected() {
        let block = block(vec![tag_script(MAGIC)]);
        let err =
            ScannedBlock::scan(&encode_block(OTHER_MAGIC, &block), has_tag(MAGIC)).unwrap_err();
        assert!(
            matches!(
                err,
                L1BodyError::WitnessCountMismatch {
                    expected: 1,
                    found: 0
                }
            ),
            "{err}"
        );
    }
}
