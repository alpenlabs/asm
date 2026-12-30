use std::collections::BTreeMap;

use bitcoin::{Block, Script, Transaction};
use strata_asm_common::{SubprotocolId, TxInputRef};
use strata_btc_verification::EncodedBlock;
use strata_l1_txfmt::{MagicBytes, ParseConfig};

/// Returns whether a transaction can carry an SPS-50 tag, given the script of its first output.
///
/// This is only a cheap filter for the block scan. [`group_txs_by_subprotocol`] parses the tag, and
/// must never find one in a transaction that this rejects.
pub(crate) fn can_carry_tag(first_output_script: &Script) -> bool {
    first_output_script.is_op_return()
}

/// Encodes `block` in the form [`compute_asm_transition`](crate::compute_asm_transition) takes,
/// with only the witness data it reads.
pub fn encode_block(block: &Block) -> EncodedBlock {
    EncodedBlock::new(block, can_carry_tag)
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
