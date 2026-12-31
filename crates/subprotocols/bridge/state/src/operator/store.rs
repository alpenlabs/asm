use strata_asm_bridge_types::OperatorIdx;
use strata_btc_types::BitcoinXOnlyPublicKey;
use strata_identifiers::Buf32;

use crate::covenant::Covenant;

/// Writes that each layout of the operator table implements for itself.
///
/// The module is private, so other crates can neither call these directly nor add a layout. They
/// change a table only through [`OperatorTable`](super::OperatorTable), which applies the
/// membership rules.
pub trait OperatorStore: Sized {
    /// Creates a table with no operators, no covenants, and a placeholder aggregated key.
    ///
    /// Only used during bootstrap, before the first covenant is recorded.
    fn new_empty() -> Self;

    /// Returns the index the next new operator will get.
    fn next_idx(&self) -> OperatorIdx;

    /// Registers an operator under [`next_idx`](Self::next_idx), without checking for duplicates.
    fn push_operator(&mut self, musig2_pk: Buf32);

    /// Makes `covenant` the current one. `agg_key` is the aggregated key of its operators.
    fn push_covenant(&mut self, agg_key: BitcoinXOnlyPublicKey, covenant: Covenant);
}
