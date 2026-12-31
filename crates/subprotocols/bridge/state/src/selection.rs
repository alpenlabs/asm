//! Random operator picks, and the choice of a deposit when the operator is picked first.

use rand_chacha::{
    ChaCha20Rng,
    rand_core::{RngCore, SeedableRng},
};
use strata_asm_bridge_types::{OperatorBitmap, OperatorIdx, OperatorSelection};
use strata_identifiers::{Buf32, L1BlockId};

use crate::{
    deposit::{DepositEntry, UnassignedDepositTable},
    operator::OperatorTable,
};

/// What a withdrawal assignment picks first.
///
/// This is a consensus rule, and past blocks replay under the policy they ran with.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AssignmentPolicy {
    /// Takes the oldest unassigned deposit, then picks one of the operators that can serve it.
    ///
    /// A new operator gets nothing until every deposit older than its first covenant is used up.
    DepositFirst,

    /// Picks an operator by stake, then takes the oldest unassigned deposit it can serve.
    ///
    /// Only for an operator table whose
    /// [`assignable_operators`](OperatorTable::assignable_operators) are all signers of the
    /// covenant, since each of them is counted as one stake.
    ///
    /// An expired withdrawal gives its deposit back and is assigned the same way, but only to an
    /// operator that has not tried it. Once all of them have, they take turns in index order.
    OperatorFirst,
}

/// Keys one random pick, so that picks in the same block are independent.
///
/// Each variant has its own range of ChaCha20 streams.
#[derive(Clone, Copy, Debug)]
pub(crate) enum PickKey {
    /// Picks an operator for a known deposit.
    Deposit(u32),

    /// Picks an operator for a new withdrawal, while this many deposits are unassigned. Every
    /// assignment uses one up, so the count differs for each withdrawal in a block.
    NewWithdrawal(u32),

    /// Picks an operator for an expired withdrawal that was assigned this deposit.
    ExpiredWithdrawal(u32),
}

impl PickKey {
    fn stream(self) -> u64 {
        let (domain, key) = match self {
            Self::Deposit(deposit_idx) => (0, deposit_idx),
            Self::NewWithdrawal(unassigned) => (1, unassigned),
            Self::ExpiredWithdrawal(deposit_idx) => (2, deposit_idx),
        };
        (domain << 32) | u64::from(key)
    }
}

/// Returns a pseudorandom index below `count`, or `None` if `count` is 0.
///
/// The L1 block id seeds the generator and `key` selects the stream.
pub(crate) fn pick_index(seed: L1BlockId, key: PickKey, count: usize) -> Option<usize> {
    let seed_bytes: [u8; 32] = Buf32::from(seed).into();
    let mut rng = ChaCha20Rng::from_seed(seed_bytes);
    rng.set_stream(key.stream());
    (rng.next_u32() as usize).checked_rem(count)
}

/// The stakes that can back a new assignment.
///
/// An operator has one stake in each covenant where it is still assignable. A stake only counts
/// while its covenant has unassigned deposits, since it has nothing to serve otherwise. The number
/// of deposits does not matter.
pub(crate) struct OpenStakes<'a> {
    /// For each covenant with unassigned deposits, the oldest one and the assignable operators.
    covenants: Vec<(&'a DepositEntry, &'a OperatorBitmap)>,
}

impl<'a> OpenStakes<'a> {
    pub(crate) fn new(
        deposits: &'a UnassignedDepositTable,
        operators: &'a impl OperatorTable,
    ) -> Self {
        let mut oldest = vec![None; operators.covenants().len()];
        for deposit in deposits.deposits() {
            // Deposits come in index order, so the first one seen is the oldest.
            oldest[deposit.covenant_idx() as usize].get_or_insert(deposit);
        }
        let covenants = oldest
            .into_iter()
            .flatten()
            .map(|deposit| {
                let assignable = operators
                    .assignable_operators(deposit.covenant_idx())
                    .expect("deposit references a known covenant");
                (deposit, assignable)
            })
            .collect();
        Self { covenants }
    }

    /// Returns the operator behind each stake. An operator appears once per stake.
    fn operators(&self) -> impl Iterator<Item = OperatorIdx> {
        self.covenants
            .iter()
            .flat_map(|(_, assignable)| assignable.active_indices())
    }

    /// Returns the oldest unassigned deposit that `operator` can serve.
    fn oldest_deposit(&self, operator: OperatorIdx) -> Option<&'a DepositEntry> {
        self.covenants
            .iter()
            .filter(|(_, assignable)| assignable.is_active(operator))
            .map(|(deposit, _)| *deposit)
            .min()
    }

    /// Picks an operator and the deposit it gets, or `None` if no operator can serve any deposit.
    ///
    /// Takes the operator in `selection` if it can serve a deposit. Otherwise every stake has the
    /// same chance.
    pub(crate) fn pick(
        &self,
        selection: OperatorSelection,
        seed: L1BlockId,
        key: PickKey,
    ) -> Option<(OperatorIdx, &'a DepositEntry)> {
        if let Some(operator) = selection.as_specific()
            && let Some(deposit) = self.oldest_deposit(operator)
        {
            return Some((operator, deposit));
        }
        let index = pick_index(seed, key, self.operators().count())?;
        let operator = self.operators().nth(index)?;
        Some((operator, self.oldest_deposit(operator)?))
    }

    /// Picks the next operator for a withdrawal that `last` let expire, and the deposit it gets.
    /// Returns `None` if no operator can serve any deposit.
    ///
    /// Every stake of the operators not in `tried` has the same chance. If all have tried, the
    /// next one after `last` in index order gets it, wrapping around at the end.
    ///
    /// Only operators with an open stake are considered, so `tried` and `last` may name some that
    /// have left since. Indices are never reused, so the order still holds.
    pub(crate) fn pick_next(
        &self,
        tried: &OperatorBitmap,
        last: OperatorIdx,
        seed: L1BlockId,
        key: PickKey,
    ) -> Option<(OperatorIdx, &'a DepositEntry)> {
        let untried = || self.operators().filter(|&idx| !tried.is_active(idx));
        let operator = match pick_index(seed, key, untried().count()) {
            Some(index) => untried().nth(index),
            None => self
                .operators()
                .filter(|&idx| idx > last)
                .min()
                .or_else(|| self.operators().min()),
        }?;
        Some((operator, self.oldest_deposit(operator)?))
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::Amount;
    use strata_asm_proto_bridge_txs::test_utils::create_test_operators;
    use strata_btc_types::BitcoinAmount;

    use super::*;
    use crate::operator::OperatorTableV2;

    fn seed() -> L1BlockId {
        Buf32::from([7; 32]).into()
    }

    /// Returns a table where operators 0 to 2 signed covenant 0, and operator 3 joined them for
    /// covenant 1.
    fn create_two_covenant_table() -> OperatorTableV2 {
        let (_, operators) = create_test_operators(4);
        let mut table = OperatorTableV2::from_operator_list(&operators[..3]);
        table.apply_membership_changes(&operators[3..], &[]);
        table
    }

    /// Creates deposits from `(deposit_idx, covenant_idx)` pairs.
    fn create_deposits(entries: &[(u32, u32)]) -> UnassignedDepositTable {
        let mut deposits = UnassignedDepositTable::new_empty();
        for &(idx, covenant_idx) in entries {
            let entry = DepositEntry::new(idx, covenant_idx, BitcoinAmount::from(Amount::ZERO));
            deposits.insert(entry).unwrap();
        }
        deposits
    }

    fn pick(
        deposits: &UnassignedDepositTable,
        table: &OperatorTableV2,
        selection: OperatorSelection,
    ) -> Option<(OperatorIdx, u32)> {
        OpenStakes::new(deposits, table)
            .pick(selection, seed(), PickKey::NewWithdrawal(deposits.len()))
            .map(|(operator, deposit)| (operator, deposit.idx()))
    }

    /// An operator counts once per covenant, however many deposits that covenant has.
    #[test]
    fn stakes_count_per_covenant_with_deposits() {
        let table = create_two_covenant_table();
        let stakes = |entries: &[(u32, u32)]| -> Vec<_> {
            let deposits = create_deposits(entries);
            OpenStakes::new(&deposits, &table).operators().collect()
        };

        assert_eq!(
            stakes(&[(0, 0), (1, 0), (2, 0), (3, 1)]),
            [0, 1, 2, 0, 1, 2, 3]
        );
        // Stakes in covenant 0 stop counting once its deposits are gone.
        assert_eq!(stakes(&[(3, 1)]), [0, 1, 2, 3]);
        assert!(stakes(&[]).is_empty());
    }

    #[test]
    fn operator_gets_its_oldest_deposit() {
        let table = create_two_covenant_table();
        // Deposits can confirm out of order, so the newer covenant may hold the older index.
        let deposits = create_deposits(&[(1, 1), (2, 0), (3, 0), (4, 1)]);
        for operator in 0..=3 {
            let picked = pick(&deposits, &table, OperatorSelection::specific(operator));
            assert_eq!(picked, Some((operator, 1)));
        }

        // Operator 3 never signed covenant 0, so it skips the older deposits.
        let deposits = create_deposits(&[(1, 0), (2, 0), (3, 1)]);
        let picked = pick(&deposits, &table, OperatorSelection::specific(3));
        assert_eq!(picked, Some((3, 3)));
    }

    #[test]
    fn selected_operator_without_open_stake_is_replaced() {
        let table = create_two_covenant_table();
        let deposits = create_deposits(&[(1, 0)]);
        let (operator, _) = pick(&deposits, &table, OperatorSelection::specific(3)).unwrap();
        assert!(operator < 3);
    }

    #[test]
    fn deposits_nobody_can_serve_are_skipped() {
        let mut table = create_two_covenant_table();
        for operator in 0..3 {
            table.unstake_operator(0, operator);
        }

        let deposits = create_deposits(&[(1, 0), (2, 1)]);
        let (_, deposit) = pick(&deposits, &table, OperatorSelection::any()).unwrap();
        assert_eq!(deposit, 2);

        let deposits = create_deposits(&[(1, 0)]);
        assert_eq!(pick(&deposits, &table, OperatorSelection::any()), None);
    }

    fn pick_next(
        deposits: &UnassignedDepositTable,
        table: &OperatorTableV2,
        tried: &[OperatorIdx],
        last: OperatorIdx,
        deposit_idx: u32,
    ) -> Option<(OperatorIdx, u32)> {
        let mut bitmap = OperatorBitmap::new_with_size(4, false);
        for &idx in tried {
            bitmap.try_set(idx, true).unwrap();
        }
        let key = PickKey::ExpiredWithdrawal(deposit_idx);
        OpenStakes::new(deposits, table)
            .pick_next(&bitmap, last, seed(), key)
            .map(|(operator, deposit)| (operator, deposit.idx()))
    }

    #[test]
    fn expired_withdrawal_goes_to_an_untried_operator() {
        let table = create_two_covenant_table();
        let deposits = create_deposits(&[(1, 0), (2, 1)]);
        for key in 0..50 {
            let (operator, _) = pick_next(&deposits, &table, &[0, 2], 2, key).unwrap();
            assert!([1, 3].contains(&operator));
        }
        // The deposit follows the operator.
        assert_eq!(pick_next(&deposits, &table, &[0, 1, 2], 2, 0), Some((3, 2)));
    }

    #[test]
    fn operators_take_turns_once_all_have_tried() {
        let table = create_two_covenant_table();
        let all = [0, 1, 2, 3];
        let deposits = create_deposits(&[(1, 0), (2, 1)]);
        let next = |last| pick_next(&deposits, &table, &all, last, 0).unwrap();
        assert_eq!([0, 1, 2, 3].map(next), [(1, 1), (2, 1), (3, 2), (0, 1)]);

        // Operator 3 has no open stake here, so its turn is skipped.
        let deposits = create_deposits(&[(1, 0)]);
        assert_eq!(pick_next(&deposits, &table, &all, 2, 0), Some((0, 1)));
        assert_eq!(pick_next(&create_deposits(&[]), &table, &all, 2, 0), None);
    }

    #[test]
    fn only_operator_left_keeps_the_withdrawal() {
        let mut table = create_two_covenant_table();
        table.unstake_operator(0, 0);
        table.unstake_operator(0, 1);
        let deposits = create_deposits(&[(1, 0)]);
        assert_eq!(pick_next(&deposits, &table, &[2], 2, 0), Some((2, 1)));
    }

    /// Pins the random picks, which are consensus. The kinds of pick must not share a stream.
    #[test]
    fn pick_vectors() {
        let picks = |key: fn(u32) -> PickKey| -> Vec<_> {
            (0..8)
                .map(|n| pick_index(seed(), key(n), 100).unwrap())
                .collect()
        };
        assert_eq!(picks(PickKey::Deposit), [20, 37, 21, 91, 26, 25, 5, 35]);
        assert_eq!(
            picks(PickKey::NewWithdrawal),
            [47, 58, 27, 66, 75, 56, 62, 25]
        );
        assert_eq!(
            picks(PickKey::ExpiredWithdrawal),
            [54, 54, 58, 57, 74, 29, 34, 59]
        );
        assert_eq!(pick_index(seed(), PickKey::Deposit(0), 0), None);
    }
}
