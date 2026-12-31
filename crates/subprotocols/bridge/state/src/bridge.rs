use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use strata_asm_bridge_types::{
    BridgeInitConfig, OperatorBitmap, OperatorIdx, SafeHarbor, SafeHarborAddress, WithdrawalIntent,
};
use strata_asm_common::logging::warn;
use strata_asm_proto_bridge_txs::{deposit::DepositInfo, errors::Mismatch};
use strata_btc_types::BitcoinAmount;
use strata_identifiers::L1BlockCommitment;

use crate::{
    assignment::{AssignmentEntry, AssignmentTable},
    covenant::CovenantIdx,
    deposit::{DepositEntry, UnassignedDepositTable},
    errors::{DepositValidationError, WithdrawalAssignmentError},
    operator::{OperatorTable, OperatorTableV1, OperatorTableV2},
    selection::{AssignmentPolicy, OpenStakes, PickKey},
};

/// [`BridgeState`] of bridge section version 0.
pub type BridgeStateV1 = BridgeState<OperatorTableV1>;

/// [`BridgeState`] of bridge section version 1.
pub type BridgeStateV2 = BridgeState<OperatorTableV2>;

/// Persistent state of the bridge subprotocol, parameterized by the layout of its operator table.
///
/// Use an alias such as [`BridgeStateV1`] rather than naming `T` at a call site.
#[derive(Debug, Clone, Serialize, Deserialize, Encode, Decode)]
pub struct BridgeState<T: OperatorTable> {
    /// Every operator ever registered, active or not.
    operators: T,

    /// Deposits not yet assigned to a withdrawal.
    unassigned_deposits: UnassignedDepositTable,

    /// Withdrawals assigned to an operator and not yet fulfilled.
    assignments: AssignmentTable,

    /// Amount each deposit must lock in the N/N multisig.
    denomination: BitcoinAmount,

    /// Amount the operator keeps for processing a withdrawal.
    operator_fee: BitcoinAmount,

    /// Number of blocks after the Deposit Request Transaction before the depositor can reclaim
    /// the funds, if operators have not processed the deposit.
    recovery_delay: u16,

    safe_harbor: SafeHarbor,
}

impl<T: OperatorTable> BridgeState<T> {
    /// Creates the initial bridge state from `config`, with no deposits or assignments.
    ///
    /// # Panics
    ///
    /// Panics if `config` has no operators.
    pub fn new(config: &BridgeInitConfig) -> Self {
        let operators = T::from_operator_list(&config.operators);
        Self {
            operators,
            unassigned_deposits: UnassignedDepositTable::new_empty(),
            assignments: AssignmentTable::new(config.assignment_duration),
            denomination: config.denomination,
            operator_fee: config.operator_fee,
            recovery_delay: config.recovery_delay,
            safe_harbor: SafeHarbor::new(SafeHarborAddress::from(&config.safe_harbor_address)),
        }
    }

    /// Returns a reference to the operator table.
    pub fn operators(&self) -> &T {
        &self.operators
    }

    /// Returns every deposit the bridge holds, assigned to a withdrawal or not, in index order.
    pub fn deposits(&self) -> Vec<&DepositEntry> {
        let assigned = self.assignments.assignments().iter();
        let mut deposits: Vec<_> = self
            .unassigned_deposits
            .deposits()
            .chain(assigned.map(AssignmentEntry::deposit))
            .collect();
        deposits.sort_unstable();
        deposits
    }

    /// Returns a reference to the unassigned deposit table.
    pub fn unassigned_deposits(&self) -> &UnassignedDepositTable {
        &self.unassigned_deposits
    }

    /// Returns a reference to the assignments table.
    pub fn assignments(&self) -> &AssignmentTable {
        &self.assignments
    }

    /// Returns the deposit denomination.
    pub fn denomination(&self) -> &BitcoinAmount {
        &self.denomination
    }

    /// Returns the recovery delay to reclaim funds.
    pub fn recovery_delay(&self) -> u16 {
        self.recovery_delay
    }

    /// Returns a reference to the safe harbor.
    pub fn safe_harbor(&self) -> &SafeHarbor {
        &self.safe_harbor
    }

    /// Activates the safe harbor.
    pub fn activate_safe_harbor(&mut self) {
        self.safe_harbor.set_activated(true);
    }

    /// Updates the safe harbor address. Returns `false` if the safe harbor
    /// is already activated and the update was rejected.
    pub fn update_safe_harbor_address(&mut self, new_address: SafeHarborAddress) -> bool {
        if self.safe_harbor.is_activated() {
            warn!(
                ?new_address,
                "Safe harbor address update rejected: already activated"
            );
            return false;
        }
        self.safe_harbor.update_address(new_address)
    }

    /// Records a deposit held by the current N/N operator set.
    ///
    /// This only checks that the deposit index is free. The caller must already have validated the
    /// amount and the locking scripts.
    ///
    /// # Errors
    ///
    /// Returns an error if the index is already used by an unassigned deposit or a live withdrawal
    /// assignment.
    pub fn add_deposit(&mut self, info: &DepositInfo) -> Result<(), DepositValidationError> {
        let deposit_idx = info.header_aux().deposit_idx();

        // Assigning a withdrawal moves its deposit out of the unassigned deposit table, so the
        // table's own uniqueness check cannot see an assigned index. Admitting one would
        // make it the oldest unassigned deposit, and the next dispatch would hit
        // `AssignmentTable::insert`'s duplicate-index panic, halting the state transition.
        // Keeping the two tables disjoint here keeps that panic unreachable whoever signed
        // the deposit.
        if self.assignments.get(deposit_idx).is_some() {
            return Err(DepositValidationError::DepositIdxAssigned(deposit_idx));
        }

        let covenant_idx = self.operators.current_covenant_idx();
        let entry = DepositEntry::new(deposit_idx, covenant_idx, info.amt());
        self.unassigned_deposits.insert(entry)?;

        Ok(())
    }

    /// Creates an [`AssignmentEntry`] assigning an operator to fulfill a withdrawal intent.
    ///
    /// The table layout's [`AssignmentPolicy`] decides which operator and deposit are picked. The
    /// deposit's amount must match the withdrawal exactly.
    ///
    /// This does not change the state, so the caller can log the assignment before passing it to
    /// [`insert_withdrawal_assignment`](Self::insert_withdrawal_assignment).
    ///
    /// # Errors
    ///
    /// Returns [`WithdrawalAssignmentError`] if there are no unassigned deposits, the deposit
    /// and withdrawal amounts mismatch, or no operator is eligible.
    pub fn create_withdrawal_assignment(
        &self,
        withdrawal_intent: &WithdrawalIntent,
        l1_block: &L1BlockCommitment,
    ) -> Result<AssignmentEntry, WithdrawalAssignmentError> {
        match T::ASSIGNMENT_POLICY {
            AssignmentPolicy::DepositFirst => {
                self.assign_deposit_first(withdrawal_intent, l1_block)
            }
            AssignmentPolicy::OperatorFirst => {
                self.assign_operator_first(withdrawal_intent, l1_block)
            }
        }
    }

    /// Creates an assignment under [`AssignmentPolicy::OperatorFirst`].
    fn assign_operator_first(
        &self,
        withdrawal_intent: &WithdrawalIntent,
        l1_block: &L1BlockCommitment,
    ) -> Result<AssignmentEntry, WithdrawalAssignmentError> {
        if self.unassigned_deposits.is_empty() {
            return Err(WithdrawalAssignmentError::NoUnassignedDeposits);
        }
        let (assignee, deposit) = OpenStakes::new(&self.unassigned_deposits, &self.operators)
            .pick(
                withdrawal_intent.selected_operator(),
                *l1_block.blkid(),
                PickKey::NewWithdrawal(self.unassigned_deposits.len()),
            )
            .ok_or(WithdrawalAssignmentError::NoServableDeposits)?;
        check_amount(deposit, withdrawal_intent.amt())?;

        Ok(AssignmentEntry::with_assignee(
            deposit.clone(),
            withdrawal_intent.to_output(),
            self.operator_fee,
            self.assignments.calculate_deadline(l1_block.height()),
            OperatorBitmap::new_with_size(self.operators.len() as usize, false),
            assignee,
        ))
    }

    /// Creates an assignment under [`AssignmentPolicy::DepositFirst`].
    fn assign_deposit_first(
        &self,
        withdrawal_intent: &WithdrawalIntent,
        l1_block: &L1BlockCommitment,
    ) -> Result<AssignmentEntry, WithdrawalAssignmentError> {
        let deposit = self
            .unassigned_deposits
            .oldest()
            .ok_or(WithdrawalAssignmentError::NoUnassignedDeposits)?;

        check_amount(deposit, withdrawal_intent.amt())?;

        let covenant_idx = deposit.covenant_idx();
        let covenant_operators = self
            .operators
            .covenant(covenant_idx)
            .expect("deposit references a known covenant")
            .operators();
        let assignable_operators = self
            .operators
            .assignable_operators(covenant_idx)
            .expect("deposit references a known covenant");

        self.assignments.build_assignment(
            deposit.clone(),
            withdrawal_intent.clone(),
            self.operator_fee,
            covenant_operators,
            assignable_operators,
            l1_block,
        )
    }

    /// Inserts a previously [created](Self::create_withdrawal_assignment) assignment into the
    /// table, removing the deposit that backs it.
    ///
    /// # Panics
    ///
    /// Panics if the deposit referenced by the assignment is not in the unassigned deposit table.
    pub fn insert_withdrawal_assignment(&mut self, assignment: AssignmentEntry) {
        self.unassigned_deposits
            .remove(assignment.deposit_idx())
            .expect("assignment consumes a deposit present in the table");
        self.assignments.insert(assignment);
    }

    /// Reassigns every assignment expired as of `current_block` and returns the reassigned entries.
    ///
    /// The table layout's [`AssignmentPolicy`] decides whether a withdrawal keeps its deposit.
    ///
    /// # Errors
    ///
    /// Stops at the first expired assignment that cannot be reassigned. Entries reassigned before
    /// the failure are not rolled back.
    pub fn reassign_expired_assignments(
        &mut self,
        current_block: &L1BlockCommitment,
    ) -> Result<Vec<&AssignmentEntry>, WithdrawalAssignmentError> {
        match T::ASSIGNMENT_POLICY {
            AssignmentPolicy::DepositFirst => self
                .assignments
                .reassign_expired_assignments(&self.operators, current_block),
            AssignmentPolicy::OperatorFirst => self.reassign_operator_first(current_block),
        }
    }

    /// Reassigns expired assignments under [`AssignmentPolicy::OperatorFirst`], in the order of
    /// their old deposits.
    ///
    /// Each one returns its deposit before the next operator is picked, so it can get the same
    /// deposit again. Otherwise the deposit stays unassigned.
    fn reassign_operator_first(
        &mut self,
        current_block: &L1BlockCommitment,
    ) -> Result<Vec<&AssignmentEntry>, WithdrawalAssignmentError> {
        // Deposits are only returned once their own turn comes, so no index in this list can be
        // taken by an earlier withdrawal.
        let expired: Vec<u32> = self
            .assignments
            .assignments()
            .iter()
            .filter(|entry| entry.fulfillment_deadline() <= current_block.height())
            .map(AssignmentEntry::deposit_idx)
            .collect();

        let mut new_deposits = Vec::with_capacity(expired.len());
        for old_idx in expired {
            let old = self
                .assignments
                .remove(old_idx)
                .expect("index comes from the table");
            self.unassigned_deposits
                .insert(old.deposit().clone())
                .expect("an assigned deposit is not in the unassigned deposit table");

            let new = self.next_assignment(&old, current_block)?;
            new_deposits.push(new.deposit_idx());
            self.insert_withdrawal_assignment(new);
        }

        Ok(new_deposits
            .into_iter()
            .map(|idx| self.assignments.get(idx).expect("just reassigned"))
            .collect())
    }

    /// Creates the assignment that follows the expired `old` one, whose deposit is unassigned
    /// again.
    fn next_assignment(
        &self,
        old: &AssignmentEntry,
        current_block: &L1BlockCommitment,
    ) -> Result<AssignmentEntry, WithdrawalAssignmentError> {
        // Operators may have joined since the last assignment, so rebuild the bitmap at the
        // current size.
        let mut tried = OperatorBitmap::new_with_size(self.operators.len() as usize, false);
        let previous = old.previous_assignees().active_indices();
        for idx in previous.chain([old.current_assignee()]) {
            tried.try_set(idx, true)?;
        }

        let (assignee, deposit) = OpenStakes::new(&self.unassigned_deposits, &self.operators)
            .pick_next(
                &tried,
                old.current_assignee(),
                *current_block.blkid(),
                PickKey::ExpiredWithdrawal(old.deposit_idx()),
            )
            .ok_or(WithdrawalAssignmentError::NoServableDeposits)?;
        check_amount(deposit, old.withdrawal_output().amt())?;

        Ok(AssignmentEntry::with_assignee(
            deposit.clone(),
            old.withdrawal_output().clone(),
            old.operator_fee(),
            self.assignments.calculate_deadline(current_block.height()),
            tried,
            assignee,
        ))
    }

    /// Removes and returns the assignment for `deposit_idx`, or `None` if there is none.
    pub fn remove_assignment(&mut self, deposit_idx: u32) -> Option<AssignmentEntry> {
        self.assignments.remove(deposit_idx)
    }

    /// Adds and removes operators, forming a new covenant if the active set changed.
    ///
    /// See [`OperatorTable::apply_membership_changes`] for the rules and panics.
    pub fn apply_operator_set_update(
        &mut self,
        add_members: &[strata_crypto::EvenPublicKey],
        remove_members: &[OperatorIdx],
    ) {
        self.operators
            .apply_membership_changes(add_members, remove_members);
    }

    /// Removes a slashed operator.
    ///
    /// See [`OperatorTable::slash_operator`] for the rules and panics.
    pub fn slash_operator(&mut self, operator_idx: OperatorIdx) {
        self.operators.slash_operator(operator_idx);
    }

    /// Applies an operator's unstake from the covenant at `covenant_idx`.
    ///
    /// See [`OperatorTable::unstake_operator`] for the rules and panics.
    pub fn unstake_operator(&mut self, covenant_idx: CovenantIdx, operator_idx: OperatorIdx) {
        self.operators.unstake_operator(covenant_idx, operator_idx);
    }
}

/// Checks that `deposit` backs a withdrawal of exactly `amt`.
fn check_amount(
    deposit: &DepositEntry,
    amt: BitcoinAmount,
) -> Result<(), WithdrawalAssignmentError> {
    if deposit.amt() != amt {
        return Err(WithdrawalAssignmentError::DepositWithdrawalAmountMismatch(
            Mismatch {
                expected: deposit.amt().to_sat(),
                got: amt.to_sat(),
            },
        ));
    }
    Ok(())
}

/// Migrates the operator table and carries everything else over unchanged.
impl From<BridgeStateV1> for BridgeStateV2 {
    fn from(state: BridgeStateV1) -> Self {
        let BridgeState {
            operators,
            unassigned_deposits,
            assignments,
            denomination,
            operator_fee,
            recovery_delay,
            safe_harbor,
        } = state;
        Self {
            operators: operators.into(),
            unassigned_deposits,
            assignments,
            denomination,
            operator_fee,
            recovery_delay,
            safe_harbor,
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::secp256k1::{SECP256K1, SecretKey};
    use serde_json::{from_str, from_value, json, to_string};
    use ssz::{Decode, Encode};
    use strata_asm_bridge_types::{OperatorSelection, WithdrawalIntent};
    use strata_asm_proto_bridge_txs::test_utils::create_test_operators;
    use strata_crypto::EvenPublicKey;
    use strata_identifiers::L1BlockCommitment;
    use strata_test_utils_arb::ArbitraryGenerator;

    use super::*;
    use crate::test_utils::{add_deposits, add_deposits_and_assignments, create_test_state};

    /// The state must survive JSON without any change to its consensus encoding.
    #[test]
    fn test_state_json_roundtrip_keeps_ssz_bytes() {
        let (mut state, _privkeys) = create_test_state();
        add_deposits_and_assignments(&mut state, 3);
        state.operators.apply_membership_changes(&[], &[0]);
        add_deposits(&mut state, 2);

        let decoded: BridgeStateV1 = from_str(&to_string(&state).unwrap()).unwrap();
        assert_eq!(decoded.as_ssz_bytes(), state.as_ssz_bytes());
    }

    /// Pins the consensus encoding of the bridge section.
    #[test]
    fn test_state_ssz_layout() {
        let operators = [1u8, 2, 3]
            .map(|byte| {
                let sk = SecretKey::from_slice(&[byte; 32]).unwrap();
                EvenPublicKey::from(sk.public_key(SECP256K1))
            })
            .to_vec();
        let config = BridgeInitConfig {
            operators,
            denomination: BitcoinAmount::try_from(1_000_000).unwrap(),
            assignment_duration: 144,
            operator_fee: BitcoinAmount::try_from(100_000).unwrap(),
            recovery_delay: 1008,
            safe_harbor_address: from_value(json!(
                "bcrt1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqc8gma6"
            ))
            .unwrap(),
        };
        let mut state = BridgeStateV1::new(&config);
        state.apply_operator_set_update(&[], &[1]);
        let deposit = DepositEntry::new(
            7,
            state.operators.current_covenant_idx(),
            config.denomination,
        );
        state.unassigned_deposits.insert(deposit).unwrap();

        let expected = concat!(
            // Offsets of the operators, deposits, and assignments.
            "220000002c01000040010000",
            // Denomination, operator fee, recovery delay, then the offset of the safe harbor.
            "40420f0000000000",
            "a086010000000000",
            "f003",
            "46010000",
            // Operator table: next index, offset, aggregated key, offset.
            "03000000",
            "2c000000",
            "a4b847409384f1e26d761fb12cea544407f016d27329bd95b748f2c9e9aa8eba",
            "98000000",
            // Operators.
            "00000000",
            "1b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f",
            "01000000",
            "4d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766",
            "02000000",
            "531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe337",
            // Covenant history.
            "04000000",
            "080000003b000000",
            "080000002a000000",
            "5120c2b426d796f74a27104fcaaf8e56e73733d3b0a5a00e599ad771083780d11dc1",
            "030000000800000007",
            "080000002a000000",
            "5120590820c9e669a3366582c39d4e77da7123479f48ac0bd6e41bfaf2a47aeffdc3",
            "030000000800000005",
            // Deposits: offset, then index, covenant index, and amount.
            "04000000",
            "07000000",
            "01000000",
            "40420f0000000000",
            // Assignments: offset of the empty list, assignment duration.
            "060000009000",
            // Safe harbor.
            "0500000000",
            "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        );
        let bytes = state.as_ssz_bytes();
        assert_eq!(hex::encode(&bytes), expected);
        let decoded = BridgeStateV1::from_ssz_bytes(&bytes).unwrap();
        assert_eq!(decoded.as_ssz_bytes(), bytes);
    }

    /// Each withdrawal consumes one deposit, until none are left.
    #[test]
    fn test_create_withdrawal_assignment_success() {
        let (mut state, _privkeys) = create_test_state();
        let mut arb = ArbitraryGenerator::new();

        let count = 4;
        add_deposits(&mut state, count);

        for i in 0..count {
            let unassigned_deposit_count = state.unassigned_deposits.len();
            let assigned_deposit_count = state.assignments.len();
            assert_eq!(unassigned_deposit_count as usize, count - i);
            assert_eq!(assigned_deposit_count as usize, i);

            let l1blk: L1BlockCommitment = arb.generate();
            let mut intent: WithdrawalIntent = arb.generate();
            intent.amt = state.denomination;
            let assignment = state
                .create_withdrawal_assignment(&intent, &l1blk)
                .expect("creating an assignment for a matching deposit should succeed");
            state.insert_withdrawal_assignment(assignment);

            let unassigned_deposit_count = state.unassigned_deposits.len();
            let assigned_deposit_count = state.assignments.len();
            assert_eq!(unassigned_deposit_count as usize, count - i - 1);
            assert_eq!(assigned_deposit_count as usize, i + 1);
        }

        let l1blk: L1BlockCommitment = arb.generate();
        let intent: WithdrawalIntent = arb.generate();
        let res = state.create_withdrawal_assignment(&intent, &l1blk);
        assert!(res.is_err());
    }

    /// Assigning a withdrawal must not drop its deposit from the full list.
    #[test]
    fn test_deposits_include_assigned_ones() {
        let (mut state, _privkeys) = create_test_state();
        let mut expected: Vec<_> = add_deposits(&mut state, 4)
            .iter()
            .map(|info| info.header_aux().deposit_idx())
            .collect();
        expected.sort_unstable();

        let mut arb = ArbitraryGenerator::new();
        for _ in 0..2 {
            let mut intent: WithdrawalIntent = arb.generate();
            intent.amt = state.denomination;
            let assignment = state
                .create_withdrawal_assignment(&intent, &arb.generate())
                .unwrap();
            state.insert_withdrawal_assignment(assignment);
        }
        // An index below the assigned ones, so the two tables interleave.
        let first = expected[0].checked_sub(1).expect("random index is not 0");
        let entry = DepositEntry::new(first, 0, state.denomination);
        state.unassigned_deposits.insert(entry).unwrap();
        expected.insert(0, first);

        let indices: Vec<_> = state.deposits().iter().map(|entry| entry.idx()).collect();
        assert_eq!(indices, expected);
        assert_eq!(state.unassigned_deposits.len(), 3);
    }

    /// A deposit naming an index that backs a live assignment is rejected without touching state.
    ///
    /// Assignment moves the deposit out of the unassigned deposit table, so only this check stops a
    /// second deposit at the index. Without it the next dispatch would pick the new deposit and
    /// panic in `AssignmentTable::insert` on the duplicate index.
    #[test]
    fn test_add_deposit_rejects_assigned_idx() {
        let (mut state, _privkeys) = create_test_state();
        let mut arb = ArbitraryGenerator::new();

        let deposit = add_deposits(&mut state, 1)[0].clone();
        let deposit_idx = deposit.header_aux().deposit_idx();
        let mut intent: WithdrawalIntent = arb.generate();
        intent.amt = state.denomination;
        let l1blk: L1BlockCommitment = arb.generate();
        let assignment = state
            .create_withdrawal_assignment(&intent, &l1blk)
            .expect("creating an assignment for a matching deposit should succeed");
        state.insert_withdrawal_assignment(assignment);
        assert_eq!(state.unassigned_deposits.len(), 0);

        let err = state.add_deposit(&deposit).unwrap_err();
        assert!(
            matches!(err, DepositValidationError::DepositIdxAssigned(idx) if idx == deposit_idx),
            "expected DepositIdxAssigned({deposit_idx}), got {err:?}",
        );
        assert_eq!(state.unassigned_deposits.len(), 0);
        assert_eq!(state.assignments.len(), 1);
    }

    /// Once the assignment for an index is fulfilled and removed, the index is free again.
    ///
    /// Only live assignments block an index. Fulfilled ones leave no trace in state, and both
    /// tables stay disjoint either way, so reuse cannot reach the duplicate-assignment panic.
    #[test]
    fn test_add_deposit_allows_idx_after_assignment_removed() {
        let (mut state, _privkeys) = create_test_state();
        let mut arb = ArbitraryGenerator::new();

        let deposit = add_deposits(&mut state, 1)[0].clone();
        let deposit_idx = deposit.header_aux().deposit_idx();
        let mut intent: WithdrawalIntent = arb.generate();
        intent.amt = state.denomination;
        let l1blk: L1BlockCommitment = arb.generate();
        let assignment = state
            .create_withdrawal_assignment(&intent, &l1blk)
            .expect("creating an assignment for a matching deposit should succeed");
        state.insert_withdrawal_assignment(assignment);
        state
            .remove_assignment(deposit_idx)
            .expect("assignment was just inserted");

        state
            .add_deposit(&deposit)
            .expect("an index with no live deposit or assignment is free");
        assert!(state.unassigned_deposits.get(deposit_idx).is_some());
    }

    /// Assigns the oldest deposit to a withdrawal that asks for `operator`, and returns the
    /// assignee.
    fn assign_preferring(
        state: &BridgeState<impl OperatorTable>,
        operator: OperatorIdx,
    ) -> OperatorIdx {
        let mut arb = ArbitraryGenerator::new();
        let mut intent: WithdrawalIntent = arb.generate();
        intent.amt = state.denomination;
        intent.selected_operator = OperatorSelection::specific(operator);
        state
            .create_withdrawal_assignment(&intent, &arb.generate())
            .unwrap()
            .current_assignee()
    }

    /// An operator the admin removed is still assigned the deposits of its old covenant, until it
    /// unstakes from that covenant. Under V1 the removal alone ends its assignments.
    #[test]
    fn test_removed_operator_serves_old_covenant_until_unstake() {
        let (mut v1, _privkeys) = create_test_state();
        add_deposits(&mut v1, 1);
        let mut v2 = BridgeStateV2::from(v1.clone());

        v1.apply_operator_set_update(&[], &[0]);
        assert_ne!(assign_preferring(&v1, 0), 0);

        v2.apply_operator_set_update(&[], &[0]);
        assert_eq!(assign_preferring(&v2, 0), 0);
        v2.unstake_operator(0, 0);
        assert_ne!(assign_preferring(&v2, 0), 0);
    }

    /// Reassignment also follows the deposit's covenant, not the current one.
    #[test]
    fn test_reassignment_follows_stake_in_deposit_covenant() {
        let (v1, _privkeys) = create_test_state();
        let mut state = BridgeStateV2::from(v1);
        add_deposits_and_assignments(&mut state, 1);
        let old_covenant = state.operators.current_covenant_idx();
        let last = state.operators.len() - 1;

        // Everyone but the last operator unstakes from the deposit's covenant, and the last one is
        // removed from the current set.
        let (_, new_operators) = create_test_operators(1);
        state.apply_operator_set_update(&new_operators, &[last]);
        for idx in 0..last {
            state.unstake_operator(old_covenant, idx);
        }

        let deadline = state.assignments.assignments()[0].fulfillment_deadline();
        let block = L1BlockCommitment::new(deadline, ArbitraryGenerator::new().generate());
        let reassigned = state.reassign_expired_assignments(&block).unwrap();
        assert_eq!(reassigned[0].current_assignee(), last);
    }

    /// Returns a state with two assigned withdrawals from covenant 0, and `spare` unassigned
    /// deposits in covenant 1. Every signer of covenant 0 has unstaked from it.
    fn create_unservable_assignments(spare: usize) -> BridgeStateV2 {
        let (v1, _privkeys) = create_test_state();
        let mut state = BridgeStateV2::from(v1);
        add_deposits_and_assignments(&mut state, 2);
        let signers = state.operators.len();

        let (_, new_operators) = create_test_operators(1);
        state.apply_operator_set_update(&new_operators, &[]);
        for idx in 0..signers {
            state.unstake_operator(0, idx);
        }
        add_deposits(&mut state, spare);
        state
    }

    fn expiry_block(state: &BridgeState<impl OperatorTable>) -> L1BlockCommitment {
        let deadlines = state.assignments.assignments().iter();
        let last = deadlines.map(|entry| entry.fulfillment_deadline()).max();
        L1BlockCommitment::new(last.unwrap(), ArbitraryGenerator::new().generate())
    }

    #[test]
    fn test_unservable_withdrawals_move_to_new_deposits() {
        let mut state = create_unservable_assignments(3);
        let all: Vec<_> = state.deposits().into_iter().cloned().collect();
        let old = state.assignments.assignments().to_vec();
        let block = expiry_block(&state);

        let reassigned: Vec<_> = state
            .reassign_expired_assignments(&block)
            .unwrap()
            .into_iter()
            .cloned()
            .collect();

        assert_eq!(reassigned.len(), 2);
        for (old, new) in old.iter().zip(&reassigned) {
            assert_eq!(new.covenant_idx(), 1);
            assert_eq!(new.withdrawal_output(), old.withdrawal_output());
            assert_eq!(new.operator_fee(), old.operator_fee());
            assert_eq!(new.fulfillment_deadline(), block.height() + 144);
            let assignable = state.operators.assignable_operators(1).unwrap();
            assert!(assignable.is_active(new.current_assignee()));

            // The old deposit is unassigned again, and nothing is left at its index.
            assert!(state.assignments.get(old.deposit_idx()).is_none());
            let returned = state.unassigned_deposits.get(old.deposit_idx());
            assert_eq!(returned, Some(old.deposit()));
        }
        // No deposit is lost or duplicated.
        assert!(state.deposits().into_iter().eq(&all));
        assert_eq!(state.assignments.len(), 2);

        // A returned deposit is not assigned again: only one is left that someone can serve.
        let mut arb = ArbitraryGenerator::new();
        let mut intent: WithdrawalIntent = arb.generate();
        intent.amt = state.denomination;
        let last = state
            .create_withdrawal_assignment(&intent, &arb.generate())
            .unwrap();
        assert_eq!(last.covenant_idx(), 1);
        state.insert_withdrawal_assignment(last);
        assert!(matches!(
            state.create_withdrawal_assignment(&intent, &arb.generate()),
            Err(WithdrawalAssignmentError::NoServableDeposits)
        ));
    }

    /// Every operator gets a turn before anyone gets a second one, and then the turns repeat in
    /// the same order. An operator that joins later goes first.
    #[test]
    fn test_expired_withdrawal_goes_around_all_operators() {
        let (v1, _privkeys) = create_test_state();
        let mut state = BridgeStateV2::from(v1);
        add_deposits_and_assignments(&mut state, 1);
        let count = state.operators.len();

        let expire = |state: &mut BridgeStateV2| {
            let block = expiry_block(state);
            let reassigned = state.reassign_expired_assignments(&block).unwrap();
            assert_eq!(reassigned.len(), 1);
            reassigned[0].current_assignee()
        };
        let mut first_round = vec![state.assignments.assignments()[0].current_assignee()];
        first_round.extend((1..count).map(|_| expire(&mut state)));
        let mut sorted = first_round.clone();
        sorted.sort_unstable();
        assert!(sorted.into_iter().eq(0..count));

        let mut last = *first_round.last().unwrap();
        for _ in 0..2 * count {
            let next = expire(&mut state);
            assert_eq!(next, (last + 1) % count);
            last = next;
        }

        // The new operator can only serve the new deposit, so the withdrawal moves to it.
        let (_, new_operators) = create_test_operators(1);
        state.apply_operator_set_update(&new_operators, &[]);
        add_deposits(&mut state, 1);
        assert_eq!(expire(&mut state), count);
        assert_eq!(state.assignments.assignments()[0].covenant_idx(), 1);
        assert_eq!(state.unassigned_deposits.len(), 1);
    }

    /// An operator that leaves loses its turn, and the others keep their order. This also holds
    /// when it is the one that just let the withdrawal expire.
    #[test]
    fn test_expired_withdrawal_skips_operators_that_left() {
        let (_, operators) = create_test_operators(5);
        let (v1, _privkeys) = create_test_state();
        let mut state = BridgeStateV2::from(v1);
        state.operators = OperatorTableV2::from_operator_list(&operators);
        add_deposits_and_assignments(&mut state, 1);

        let expire = |state: &mut BridgeStateV2| {
            let block = expiry_block(state);
            state.reassign_expired_assignments(&block).unwrap()[0].current_assignee()
        };
        let mut current = state.assignments.assignments()[0].current_assignee();
        for _ in 1..5 {
            current = expire(&mut state);
        }

        // All five have tried. The current one is slashed, and so is the one two places after it.
        state.slash_operator(current);
        state.slash_operator((current + 2) % 5);
        let turns = [(); 4].map(|()| expire(&mut state));
        assert_eq!(turns, [1, 3, 4, 1].map(|step| (current + step) % 5));
    }

    #[test]
    fn test_unservable_withdrawal_stays_until_it_expires() {
        let mut state = create_unservable_assignments(2);
        let before = state.assignments.clone();
        let deadlines = before.assignments().iter();
        let first = deadlines.map(|e| e.fulfillment_deadline()).min().unwrap();
        let block = L1BlockCommitment::new(first - 1, ArbitraryGenerator::new().generate());

        assert!(
            state
                .reassign_expired_assignments(&block)
                .unwrap()
                .is_empty()
        );
        assert_eq!(state.assignments, before);
    }

    #[test]
    fn test_reassignment_fails_when_no_deposit_can_be_served() {
        // Two withdrawals have to move, but only one other deposit is unassigned.
        let mut state = create_unservable_assignments(1);
        let block = expiry_block(&state);
        assert!(matches!(
            state.reassign_expired_assignments(&block),
            Err(WithdrawalAssignmentError::NoServableDeposits)
        ));
    }

    #[test]
    fn test_migration_only_changes_operator_table() {
        let (mut v1, _privkeys) = create_test_state();
        add_deposits_and_assignments(&mut v1, 2);
        add_deposits(&mut v1, 2);
        v1.activate_safe_harbor();

        let v2 = BridgeStateV2::from(v1.clone());

        assert_eq!(v2.operators, OperatorTableV2::from(v1.operators));
        assert_eq!(v2.unassigned_deposits, v1.unassigned_deposits);
        assert_eq!(v2.assignments, v1.assignments);
        assert_eq!(v2.denomination, v1.denomination);
        assert_eq!(v2.operator_fee, v1.operator_fee);
        assert_eq!(v2.recovery_delay, v1.recovery_delay);
        assert_eq!(v2.safe_harbor, v1.safe_harbor);
    }

    /// Creation fails when the deposit and withdrawal amounts differ.
    #[test]
    fn test_create_withdrawal_assignment_failure() {
        let (mut state, _privkeys) = create_test_state();
        let mut arb = ArbitraryGenerator::new();

        let count = 1;
        let deposit = add_deposits(&mut state, count)[0].clone();

        let l1blk: L1BlockCommitment = arb.generate();
        let intent: WithdrawalIntent = arb.generate();
        let err = state
            .create_withdrawal_assignment(&intent, &l1blk)
            .unwrap_err();
        assert!(matches!(
            err,
            WithdrawalAssignmentError::DepositWithdrawalAmountMismatch(..)
        ));
        if let WithdrawalAssignmentError::DepositWithdrawalAmountMismatch(mismatch) = err {
            assert_eq!(mismatch.got, intent.amt.to_sat());
            assert_eq!(mismatch.expected, deposit.amt().to_sat());
        }

        // A failed creation must not mutate state: the deposit stays in the table.
        assert_eq!(state.unassigned_deposits.len(), 1);
    }
}
