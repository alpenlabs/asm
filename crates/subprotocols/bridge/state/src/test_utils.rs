//! Test utilities for constructing and populating bridge state.

use rand::Rng;
use strata_asm_bridge_types::{BridgeInitConfig, WithdrawalIntent};
use strata_asm_proto_bridge_txs::{deposit::DepositInfo, test_utils::create_test_operators};
use strata_btc_types::BitcoinAmount;
use strata_crypto::EvenSecretKey;
use strata_identifiers::L1BlockCommitment;
use strata_test_utils_arb::ArbitraryGenerator;

use crate::{
    bridge::{BridgeState, BridgeStateV1},
    operator::OperatorTable,
};

/// Creates a bridge state with 2 to 5 random operators, and returns it with their private keys.
pub fn create_test_state() -> (BridgeStateV1, Vec<EvenSecretKey>) {
    let mut rng = rand::thread_rng();
    let num_operators = rng.gen_range(2..=5);
    let (privkeys, operators) = create_test_operators(num_operators);
    let denomination = BitcoinAmount::try_from(1_000_000)
        .expect("test amount must be within the Bitcoin money supply");
    let config = BridgeInitConfig {
        denomination,
        operators,
        assignment_duration: 144, // ~24 hours
        operator_fee: BitcoinAmount::try_from(100_000)
            .expect("test amount must be within the Bitcoin money supply"),
        recovery_delay: 1008,
        safe_harbor_address: ArbitraryGenerator::new().generate(),
    };
    let bridge_state = BridgeStateV1::new(&config);
    (bridge_state, privkeys)
}

/// Adds `count` random deposits of the bridge denomination and returns them.
pub fn add_deposits(state: &mut BridgeState<impl OperatorTable>, count: usize) -> Vec<DepositInfo> {
    let mut arb = ArbitraryGenerator::new();
    let mut infos = Vec::new();
    for _ in 0..count {
        let mut info: DepositInfo = arb.generate();
        info.set_amt(*state.denomination());
        state.add_deposit(&info).unwrap();
        infos.push(info);
    }
    infos
}

/// Adds `count` deposits and assigns a random withdrawal to each.
pub fn add_deposits_and_assignments(state: &mut BridgeState<impl OperatorTable>, count: usize) {
    add_deposits(state, count);
    let mut arb = ArbitraryGenerator::new();
    for _ in 0..count {
        let l1blk: L1BlockCommitment = arb.generate();
        let mut intent: WithdrawalIntent = arb.generate();
        intent.amt = *state.denomination();
        let assignment = state.create_withdrawal_assignment(&intent, &l1blk).unwrap();
        state.insert_withdrawal_assignment(assignment);
    }
}
