//! Genesis anchor state construction from [`AsmGenesisParams`].

use strata_asm_checkpoint_types::check_genesis_tip_height;
use strata_asm_common::{
    AnchorState, AsmError, AsmHistoryAccumulatorState, AsmSpec, ChainViewState,
    HeaderVerificationState, SectionState, SectionStateExt, Subprotocol,
};
use strata_asm_params::{AsmGenesisParams, SubprotocolGenesis};
use strata_asm_proto_admin::AdministrationSubprotocol;
use strata_asm_proto_bridge::BridgeSubprotoV1;
use strata_asm_proto_checkpoint::CheckpointSubprotocol;

use crate::StrataAsmSpec;

/// Builds the genesis [`AnchorState`] from the given [`AsmGenesisParams`].
///
/// Builds every subprotocol's state from its config in `params`, or decodes the state `params`
/// gives for it, and assembles the chain view (PoW header verification + history accumulator).
///
/// # Panics
///
/// Panics if:
///
/// - `params` lacks a subprotocol.
/// - A state in `params` does not decode as that subprotocol's state, as the STF would decode it
///   when it loads the section.
/// - The checkpoint genesis tip's L1 height differs from the anchor height. For a config,
///   deserializing [`AsmGenesisParams`] rejects this, so it only fires for parameters assembled or
///   modified in code; [`AsmGenesisParams::set_anchor`] keeps the two heights together. For a
///   state, this is the first place the tip is read.
pub fn construct_genesis_state(params: &AsmGenesisParams) -> AnchorState {
    let anchor_height = params.anchor.block.height();

    let admin_state = genesis_state::<AdministrationSubprotocol>(
        params
            .admin()
            .expect("asm: missing Admin subprotocol in params"),
    );
    let checkpoint_state = genesis_state::<CheckpointSubprotocol>(
        params
            .checkpoint()
            .expect("asm: missing Checkpoint subprotocol in params"),
    );
    let bridge_state = genesis_state::<BridgeSubprotoV1>(
        params
            .bridge()
            .expect("asm: missing Bridge subprotocol in params"),
    );

    // The checkpoint tip and the manifest accumulator below must start from the same L1
    // block, or no checkpoint's coverage lines up with the accumulator.
    let tip_height = checkpoint_state.verified_tip().l1_height;
    if let Err(mismatch) = check_genesis_tip_height(tip_height, anchor_height) {
        panic!("asm: {mismatch}");
    }

    let history_accumulator = AsmHistoryAccumulatorState::new(anchor_height as u64);
    let chain_view = ChainViewState {
        history_accumulator,
        pow_state: HeaderVerificationState::init(params.anchor.clone()),
    };

    AnchorState {
        spec_id: StrataAsmSpec::ID,
        magic: AnchorState::magic_ssz(params.magic),
        chain_view,
        sections: vec![
            genesis_section::<AdministrationSubprotocol>(&admin_state),
            genesis_section::<CheckpointSubprotocol>(&checkpoint_state),
            genesis_section::<BridgeSubprotoV1>(&bridge_state),
        ]
        .try_into()
        .expect("asm: genesis sections fit within capacity"),
    }
}

/// Builds a subprotocol's genesis state from its config, or decodes the one `genesis` gives.
///
/// A given state goes through the same decoding as a section the STF loads, so one that
/// passes here is one the first block can load.
fn genesis_state<S: Subprotocol>(genesis: &SubprotocolGenesis<S::InitConfig>) -> S::State {
    match genesis {
        SubprotocolGenesis::Config(config) => S::init(config),
        SubprotocolGenesis::State(bytes) => {
            SectionState::new(S::ID, S::STATE_VERSION, bytes.clone())
                .map_err(|source| AsmError::SectionTooLarge { id: S::ID, source })
                .and_then(|section| section.try_to_state::<S>())
                .unwrap_or_else(|e| panic!("asm: genesis state does not load: {e}"))
        }
    }
}

fn genesis_section<S: Subprotocol>(state: &S::State) -> SectionState {
    SectionState::from_state::<S>(state)
        .unwrap_or_else(|e| panic!("asm: genesis state does not fit its section: {e}"))
}

#[cfg(test)]
mod tests {
    use arbitrary::{Arbitrary, Unstructured};
    use strata_asm_params::SubprotocolInstance;
    use strata_asm_proto_checkpoint::CheckpointState;

    use super::*;

    fn arbitrary_params() -> AsmGenesisParams {
        AsmGenesisParams::arbitrary(&mut Unstructured::new(&[42; 65_536]))
            .expect("arbitrary params")
    }

    /// Replaces every config in `params` with the encoded state taken from `state`.
    fn give_states_from(params: &mut AsmGenesisParams, state: &AnchorState) {
        let encoded = |id| {
            state
                .find_section(id)
                .expect("genesis has every section")
                .data
                .to_vec()
        };
        for instance in &mut params.subprotocols {
            match instance {
                SubprotocolInstance::Admin(genesis) => {
                    *genesis = SubprotocolGenesis::State(encoded(AdministrationSubprotocol::ID));
                }
                SubprotocolInstance::Checkpoint(genesis) => {
                    *genesis = SubprotocolGenesis::State(encoded(CheckpointSubprotocol::ID));
                }
                SubprotocolInstance::Bridge(genesis) => {
                    *genesis = SubprotocolGenesis::State(encoded(BridgeSubprotoV1::ID));
                }
            }
        }
    }

    #[test]
    fn construct_genesis_state_accepts_the_states_its_configs_build() {
        let mut params = arbitrary_params();
        let from_configs = construct_genesis_state(&params);

        give_states_from(&mut params, &from_configs);

        assert_eq!(params.admin_config(), None);
        assert_eq!(construct_genesis_state(&params), from_configs);
    }

    #[test]
    #[should_panic(expected = "genesis state does not load")]
    fn construct_genesis_state_rejects_a_state_that_does_not_decode() {
        let mut params = arbitrary_params();
        for instance in &mut params.subprotocols {
            if let SubprotocolInstance::Bridge(genesis) = instance {
                *genesis = SubprotocolGenesis::State(vec![0xff; 3]);
            }
        }

        construct_genesis_state(&params);
    }

    #[test]
    #[should_panic(expected = "does not match the L1 anchor height")]
    fn construct_genesis_state_rejects_a_checkpoint_height_off_the_anchor() {
        let mut params = arbitrary_params();
        for instance in &mut params.subprotocols {
            if let SubprotocolInstance::Checkpoint(SubprotocolGenesis::Config(config)) = instance {
                config.genesis_l1_height = u32::MAX;
            }
        }

        construct_genesis_state(&params);
    }

    /// A checkpoint state carried over from a running chain usually has its tip below the new
    /// anchor. The new accumulator holds no manifests up to the anchor, so no later checkpoint
    /// could cover the gap.
    #[test]
    #[should_panic(expected = "does not match the L1 anchor height")]
    fn construct_genesis_state_rejects_a_checkpoint_state_off_the_anchor() {
        let mut params = arbitrary_params();
        let mut config = params
            .checkpoint_config()
            .expect("arbitrary params carry a checkpoint config")
            .clone();
        config.genesis_l1_height = params.anchor.block.height() - 1;
        let section = genesis_section::<CheckpointSubprotocol>(&CheckpointState::init(config));
        for instance in &mut params.subprotocols {
            if let SubprotocolInstance::Checkpoint(genesis) = instance {
                *genesis = SubprotocolGenesis::State(section.data.to_vec());
            }
        }

        construct_genesis_state(&params);
    }
}
