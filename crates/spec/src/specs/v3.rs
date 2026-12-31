//! Spec 3, which tracks operator stakes per covenant and whose guest proves batches of blocks.

use strata_asm_common::{
    AnchorState, AsmSpec, SectionState, SectionStateExt, SpecId, Stage, Subprotocol,
};
use strata_asm_params::{AsmGenesisParams, ConfirmationDepths};
use strata_asm_proto_admin::AdministrationSubprotocol;
use strata_asm_proto_bridge::{BridgeStateV2, BridgeSubprotoV2, BridgeSubprotoV3};
use strata_asm_proto_checkpoint::CheckpointSubprotocol;

use super::StrataAsmSpecV2;

/// Strata ASM specification, revision 3.
///
/// Differs from [`StrataAsmSpecV2`] in two ways:
///
/// - The bridge tracks each operator's stake per covenant, so unstaking from an old covenant no
///   longer removes the operator from the current one. When this spec takes over,
///   [`prepare`](AsmSpec::prepare) migrates the bridge section to the layout that holds this. See
///   [`OperatorTableV2`](strata_asm_proto_bridge::OperatorTableV2) for the rules.
/// - Its guest reads a batch of consecutive blocks per step instead of one. The runner picks the
///   step format from the spec.
///
/// It reads the same [`SpecV2Params`](strata_asm_params::SpecV2Params) section as spec 2, so its
/// guest bakes in that section, or its absence, the same way. When it takes over from spec 2, the
/// depths are already in state and stay as they are. When it takes over from spec 0 or spec 1, it
/// installs the depths the way spec 2 would.
#[derive(Debug)]
pub struct StrataAsmSpecV3(StrataAsmSpecV2);

impl StrataAsmSpecV3 {
    /// Creates the ruleset that installs `confirmation_depths` in the admin section when it takes
    /// over from spec 0 or spec 1, or keeps the chain's depths if there are none.
    pub fn new(confirmation_depths: Option<ConfirmationDepths>) -> Self {
        Self(StrataAsmSpecV2::new(confirmation_depths))
    }
}

impl AsmSpec for StrataAsmSpecV3 {
    const ID: SpecId = 3;

    type GenesisParams = AsmGenesisParams;

    fn prepare(&self, state: &AnchorState) -> AnchorState {
        if state.spec_id == Self::ID {
            return state.clone();
        }
        // Spec 2 leaves its own states unchanged and rejects any source it doesn't support.
        let mut prepared = self.0.prepare(state);
        prepared.spec_id = Self::ID;

        let section = prepared
            .sections
            .iter_mut()
            .find(|section| section.id == BridgeSubprotoV3::ID)
            .expect("supported source has a bridge section");
        let bridge = section
            .try_to_state::<BridgeSubprotoV2>()
            .expect("source bridge section has the schema that specs 0 to 2 share");
        *section = SectionState::from_state::<BridgeSubprotoV3>(&BridgeStateV2::from(bridge))
            .expect("migrated bridge state fits its section");
        prepared
    }

    fn call_subprotocols(&self, stage: &mut impl Stage) {
        stage.invoke_subprotocol::<AdministrationSubprotocol>();
        stage.invoke_subprotocol::<CheckpointSubprotocol>();
        stage.invoke_subprotocol::<BridgeSubprotoV3>();
    }

    fn construct_genesis_state(&self, params: &Self::GenesisParams) -> AnchorState {
        self.prepare(&self.0.construct_genesis_state(params))
    }

    fn genesis_l1_height(&self, params: &Self::GenesisParams) -> u64 {
        self.0.genesis_l1_height(params)
    }
}

#[cfg(test)]
mod tests {
    use arbitrary::{Arbitrary, Unstructured};
    use strata_asm_params::AsmGenesisParams;

    use super::*;
    use crate::{StrataAsmSpec, StrataAsmSpecV1};

    fn genesis_params() -> AsmGenesisParams {
        AsmGenesisParams::arbitrary(&mut Unstructured::new(&[42; 65_536]))
            .expect("arbitrary params")
    }

    fn depths() -> ConfirmationDepths {
        ConfirmationDepths {
            strata_admin_multisig_update: 1,
            strata_seq_manager_multisig_update: 2,
            alpen_admin_multisig_update: 3,
            strata_security_council_multisig_update: 4,
            operator_update: 5,
            sequencer_update: 6,
            ol_stf_vk_update: 7,
            asm_stf_vk_update: 8,
            ee_stf_vk_update: 9,
            defcon3: 10,
            safe_harbor_address_update: 11,
        }
    }

    /// Returns `state`, a spec 2 genesis, as spec 3 must hold it: with the spec ID changed and the
    /// bridge section built directly in the new layout.
    fn to_spec_3_genesis(mut state: AnchorState, params: &AsmGenesisParams) -> AnchorState {
        state.spec_id = StrataAsmSpecV3::ID;
        let bridge = BridgeStateV2::new(params.bridge_config().expect("params have a bridge"));
        let section = state
            .sections
            .iter_mut()
            .find(|section| section.id == BridgeSubprotoV3::ID)
            .expect("state has a bridge section");
        *section = SectionState::from_state::<BridgeSubprotoV3>(&bridge).expect("state fits");
        state
    }

    #[test]
    fn prepare_from_spec_2_migrates_the_bridge_and_keeps_the_depths() {
        let params = genesis_params();
        // Spec 2 installed other depths, so spec 3 must not install its own over them.
        let source = StrataAsmSpecV2::new(None).construct_genesis_state(&params);

        let prepared = StrataAsmSpecV3::new(Some(depths())).prepare(&source);

        assert_eq!(prepared, to_spec_3_genesis(source, &params));
    }

    #[test]
    fn prepare_from_spec_0_or_1_also_installs_the_depths() {
        let params = genesis_params();

        for source in [
            StrataAsmSpec.construct_genesis_state(&params),
            StrataAsmSpecV1.construct_genesis_state(&params),
        ] {
            let prepared = StrataAsmSpecV3::new(Some(depths())).prepare(&source);

            let spec_2 = StrataAsmSpecV2::new(Some(depths())).prepare(&source);
            assert_eq!(prepared, to_spec_3_genesis(spec_2, &params));
        }
    }

    #[test]
    fn genesis_uses_the_new_layout_and_prepare_leaves_it_unchanged() {
        let params = genesis_params();
        let spec = StrataAsmSpecV3::new(Some(depths()));

        let genesis = spec.construct_genesis_state(&params);

        let spec_2 = StrataAsmSpecV2::new(Some(depths())).construct_genesis_state(&params);
        assert_eq!(genesis, to_spec_3_genesis(spec_2, &params));
        assert_eq!(spec.prepare(&genesis), genesis);
    }

    #[test]
    #[should_panic(expected = "unsupported source spec")]
    fn prepare_rejects_an_unknown_source_spec() {
        let mut state = StrataAsmSpec.construct_genesis_state(&genesis_params());
        state.spec_id = 4;

        StrataAsmSpecV3::new(Some(depths())).prepare(&state);
    }
}
