//! Spec 3, which runs spec 2's rules under a guest that proves batches of blocks.

use strata_asm_common::{AnchorState, AsmSpec, SpecId, Stage};
use strata_asm_params::{AsmGenesisParams, ConfirmationDepths};

use super::StrataAsmSpecV2;

/// Strata ASM specification, revision 3.
///
/// Runs the same rules as [`StrataAsmSpecV2`]. It exists because its guest reads a batch of
/// consecutive blocks per step instead of one, which gives it a new predicate. Each predicate
/// needs its own spec ID, so the new guest needs a new spec even though the rules don't change.
///
/// It reads the same [`SpecV2Params`](strata_asm_params::SpecV2Params) section as spec 2, so its
/// guest bakes in that section, or its absence, the same way. When it takes over from spec 2, the
/// depths are already in state and [`prepare`](AsmSpec::prepare) only changes the spec ID. When it
/// takes over from spec 0 or spec 1, it installs the depths the way spec 2 would.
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
        prepared
    }

    fn call_subprotocols(&self, stage: &mut impl Stage) {
        self.0.call_subprotocols(stage);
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

    #[test]
    fn prepare_from_spec_2_only_changes_the_spec_id() {
        let params = genesis_params();
        // Spec 2 installed other depths, so spec 3 must not install its own over them.
        let source = StrataAsmSpecV2::new(None).construct_genesis_state(&params);

        let prepared = StrataAsmSpecV3::new(Some(depths())).prepare(&source);

        assert_eq!(prepared.spec_id, StrataAsmSpecV3::ID);
        let mut expected = source;
        expected.spec_id = StrataAsmSpecV3::ID;
        assert_eq!(prepared, expected);
    }

    #[test]
    fn prepare_from_spec_0_or_1_matches_spec_2_then_relabels() {
        let params = genesis_params();

        for source in [
            StrataAsmSpec.construct_genesis_state(&params),
            StrataAsmSpecV1.construct_genesis_state(&params),
        ] {
            let prepared = StrataAsmSpecV3::new(Some(depths())).prepare(&source);

            let mut expected = StrataAsmSpecV2::new(Some(depths())).prepare(&source);
            expected.spec_id = StrataAsmSpecV3::ID;
            assert_eq!(prepared, expected);
        }
    }

    #[test]
    fn genesis_matches_spec_2_and_prepare_leaves_it_unchanged() {
        let params = genesis_params();
        let spec = StrataAsmSpecV3::new(Some(depths()));

        let genesis = spec.construct_genesis_state(&params);

        let mut expected = StrataAsmSpecV2::new(Some(depths())).construct_genesis_state(&params);
        expected.spec_id = StrataAsmSpecV3::ID;
        assert_eq!(genesis, expected);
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
