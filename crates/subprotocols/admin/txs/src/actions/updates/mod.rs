pub mod alpen_admin_multisig;
pub mod asm_stf_vk;
pub mod defcon1;
pub mod defcon3;
pub mod ee_stf_vk;
pub mod ol_stf_vk;
pub mod operator_set;
pub mod safe_harbor_address;
pub mod strata_admin_multisig;
pub mod strata_security_council_multisig;
pub mod strata_seq_manager_multisig;
pub mod strata_sequencer;

mod render;

pub use alpen_admin_multisig::AlpenAdminMultisigUpdate;
use arbitrary::Arbitrary;
pub use asm_stf_vk::AsmStfVkUpdate;
pub use defcon1::Defcon1Update;
pub use defcon3::Defcon3Update;
pub use ee_stf_vk::EeStfVkUpdate;
pub use ol_stf_vk::OlStfVkUpdate;
pub use operator_set::OperatorSetUpdate;
pub use safe_harbor_address::SafeHarborAddressUpdate;
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
pub use strata_admin_multisig::StrataAdminMultisigUpdate;
use strata_asm_admin_types::{AdminTxType, Role, UpdateTxType};
pub use strata_security_council_multisig::StrataSecurityCouncilMultisigUpdate;
pub use strata_seq_manager_multisig::StrataSeqManagerMultisigUpdate;
pub use strata_sequencer::SequencerUpdate;

use crate::{
    actions::{IndentedDetails, RenderSigningMessage, ValidateUpdate},
    errors::UpdateValidationError,
};

/// An action that updates some part of the ASM.
///
/// One variant per [`UpdateTxType`]: the wire-format tx type, the variant identity,
/// and the per-variant `RenderSigningMessage` impl are all in lockstep, so adding a new
/// admin update kind forces matching arms across all dispatch sites.
#[derive(Clone, Debug, Eq, PartialEq, Arbitrary, Serialize, Deserialize, Encode, Decode)]
#[ssz(enum_behaviour = "union")]
pub enum UpdateAction {
    StrataAdminMultisig(StrataAdminMultisigUpdate),
    StrataSeqManagerMultisig(StrataSeqManagerMultisigUpdate),
    AlpenAdminMultisig(AlpenAdminMultisigUpdate),
    StrataSecurityCouncilMultisig(StrataSecurityCouncilMultisigUpdate),
    OperatorSet(OperatorSetUpdate),
    Sequencer(SequencerUpdate),
    OlStfVk(OlStfVkUpdate),
    AsmStfVk(AsmStfVkUpdate),
    EeStfVk(EeStfVkUpdate),
    Defcon1(Defcon1Update),
    Defcon3(Defcon3Update),
    SafeHarborAddress(SafeHarborAddressUpdate),
}

impl UpdateAction {
    /// The narrow [`UpdateTxType`] this action represents.
    pub fn update_tx_type(&self) -> UpdateTxType {
        match self {
            UpdateAction::StrataAdminMultisig(_) => UpdateTxType::StrataAdminMultisigUpdate,
            UpdateAction::StrataSeqManagerMultisig(_) => {
                UpdateTxType::StrataSeqManagerMultisigUpdate
            }
            UpdateAction::AlpenAdminMultisig(_) => UpdateTxType::AlpenAdminMultisigUpdate,
            UpdateAction::StrataSecurityCouncilMultisig(_) => {
                UpdateTxType::StrataSecurityCouncilMultisigUpdate
            }
            UpdateAction::OperatorSet(_) => UpdateTxType::OperatorUpdate,
            UpdateAction::Sequencer(_) => UpdateTxType::SequencerUpdate,
            UpdateAction::OlStfVk(_) => UpdateTxType::OlStfVkUpdate,
            UpdateAction::AsmStfVk(_) => UpdateTxType::AsmStfVkUpdate,
            UpdateAction::EeStfVk(_) => UpdateTxType::EeStfVkUpdate,
            UpdateAction::Defcon1(_) => UpdateTxType::Defcon1,
            UpdateAction::Defcon3(_) => UpdateTxType::Defcon3,
            UpdateAction::SafeHarborAddress(_) => UpdateTxType::SafeHarborAddressUpdate,
        }
    }

    /// The role authorized to enact this update.
    pub fn required_role(&self) -> Role {
        self.update_tx_type().authorized_role()
    }

    /// Checks the update's contents beyond what decoding enforces.
    ///
    /// The parser drops an update that fails this check, so sign only one that passes.
    ///
    /// # Errors
    ///
    /// Returns [`UpdateValidationError::MalformedPredicateCondition`] if a verifying-key
    /// update's predicate condition doesn't parse for its predicate type.
    pub fn validate(&self) -> Result<(), UpdateValidationError> {
        match self {
            UpdateAction::StrataAdminMultisig(u) => u.validate(),
            UpdateAction::StrataSeqManagerMultisig(u) => u.validate(),
            UpdateAction::AlpenAdminMultisig(u) => u.validate(),
            UpdateAction::StrataSecurityCouncilMultisig(u) => u.validate(),
            UpdateAction::OperatorSet(u) => u.validate(),
            UpdateAction::Sequencer(u) => u.validate(),
            UpdateAction::OlStfVk(u) => u.validate(),
            UpdateAction::AsmStfVk(u) => u.validate(),
            UpdateAction::EeStfVk(u) => u.validate(),
            UpdateAction::Defcon1(u) => u.validate(),
            UpdateAction::Defcon3(u) => u.validate(),
            UpdateAction::SafeHarborAddress(u) => u.validate(),
        }
    }
}

impl RenderSigningMessage for UpdateAction {
    fn tx_type(&self) -> AdminTxType {
        match self {
            UpdateAction::StrataAdminMultisig(u) => u.tx_type(),
            UpdateAction::StrataSeqManagerMultisig(u) => u.tx_type(),
            UpdateAction::AlpenAdminMultisig(u) => u.tx_type(),
            UpdateAction::StrataSecurityCouncilMultisig(u) => u.tx_type(),
            UpdateAction::OperatorSet(u) => u.tx_type(),
            UpdateAction::Sequencer(u) => u.tx_type(),
            UpdateAction::OlStfVk(u) => u.tx_type(),
            UpdateAction::AsmStfVk(u) => u.tx_type(),
            UpdateAction::EeStfVk(u) => u.tx_type(),
            UpdateAction::Defcon1(u) => u.tx_type(),
            UpdateAction::Defcon3(u) => u.tx_type(),
            UpdateAction::SafeHarborAddress(u) => u.tx_type(),
        }
    }

    fn render_details(&self, details: &mut IndentedDetails<'_>) {
        match self {
            UpdateAction::StrataAdminMultisig(u) => u.render_details(details),
            UpdateAction::StrataSeqManagerMultisig(u) => u.render_details(details),
            UpdateAction::AlpenAdminMultisig(u) => u.render_details(details),
            UpdateAction::StrataSecurityCouncilMultisig(u) => u.render_details(details),
            UpdateAction::OperatorSet(u) => u.render_details(details),
            UpdateAction::Sequencer(u) => u.render_details(details),
            UpdateAction::OlStfVk(u) => u.render_details(details),
            UpdateAction::AsmStfVk(u) => u.render_details(details),
            UpdateAction::EeStfVk(u) => u.render_details(details),
            UpdateAction::Defcon1(u) => u.render_details(details),
            UpdateAction::Defcon3(u) => u.render_details(details),
            UpdateAction::SafeHarborAddress(u) => u.render_details(details),
        }
    }
}

impl From<StrataAdminMultisigUpdate> for UpdateAction {
    fn from(update: StrataAdminMultisigUpdate) -> Self {
        UpdateAction::StrataAdminMultisig(update)
    }
}

impl From<StrataSeqManagerMultisigUpdate> for UpdateAction {
    fn from(update: StrataSeqManagerMultisigUpdate) -> Self {
        UpdateAction::StrataSeqManagerMultisig(update)
    }
}

impl From<AlpenAdminMultisigUpdate> for UpdateAction {
    fn from(update: AlpenAdminMultisigUpdate) -> Self {
        UpdateAction::AlpenAdminMultisig(update)
    }
}

impl From<StrataSecurityCouncilMultisigUpdate> for UpdateAction {
    fn from(update: StrataSecurityCouncilMultisigUpdate) -> Self {
        UpdateAction::StrataSecurityCouncilMultisig(update)
    }
}

impl From<OperatorSetUpdate> for UpdateAction {
    fn from(update: OperatorSetUpdate) -> Self {
        UpdateAction::OperatorSet(update)
    }
}

impl From<SequencerUpdate> for UpdateAction {
    fn from(update: SequencerUpdate) -> Self {
        UpdateAction::Sequencer(update)
    }
}

impl From<OlStfVkUpdate> for UpdateAction {
    fn from(update: OlStfVkUpdate) -> Self {
        UpdateAction::OlStfVk(update)
    }
}

impl From<AsmStfVkUpdate> for UpdateAction {
    fn from(update: AsmStfVkUpdate) -> Self {
        UpdateAction::AsmStfVk(update)
    }
}

impl From<EeStfVkUpdate> for UpdateAction {
    fn from(update: EeStfVkUpdate) -> Self {
        UpdateAction::EeStfVk(update)
    }
}

impl From<Defcon1Update> for UpdateAction {
    fn from(update: Defcon1Update) -> Self {
        UpdateAction::Defcon1(update)
    }
}

impl From<Defcon3Update> for UpdateAction {
    fn from(update: Defcon3Update) -> Self {
        UpdateAction::Defcon3(update)
    }
}

impl From<SafeHarborAddressUpdate> for UpdateAction {
    fn from(update: SafeHarborAddressUpdate) -> Self {
        UpdateAction::SafeHarborAddress(update)
    }
}

#[cfg(test)]
mod tests {
    use ssz::Decode;

    use super::*;

    #[test]
    fn decode_rejects_missing_payload() {
        // The Defcon signals are the only updates without a payload.
        assert_eq!(
            UpdateAction::from_ssz_bytes(&[9]),
            Ok(UpdateAction::Defcon1(Defcon1Update))
        );
        assert_eq!(
            UpdateAction::from_ssz_bytes(&[10]),
            Ok(UpdateAction::Defcon3(Defcon3Update))
        );

        for selector in (0..=8).chain([11]) {
            assert!(
                UpdateAction::from_ssz_bytes(&[selector]).is_err(),
                "selector {selector} decoded without a payload"
            );
        }
    }

    #[test]
    fn decode_rejects_defcon_with_payload() {
        assert!(UpdateAction::from_ssz_bytes(&[9, 0]).is_err());
        assert!(UpdateAction::from_ssz_bytes(&[10, 0]).is_err());
    }

    #[test]
    fn decode_rejects_missing_or_unknown_selector() {
        assert!(UpdateAction::from_ssz_bytes(&[]).is_err());
        assert!(UpdateAction::from_ssz_bytes(&[12]).is_err());
    }
}
