use arbitrary::Arbitrary;
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use strata_asm_admin_threshold_sig::ThresholdConfigUpdate;
use strata_asm_admin_types::{AdminTxType, UpdateTxType};

use crate::actions::{IndentedDetails, RenderSigningMessage, ValidateUpdate};

/// An update to the Strata security council multisig configuration.
///
/// Rotating the security council's own membership is authorized by the
/// [`Role::StrataAdministrator`](strata_asm_admin_types::Role::StrataAdministrator), not the
/// council itself, so the council cannot lock itself out via self-rotation.
#[derive(Clone, Debug, Eq, PartialEq, Arbitrary, Serialize, Deserialize, Encode, Decode)]
pub struct StrataSecurityCouncilMultisigUpdate(ThresholdConfigUpdate);

impl StrataSecurityCouncilMultisigUpdate {
    pub fn new(config: ThresholdConfigUpdate) -> Self {
        Self(config)
    }

    pub fn config(&self) -> &ThresholdConfigUpdate {
        &self.0
    }

    pub fn into_config(self) -> ThresholdConfigUpdate {
        self.0
    }
}

impl ValidateUpdate for StrataSecurityCouncilMultisigUpdate {}

impl RenderSigningMessage for StrataSecurityCouncilMultisigUpdate {
    fn tx_type(&self) -> AdminTxType {
        AdminTxType::Update(UpdateTxType::StrataSecurityCouncilMultisigUpdate)
    }

    fn render_details(&self, details: &mut IndentedDetails<'_>) {
        super::render::multisig(&self.0, details)
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZero;

    use bitcoin::Network;
    use strata_asm_admin_threshold_sig::P2wpkhAddress;

    use super::*;
    use crate::{
        actions::{MultisigAction, UpdateAction},
        signing_message::SigningMessage,
    };

    #[test]
    fn renders_signing_message() {
        let member = P2wpkhAddress::from_byte_array([2u8; 20]);
        let update = StrataSecurityCouncilMultisigUpdate::new(
            ThresholdConfigUpdate::try_new(
                vec![member],
                vec![],
                NonZero::new(2).expect("non-zero"),
            )
            .expect("valid threshold config"),
        );
        let action = MultisigAction::Update(UpdateAction::StrataSecurityCouncilMultisig(update));

        let message = SigningMessage::for_action(&action, 7, Network::Regtest);
        assert_eq!(
            message.as_str(),
            "Strata ASM Administration v1\n\
             Network: regtest\n\
             Action: Strata Security Council Multisig Update\n\
             Authorized By: Strata Administrator\n\
             Sequence: 7\n\
             Action Details:\n  \
             New Threshold: 2\n  \
             Members to Add: 1\n  \
             1. Add Member: bcrt1qqgpqyqszqgpqyqszqgpqyqszqgpqyqszazmwwa\n  \
             Members to Remove: 0",
        );
    }
}
