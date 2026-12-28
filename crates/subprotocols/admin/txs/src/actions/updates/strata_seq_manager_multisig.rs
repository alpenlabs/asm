use arbitrary::Arbitrary;
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use strata_asm_admin_threshold_sig::ThresholdConfigUpdate;
use strata_asm_admin_types::{AdminTxType, UpdateTxType};

use crate::actions::{IndentedDetails, RenderSigningMessage, ValidateUpdate};

/// An update to the Strata sequencer-manager multisig configuration.
#[derive(Clone, Debug, Eq, PartialEq, Arbitrary, Serialize, Deserialize, Encode, Decode)]
pub struct StrataSeqManagerMultisigUpdate(ThresholdConfigUpdate);

impl StrataSeqManagerMultisigUpdate {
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

impl ValidateUpdate for StrataSeqManagerMultisigUpdate {}

impl RenderSigningMessage for StrataSeqManagerMultisigUpdate {
    fn tx_type(&self) -> AdminTxType {
        AdminTxType::Update(UpdateTxType::StrataSeqManagerMultisigUpdate)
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
    fn strata_seq_manager_multisig_update_renders_signing_message() {
        let member = P2wpkhAddress::from_byte_array([2u8; 20]);
        let update = StrataSeqManagerMultisigUpdate::new(
            ThresholdConfigUpdate::try_new(
                vec![member],
                vec![],
                NonZero::new(2).expect("non-zero"),
            )
            .expect("valid threshold config"),
        );
        let action = MultisigAction::Update(UpdateAction::StrataSeqManagerMultisig(update));

        let message = SigningMessage::for_action(&action, 7, Network::Regtest);
        assert_eq!(
            message.as_str(),
            "Strata ASM Administration v1\n\
             Network: regtest\n\
             Action: Strata Sequencer Manager Multisig Update\n\
             Authorized By: Strata Sequencer Manager\n\
             Sequence: 7\n\
             Action Details:\n  \
             New Threshold: 2\n  \
             Members to Add: 1\n  \
             1. Add Member: bcrt1qqgpqyqszqgpqyqszqgpqyqszqgpqyqszazmwwa\n  \
             Members to Remove: 0",
        );
    }
}
