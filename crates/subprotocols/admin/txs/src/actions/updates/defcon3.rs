use arbitrary::Arbitrary;
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use strata_asm_admin_types::{AdminTxType, UpdateTxType};

use crate::actions::{IndentedDetails, RenderSigningMessage, ValidateUpdate};

/// Defcon 3 delayed sweep authorization.
///
/// Authorized by the
/// [`Role::StrataSecurityCouncil`](strata_asm_admin_types::Role::StrataSecurityCouncil) to
/// signal the bridge to activate its safe harbor after the timelock configured in
/// [`ConfirmationDepths::defcon3`](strata_asm_admin_types::ConfirmationDepths). Carries no
/// payload.
#[derive(Clone, Debug, Eq, PartialEq, Arbitrary, Serialize, Deserialize, Encode, Decode)]
pub struct Defcon3Update;

impl ValidateUpdate for Defcon3Update {}

impl RenderSigningMessage for Defcon3Update {
    fn tx_type(&self) -> AdminTxType {
        AdminTxType::Update(UpdateTxType::Defcon3)
    }

    fn render_details(&self, _details: &mut IndentedDetails<'_>) {}
}

#[cfg(test)]
mod tests {
    use bitcoin::Network;

    use super::*;
    use crate::{
        actions::{MultisigAction, UpdateAction},
        signing_message::SigningMessage,
    };

    #[test]
    fn defcon3_renders_signing_message() {
        let action = MultisigAction::Update(UpdateAction::Defcon3(Defcon3Update));

        let message = SigningMessage::for_action(&action, 42, Network::Regtest);
        assert_eq!(
            message.as_str(),
            "Strata ASM Administration v1\n\
             Network: regtest\n\
             Action: Defcon 3\n\
             Authorized By: Strata Security Council\n\
             Sequence: 42",
        );
    }
}
