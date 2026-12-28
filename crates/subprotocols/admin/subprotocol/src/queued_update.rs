use arbitrary::Arbitrary;
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use strata_asm_proto_admin_txs::actions::{UpdateAction, UpdateId};
use strata_identifiers::L1Height;

#[derive(Clone, Debug, Eq, PartialEq, Arbitrary, Serialize, Deserialize, Encode, Decode)]
pub struct QueuedUpdate {
    id: UpdateId,
    action: UpdateAction,
    activation_height: L1Height,
}

impl QueuedUpdate {
    pub fn new(id: UpdateId, action: UpdateAction, activation_height: L1Height) -> Self {
        Self {
            id,
            action,
            activation_height,
        }
    }

    pub fn id(&self) -> &UpdateId {
        &self.id
    }

    pub fn action(&self) -> &UpdateAction {
        &self.action
    }

    pub fn activation_height(&self) -> L1Height {
        self.activation_height
    }

    pub fn into_id_and_action(self) -> (UpdateId, UpdateAction) {
        (self.id, self.action)
    }
}
