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

#[cfg(test)]
mod tests {
    use ssz::{Decode, Encode};
    use strata_asm_proto_admin_txs::actions::updates::Defcon3Update;

    use super::*;

    #[test]
    fn queued_update_ssz_byte_layout() {
        let update = QueuedUpdate::new(3, UpdateAction::Defcon3(Defcon3Update), 5000);

        let mut expected = Vec::new();
        expected.extend_from_slice(&3u32.to_le_bytes()); // id
        expected.extend_from_slice(&12u32.to_le_bytes()); // offset to action
        expected.extend_from_slice(&5000u32.to_le_bytes()); // activation_height
        expected.push(10); // action selector

        assert_eq!(update.as_ssz_bytes(), expected);
        assert_eq!(QueuedUpdate::from_ssz_bytes(&expected), Ok(update));

        let mut unknown_action = expected;
        unknown_action[12] = u8::MAX;
        assert!(QueuedUpdate::from_ssz_bytes(&unknown_action).is_err());
    }
}
