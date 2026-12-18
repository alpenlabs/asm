//! Checks over a whole [`AsmGenesisParams`] that no single configuration can make on its own.
//!
//! Every subprotocol configuration validates itself as it deserializes. What is left are the
//! questions that need the anchor, or another subprotocol's configuration, to answer.
//! [`AsmGenesisParams`] runs those as part of its own deserialization, so a parameter file that
//! parses has already been checked.
//!
//! These checks read configurations only. A subprotocol given as an encoded state is checked
//! when the genesis state is built, because only the subprotocol's own crate can decode it.

use strata_asm_admin_types::SignerNetworkMismatch;
use strata_asm_bridge_types::SafeHarborNetworkMismatch;
use strata_asm_checkpoint_types::CheckpointGenesisHeightMismatch;
use thiserror::Error;

use crate::genesis::AsmGenesisParams;

impl AsmGenesisParams {
    /// Checks the invariants that span the whole genesis parameter set.
    ///
    /// Run as part of deserialization, which is where these values come from.
    ///
    /// # Errors
    ///
    /// Returns the first invariant that does not hold.
    pub(crate) fn check_invariants(&self) -> Result<(), InvalidAsmGenesisParams> {
        if let Some(config) = self.admin_config() {
            config.check_signer_networks(self.anchor.network)?;
        }

        if let Some(config) = self.bridge_config() {
            config.check_safe_harbor_network(self.anchor.network)?;
        }

        if let Some(config) = self.checkpoint_config() {
            config.check_genesis_l1_height(self.anchor.block.height())?;
        }

        Ok(())
    }
}

/// An invariant spanning the whole genesis parameter set that does not hold.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum InvalidAsmGenesisParams {
    /// An administration signer was written as an address on another network.
    #[error(transparent)]
    AdminSignerNetwork(#[from] SignerNetworkMismatch),

    /// The bridge safe harbor was written as an address on another network.
    #[error(transparent)]
    BridgeSafeHarborNetwork(#[from] SafeHarborNetworkMismatch),

    /// The checkpoint genesis L1 height is not the height of the L1 anchor.
    #[error(transparent)]
    CheckpointGenesisHeight(#[from] CheckpointGenesisHeightMismatch),
}

#[cfg(test)]
mod tests {
    use bitcoin::Network;

    use crate::{AsmParams, test_fixtures::mainnet_params_json};

    /// A signer written for another network is what this check exists to catch: the program
    /// would authorize the same key, but the file and the chain disagree about which
    /// network the operator was looking at.
    #[test]
    fn check_invariants_rejects_a_signer_on_another_network() {
        let mut params = serde_json::from_str::<AsmParams>(mainnet_params_json())
            .expect("fixture deserializes")
            .genesis;
        params.anchor.network = Network::Signet;

        assert_eq!(
            params.check_invariants().unwrap_err().to_string(),
            "Strata Administrator signer at index 0 is not an address on signet"
        );
    }

    /// The check runs as the file is read, so a mismatched file never becomes an
    /// [`AsmGenesisParams`](crate::AsmGenesisParams) in the first place.
    #[test]
    fn deserialize_rejects_a_signer_on_another_network() {
        let fixture = mainnet_params_json();
        let json = fixture.replace(r#""network": "bitcoin""#, r#""network": "signet""#);
        assert_ne!(json, fixture, "fixture carries the mainnet network");

        let error = serde_json::from_str::<AsmParams>(&json)
            .expect_err("mainnet signers do not belong on a signet anchor");

        assert!(
            error
                .to_string()
                .contains("signer at index 0 is not an address on signet"),
            "unexpected error: {error}"
        );
    }

    /// The checkpoint genesis tip and the manifest accumulator must start from the same L1
    /// block, or the first checkpoint's coverage lands outside what the accumulator holds.
    #[test]
    fn deserialize_rejects_a_checkpoint_genesis_height_off_the_anchor() {
        let fixture = mainnet_params_json();
        let json = fixture.replace(
            r#""genesis_l1_height": 961729"#,
            r#""genesis_l1_height": 4294967295"#,
        );
        assert_ne!(json, fixture, "fixture carries the anchor's genesis height");

        let error = serde_json::from_str::<AsmParams>(&json)
            .expect_err("a checkpoint genesis height off the anchor is rejected");

        assert!(
            error.to_string().contains(
                "checkpoint genesis L1 height 4294967295 does not match the L1 anchor height \
                 961729"
            ),
            "unexpected error: {error}"
        );
    }

    /// The safe harbor is checked against the anchor in the same way as the signers, so a
    /// testnet sweep destination cannot slip into a mainnet file.
    #[test]
    fn deserialize_rejects_a_safe_harbor_on_another_network() {
        let fixture = mainnet_params_json();
        let json = fixture.replace(
            "bc1p905hx6uacs3nep9tj4x5nj3009n3w0vvtqyszs02xztacyr63mrs6jt7ah",
            "tb1pkqwcursjan4w2sm0dfvvaq3gmchcmheutz2f9ncs2t6e7nw758tsam4nu8",
        );
        assert_ne!(json, fixture, "fixture carries the mainnet safe harbor");

        let error = serde_json::from_str::<AsmParams>(&json)
            .expect_err("a testnet safe harbor does not belong on a mainnet anchor");

        assert!(
            error
                .to_string()
                .contains("safe harbor address is not an address on bitcoin"),
            "unexpected error: {error}"
        );
    }
}
