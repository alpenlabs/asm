use std::{fmt, marker::PhantomData};

#[cfg(feature = "arbitrary")]
use arbitrary::{Arbitrary, Unstructured};
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{Error as DeError, MapAccess, Visitor, value::MapAccessDeserializer},
};
use strata_asm_admin_types::AdministrationInitConfig;
use strata_asm_bridge_types::BridgeInitConfig;
use strata_asm_checkpoint_types::CheckpointInitConfig;
use strata_btc_verification::L1Anchor;
use strata_l1_txfmt::MagicBytes;

/// A configured subprotocol that can be registered in [`AsmGenesisParams`].
///
/// Each variant says how genesis gets the state of a single ASM subprotocol.
/// The list of instances stored in `AsmGenesisParams` determines which subprotocols
/// are active for a given network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SubprotocolInstance {
    /// Administration subprotocol for system upgrades.
    Admin(SubprotocolGenesis<AdministrationInitConfig>),

    /// Bridge V1 subprotocol for deposit/withdrawal management.
    Bridge(SubprotocolGenesis<BridgeInitConfig>),

    /// Checkpoint subprotocol for OL checkpoint verification.
    Checkpoint(SubprotocolGenesis<CheckpointInitConfig>),
}

/// How genesis gets a subprotocol's state: built from an init config, or given as is.
///
/// A new chain builds every state from its config. A chain that restarts from the states of
/// one already running gives those states as they are, since no config rebuilds them.
///
/// In the params file a config is a JSON object, as it always was, and a state is a hex
/// string. So `C` must serialize as an object: a config written as a string would read back
/// as a state. This crate cannot decode a state, so a state is only checked when the genesis
/// state is built.
#[derive(Clone, PartialEq, Eq)]
pub enum SubprotocolGenesis<C> {
    /// Init config the genesis state is built from.
    Config(C),

    /// SSZ encoding of the genesis state, in the schema of the subprotocol's
    /// `STATE_VERSION`.
    State(Vec<u8>),
}

impl<C> SubprotocolGenesis<C> {
    /// Returns the init config, if genesis builds the state from one.
    pub fn config(&self) -> Option<&C> {
        match self {
            Self::Config(config) => Some(config),
            Self::State(_) => None,
        }
    }
}

/// A state can be large, and the runner logs the params at startup, so only its length is
/// shown.
impl<C: fmt::Debug> fmt::Debug for SubprotocolGenesis<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(config) => f.debug_tuple("Config").field(config).finish(),
            Self::State(bytes) => f
                .debug_tuple("State")
                .field(&format_args!("{} bytes", bytes.len()))
                .finish(),
        }
    }
}

impl<C: Serialize> Serialize for SubprotocolGenesis<C> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Config(config) => config.serialize(serializer),
            Self::State(bytes) => serializer.serialize_str(&hex::encode(bytes)),
        }
    }
}

/// [`Deserialize`] is implemented by hand so that a config keeps the plain object form that
/// existing params files use, and so that a config's own errors reach the reader unchanged.
impl<'de, C: Deserialize<'de>> Deserialize<'de> for SubprotocolGenesis<C> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(SubprotocolGenesisVisitor(PhantomData))
    }
}

struct SubprotocolGenesisVisitor<C>(PhantomData<C>);

impl<'de, C: Deserialize<'de>> Visitor<'de> for SubprotocolGenesisVisitor<C> {
    type Value = SubprotocolGenesis<C>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an init config object or a hex-encoded state")
    }

    fn visit_str<E: DeError>(self, value: &str) -> Result<Self::Value, E> {
        hex::decode(value)
            .map(SubprotocolGenesis::State)
            .map_err(|error| E::custom(format_args!("state is not valid hex: {error}")))
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        C::deserialize(MapAccessDeserializer::new(map)).map(SubprotocolGenesis::Config)
    }
}

/// Parameters that build the genesis state of an ASM instance.
///
/// Combines the SPS-50 magic bytes used to tag L1 transactions, the genesis
/// L1 view that bootstraps header verification, and the set of active
/// subprotocols with their configs or states. Every field feeds genesis construction, and
/// none is read again once the genesis state exists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AsmGenesisParams {
    /// SPS-50 magic bytes that identify protocol transactions on L1.
    pub magic: MagicBytes,

    /// L1 anchor point after which L1 processing begins.
    ///
    /// Captures everything needed to initialize
    /// [`HeaderVerificationState`](strata_btc_verification::HeaderVerificationState) and
    /// begin validating subsequent L1 headers.
    pub anchor: L1Anchor,

    /// Ordered list of the subprotocols active in this ASM, each with its config or state.
    pub subprotocols: Vec<SubprotocolInstance>,
}

/// [`Deserialize`] is implemented by hand so that the genesis parameters are checked against
/// the invariants spanning the whole genesis set as they are read.
///
/// Each subprotocol configuration already validates itself. What is left are the questions
/// that need more than one field to answer, and a parameter file is the only place those
/// fields come from, so deserialization is where they are asked.
impl<'de> Deserialize<'de> for AsmGenesisParams {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct Raw {
            magic: MagicBytes,
            anchor: L1Anchor,
            subprotocols: Vec<SubprotocolInstance>,
        }

        let raw = Raw::deserialize(deserializer)?;
        let params = Self {
            magic: raw.magic,
            anchor: raw.anchor,
            subprotocols: raw.subprotocols,
        };

        params.check_invariants().map_err(DeError::custom)?;
        Ok(params)
    }
}

impl AsmGenesisParams {
    /// Returns how genesis gets the administration state, if the subprotocol is active.
    pub fn admin(&self) -> Option<&SubprotocolGenesis<AdministrationInitConfig>> {
        self.subprotocols.iter().find_map(|s| match s {
            SubprotocolInstance::Admin(genesis) => Some(genesis),
            _ => None,
        })
    }

    /// Returns how genesis gets the bridge state, if the subprotocol is active.
    pub fn bridge(&self) -> Option<&SubprotocolGenesis<BridgeInitConfig>> {
        self.subprotocols.iter().find_map(|s| match s {
            SubprotocolInstance::Bridge(genesis) => Some(genesis),
            _ => None,
        })
    }

    /// Returns how genesis gets the checkpoint state, if the subprotocol is active.
    pub fn checkpoint(&self) -> Option<&SubprotocolGenesis<CheckpointInitConfig>> {
        self.subprotocols.iter().find_map(|s| match s {
            SubprotocolInstance::Checkpoint(genesis) => Some(genesis),
            _ => None,
        })
    }

    /// Returns the administration init config, if genesis builds the state from one.
    pub fn admin_config(&self) -> Option<&AdministrationInitConfig> {
        self.admin().and_then(SubprotocolGenesis::config)
    }

    /// Returns the bridge init config, if genesis builds the state from one.
    pub fn bridge_config(&self) -> Option<&BridgeInitConfig> {
        self.bridge().and_then(SubprotocolGenesis::config)
    }

    /// Returns the checkpoint init config, if genesis builds the state from one.
    pub fn checkpoint_config(&self) -> Option<&CheckpointInitConfig> {
        self.checkpoint().and_then(SubprotocolGenesis::config)
    }

    /// Replaces the L1 anchor and moves the checkpoint genesis L1 height to its height.
    ///
    /// The two heights must agree (see
    /// [`CheckpointInitConfig::check_genesis_l1_height`]), so moving one without the other
    /// leaves parameters that genesis construction rejects. A checkpoint state given as is
    /// keeps its own tip, so it has to sit at the new anchor's height already.
    pub fn set_anchor(&mut self, anchor: L1Anchor) {
        let height = anchor.block.height();
        self.anchor = anchor;
        for instance in &mut self.subprotocols {
            if let SubprotocolInstance::Checkpoint(SubprotocolGenesis::Config(config)) = instance {
                config.genesis_l1_height = height;
            }
        }
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for AsmGenesisParams {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        use strata_identifiers::L1BlockCommitment;

        let networks = [
            bitcoin::Network::Bitcoin,
            bitcoin::Network::Testnet,
            bitcoin::Network::Signet,
            bitcoin::Network::Regtest,
        ];
        let network = *u.choose(&networks)?;

        let block = L1BlockCommitment::arbitrary(u)?;
        let anchor = L1Anchor {
            block,
            next_target: u.arbitrary()?,
            epoch_start_timestamp: u.arbitrary()?,
            network,
        };

        // Draw in subprotocol order so seeded instances keep their other values.
        let admin = AdministrationInitConfig::arbitrary_for_network(u, network)?;
        // Deserialization requires the checkpoint genesis height to match the anchor.
        let checkpoint = CheckpointInitConfig {
            genesis_l1_height: anchor.block.height(),
            ..CheckpointInitConfig::arbitrary(u)?
        };
        let bridge = BridgeInitConfig::arbitrary_for_network(u, network)?;

        Ok(Self {
            magic: MagicBytes::new(*b"ALPN"),
            anchor,
            subprotocols: vec![
                SubprotocolInstance::Admin(SubprotocolGenesis::Config(admin)),
                SubprotocolInstance::Checkpoint(SubprotocolGenesis::Config(checkpoint)),
                SubprotocolInstance::Bridge(SubprotocolGenesis::Config(bridge)),
            ],
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use strata_asm_bridge_types::SafeHarborAddress;

    use super::*;
    use crate::{AsmParams, test_fixtures::mainnet_params_json};

    /// Returns the params file `params` with `edit` applied to the entry of `subprotocol`.
    fn edit_subprotocol(params: &str, subprotocol: &str, edit: impl FnOnce(&mut Value)) -> Value {
        let mut file: Value = serde_json::from_str(params).expect("params file is JSON");
        let entry = file["genesis"]["subprotocols"]
            .as_array_mut()
            .expect("subprotocols is a list")
            .iter_mut()
            .find_map(|instance| instance.get_mut(subprotocol))
            .expect("params file carries the subprotocol");
        edit(entry);
        file
    }

    #[test]
    fn reads_and_writes_a_state_as_hex() {
        let file = edit_subprotocol(mainnet_params_json(), "Bridge", |entry| {
            *entry = json!("00ff10")
        });

        let params = serde_json::from_value::<AsmParams>(file)
            .expect("params with a bridge state deserialize")
            .genesis;

        let bridge = params.bridge().expect("params carry the bridge");
        assert_eq!(bridge, &SubprotocolGenesis::State(vec![0x00, 0xff, 0x10]));
        assert_eq!(params.bridge_config(), None);
        assert_eq!(serde_json::to_value(bridge).unwrap(), json!("00ff10"));
    }

    #[test]
    fn rejects_a_state_that_is_not_hex() {
        let file = edit_subprotocol(mainnet_params_json(), "Admin", |entry| {
            *entry = json!("0x00")
        });

        let error = serde_json::from_value::<AsmParams>(file).expect_err("0x is not hex");

        assert!(
            error.to_string().contains("state is not valid hex"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn rejects_an_entry_that_is_neither_a_config_nor_a_state() {
        let file = edit_subprotocol(mainnet_params_json(), "Checkpoint", |entry| {
            *entry = json!(5)
        });

        let error = serde_json::from_value::<AsmParams>(file).expect_err("a number is neither");

        assert!(
            error
                .to_string()
                .contains("expected an init config object or a hex-encoded state"),
            "unexpected error: {error}"
        );
    }

    /// Choosing between a config and a state must not hide why a config failed to parse.
    #[test]
    fn reports_the_configs_own_error() {
        let file = edit_subprotocol(mainnet_params_json(), "Bridge", |entry| {
            entry["denomination"] = json!("many")
        });

        let error = serde_json::from_value::<AsmParams>(file).expect_err("not a denomination");

        assert!(
            error.to_string().contains("invalid denomination"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn test_asm_genesis_params_deserialize_from_raw_json() {
        let raw_json = mainnet_params_json();

        // Signers and the safe harbor are written as addresses on the anchor's network, so
        // resolving them is part of what the fixture pins: the anchor is on mainnet and both
        // are written as mainnet addresses, which deserialization confirms.
        let params = serde_json::from_str::<AsmParams>(raw_json)
            .expect("deserialization from raw JSON should succeed")
            .genesis;

        let admin = params.admin_config().expect("params carry an Admin config");
        assert_eq!(admin.strata_sequencer_manager.signers().len(), 3);

        let bridge = params
            .bridge_config()
            .expect("params carry a Bridge config");
        assert_eq!(
            SafeHarborAddress::from(&bridge.safe_harbor_address)
                .as_descriptor()
                .to_string(),
            "042be9736b9dc4233c84ab954d49ca2f7967173d8c58090141ea3097dc107a8ec7"
        );
    }

    #[cfg(feature = "arbitrary")]
    mod proptest_arbitrary {
        use arbitrary::{Arbitrary, Unstructured};
        use proptest::{collection, prelude::*};

        use super::*;

        proptest! {
            #[test]
            fn test_arbitrary(seed in collection::vec(any::<u8>(), 0..4096)) {
                let mut u = Unstructured::new(&seed);
                let params = AsmGenesisParams::arbitrary(&mut u).expect("arbitrary params");
                prop_assert_eq!(params.check_invariants(), Ok(()));
            }
        }
    }
}
