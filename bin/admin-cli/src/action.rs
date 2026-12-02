//! The admin actions the CLI can sign and submit.

use std::{collections::HashSet, num::NonZero, str::FromStr};

use anyhow::{Context, ensure};
use bitcoin::{
    Address, Network,
    address::NetworkUnchecked,
    secp256k1::{self, PublicKey, XOnlyPublicKey},
};
use clap::{Args, Subcommand};
use strata_asm_admin_threshold_sig::{P2wpkhAddress, ThresholdConfigUpdate};
use strata_asm_bridge_types::SafeHarborAddress;
use strata_asm_proto_admin_txs::actions::{
    CancelAction, MultisigAction, UpdateAction, UpdateId,
    updates::{
        AlpenAdminMultisigUpdate, AsmStfVkUpdate, Defcon1Update, Defcon3Update, EeStfVkUpdate,
        OlStfVkUpdate, OperatorSetUpdate, SafeHarborAddressUpdate, SequencerUpdate,
        StrataAdminMultisigUpdate, StrataSecurityCouncilMultisigUpdate,
        StrataSeqManagerMultisigUpdate,
    },
};
use strata_crypto::EvenPublicKey;
use strata_predicate::PredicateKey;

/// An admin action, given as the last subcommand of every command.
#[derive(Debug, Subcommand)]
pub(crate) enum ActionCmd {
    #[command(flatten)]
    Update(UpdateCmd),
    /// Cancel a queued update before it activates.
    ///
    /// Describe the update exactly as it was queued. The chain rebuilds the signing message
    /// from its own copy, so signatures over any other update fail.
    Cancel {
        /// ID the update was queued under.
        #[arg(long)]
        id: UpdateId,
        #[command(subcommand)]
        update: UpdateCmd,
    },
}

/// An update to propose, or the queued update a cancel targets.
#[derive(Debug, Subcommand)]
pub(crate) enum UpdateCmd {
    /// Change the Strata Administrator signer set or threshold.
    StrataAdminMultisig(MultisigArgs),
    /// Change the Alpen Administrator signer set or threshold.
    AlpenAdminMultisig(MultisigArgs),
    /// Change the Strata Sequencer Manager signer set or threshold.
    StrataSeqManagerMultisig(MultisigArgs),
    /// Change the Strata Security Council signer set or threshold.
    StrataSecurityCouncilMultisig(MultisigArgs),
    /// Change the sequencer's BIP340 public key.
    Sequencer {
        /// New sequencer key as 32-byte x-only hex.
        #[arg(long)]
        pubkey: XOnlyPublicKey,
    },
    /// Authorize an immediate bridge sweep to Safe Harbor. Cannot be cancelled.
    Defcon1,
    /// Authorize a bridge sweep to Safe Harbor after the configured delay.
    Defcon3,
    /// Set the ASM STF predicate, which selects the ASM spec.
    ///
    /// Every ASM executor must already list the new predicate, or it halts at the first
    /// block after the update activates.
    AsmStfVk {
        /// New predicate, e.g. `Sp1Groth16:<hex>`.
        #[arg(long)]
        predicate: PredicateKey,
    },
    /// Set the OL STF (checkpoint) predicate.
    OlStfVk {
        /// New predicate, e.g. `Sp1Groth16:<hex>`.
        #[arg(long)]
        predicate: PredicateKey,
    },
    /// Set the EE STF predicate.
    EeStfVk {
        /// New predicate, e.g. `Sp1Groth16:<hex>`.
        #[arg(long)]
        predicate: PredicateKey,
    },
    /// Rotate the bridge's safe harbor address.
    SafeHarbor {
        /// New P2TR address, as a wallet shows it.
        #[arg(long)]
        address: Address<NetworkUnchecked>,
    },
    /// Add and remove bridge operators.
    ///
    /// To rotate an operator's key, remove its index and add the new key. The bridge ignores
    /// a key it has ever held, so a removed key can't be added back.
    OperatorSet {
        /// MuSig2 key of an operator to add, as compressed hex like the params file or as
        /// 32-byte x-only hex. Repeat for each operator.
        #[arg(
            long = "add",
            value_name = "KEY",
            value_parser = parse_operator_key,
            required_unless_present = "remove"
        )]
        add: Vec<EvenPublicKey>,
        /// Index of an operator to remove. Repeat for each operator.
        #[arg(long = "remove", value_name = "INDEX")]
        remove: Vec<u32>,
    },
}

#[derive(Debug, Args)]
pub(crate) struct MultisigArgs {
    /// P2WPKH address to add. Repeat for each new member.
    #[arg(long)]
    add: Vec<Address<NetworkUnchecked>>,
    /// P2WPKH address to remove. Repeat for each removed member.
    #[arg(long)]
    remove: Vec<Address<NetworkUnchecked>>,
    /// Signature threshold after enactment (not the threshold signing this update).
    #[arg(long)]
    new_threshold: NonZero<u8>,
}

impl MultisigArgs {
    fn into_config(self, network: Network) -> anyhow::Result<ThresholdConfigUpdate> {
        let add = parse_members(self.add, "--add", network)?;
        let remove = parse_members(self.remove, "--remove", network)?;
        ThresholdConfigUpdate::try_new(add, remove, self.new_threshold)
            .context("invalid multisig update")
    }
}

fn parse_members(
    addresses: Vec<Address<NetworkUnchecked>>,
    flag: &str,
    network: Network,
) -> anyhow::Result<Vec<P2wpkhAddress>> {
    addresses
        .iter()
        .map(|address| {
            let address_text = address.assume_checked_ref();
            ensure!(
                address.is_valid_for_network(network),
                "{flag} member {address_text} is not a {network} address"
            );
            P2wpkhAddress::try_from_address(address)
                .with_context(|| format!("invalid {flag} member {address_text}"))
        })
        .collect()
}

impl ActionCmd {
    /// Builds the action for a chain on `network`.
    pub(crate) fn into_action(self, network: Network) -> anyhow::Result<MultisigAction> {
        Ok(match self {
            ActionCmd::Update(update) => {
                // The chain drops an update that fails validation, so refuse to sign one. A
                // cancel skips the check: it must still name an update queued before the
                // check existed.
                let update = update.into_update(network)?;
                update.validate().context("invalid update")?;
                validate_membership_update(&update, network)?;
                MultisigAction::Update(update)
            }
            ActionCmd::Cancel { id, update } => {
                ensure!(
                    !matches!(&update, UpdateCmd::Defcon1),
                    "defcon1 enacts immediately and cannot be cancelled"
                );
                MultisigAction::Cancel(CancelAction::new(id, update.into_update(network)?))
            }
        })
    }
}

// Reject conflicts that cannot succeed against any signer set. Cancellation must
// still be able to name the exact contents of an already-queued invalid update.
fn validate_membership_update(update: &UpdateAction, network: Network) -> anyhow::Result<()> {
    let config = match update {
        UpdateAction::StrataAdminMultisig(update) => update.config(),
        UpdateAction::AlpenAdminMultisig(update) => update.config(),
        UpdateAction::StrataSeqManagerMultisig(update) => update.config(),
        UpdateAction::StrataSecurityCouncilMultisig(update) => update.config(),
        _ => return Ok(()),
    };

    let mut added = HashSet::new();
    let mut removed = HashSet::new();
    for member in config.add_members() {
        ensure!(
            added.insert(member),
            "duplicate --add member {}",
            member.to_address(network)
        );
    }
    for member in config.remove_members() {
        ensure!(
            removed.insert(member),
            "duplicate --remove member {}",
            member.to_address(network)
        );
        ensure!(
            !added.contains(member),
            "member {} appears in both --add and --remove",
            member.to_address(network)
        );
    }
    Ok(())
}

impl UpdateCmd {
    fn into_update(self, network: Network) -> anyhow::Result<UpdateAction> {
        Ok(match self {
            UpdateCmd::StrataAdminMultisig(args) => {
                StrataAdminMultisigUpdate::new(args.into_config(network)?).into()
            }
            UpdateCmd::AlpenAdminMultisig(args) => {
                AlpenAdminMultisigUpdate::new(args.into_config(network)?).into()
            }
            UpdateCmd::StrataSeqManagerMultisig(args) => {
                StrataSeqManagerMultisigUpdate::new(args.into_config(network)?).into()
            }
            UpdateCmd::StrataSecurityCouncilMultisig(args) => {
                StrataSecurityCouncilMultisigUpdate::new(args.into_config(network)?).into()
            }
            UpdateCmd::Sequencer { pubkey } => {
                let key = PublicKey::from_x_only_public_key(pubkey, secp256k1::Parity::Even);
                SequencerUpdate::new(key.into()).into()
            }
            UpdateCmd::Defcon1 => Defcon1Update.into(),
            UpdateCmd::Defcon3 => Defcon3Update.into(),
            UpdateCmd::AsmStfVk { predicate } => {
                UpdateAction::AsmStfVk(AsmStfVkUpdate::new(predicate))
            }
            UpdateCmd::OlStfVk { predicate } => {
                UpdateAction::OlStfVk(OlStfVkUpdate::new(predicate))
            }
            UpdateCmd::EeStfVk { predicate } => {
                UpdateAction::EeStfVk(EeStfVkUpdate::new(predicate))
            }
            UpdateCmd::SafeHarbor { address } => {
                // The action stores only the output key, so an address from another network
                // would still be accepted. Catch the paste mistake here instead.
                ensure!(
                    address.is_valid_for_network(network),
                    "safe harbor address is not a {network} address"
                );
                let address = SafeHarborAddress::try_from_address(&address)
                    .context("invalid safe harbor address")?;
                UpdateAction::SafeHarborAddress(SafeHarborAddressUpdate::new(address))
            }
            UpdateCmd::OperatorSet { add, remove } => {
                UpdateAction::OperatorSet(OperatorSetUpdate::new(add, remove))
            }
        })
    }
}

/// Parses an operator key as compressed or x-only hex.
///
/// The chain keeps only the x coordinate, so an `03` key names the same operator as its `02`
/// twin.
fn parse_operator_key(s: &str) -> Result<EvenPublicKey, secp256k1::Error> {
    match XOnlyPublicKey::from_str(s) {
        Ok(key) => Ok(key.into()),
        Err(_) => PublicKey::from_str(s).map(Into::into),
    }
}
