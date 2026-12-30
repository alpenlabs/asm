use ssz::{Decode, Encode};
use ssz_derive::{Decode as DeriveDecode, Encode as DeriveEncode};
use strata_asm_admin_threshold_sig::SignatureSet;
use strata_asm_admin_types::{AdminTxType, UpdateTxType};
use strata_asm_common::{TxInputRef, logging::warn};
use strata_l1_envelope_fmt::parse_envelope_payload;
use strata_l1_txfmt::TxType;

use crate::{
    actions::{
        CancelAction, MultisigAction, UpdateAction, UpdateId,
        updates::{
            AlpenAdminMultisigUpdate, AsmStfVkUpdate, Defcon1Update, Defcon3Update, EeStfVkUpdate,
            OlStfVkUpdate, OperatorSetUpdate, SafeHarborAddressUpdate, SequencerUpdate,
            StrataAdminMultisigUpdate, StrataSecurityCouncilMultisigUpdate,
            StrataSeqManagerMultisigUpdate,
        },
    },
    errors::AdministrationTxParseError,
};

/// A signed administration payload containing both the action and its signatures.
///
/// This is the full payload that signers sign over and the handler verifies. A cancel holds
/// the update it targets, but only the target id goes on chain: see [`EnvelopePayload`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedPayload {
    /// Sequence number used to prevent replay attacks and enforce ordering.
    pub seqno: u64,
    /// The administrative action being proposed
    pub action: MultisigAction,
    /// The set of ECDSA signatures authorizing this action
    pub signatures: SignatureSet,
}

impl SignedPayload {
    /// Creates a new signed payload combining an action with its signatures.
    pub fn new(seqno: u64, action: MultisigAction, signatures: SignatureSet) -> Self {
        Self {
            seqno,
            action,
            signatures,
        }
    }

    /// Encodes this payload into the envelope wire format. See
    /// [`EnvelopePayload::into_envelope_bytes`].
    pub fn into_envelope_bytes(self) -> Vec<u8> {
        EnvelopePayload::from(self).into_envelope_bytes()
    }
}

/// An administration action as carried in a transaction envelope.
///
/// A cancel names the queued update it targets by id only. The update itself is already on
/// chain in the queue, so the handler looks it up there to rebuild the [`CancelAction`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EnvelopeAction {
    /// Cancel the update queued under this id.
    Cancel(UpdateId),
    /// Propose an update.
    Update(UpdateAction),
}

impl From<MultisigAction> for EnvelopeAction {
    fn from(action: MultisigAction) -> Self {
        match action {
            MultisigAction::Cancel(cancel) => EnvelopeAction::Cancel(*cancel.target_id()),
            MultisigAction::Update(update) => EnvelopeAction::Update(update),
        }
    }
}

/// A signed administration payload as carried in a transaction envelope.
///
/// In-memory form of the envelope. On the wire the action is encoded *without* enum
/// discriminants: the SPS-50 tag's tx type selects the concrete action type, and the envelope
/// carries the seqno, that action and the signatures as a flat SSZ struct. Use
/// [`into_envelope_bytes`](Self::into_envelope_bytes) / [`parse_tx`] to cross that boundary,
/// and [`resolve`](Self::resolve) to get the [`SignedPayload`] the signatures cover.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnvelopePayload {
    /// Sequence number used to prevent replay attacks and enforce ordering.
    pub seqno: u64,
    /// The administrative action being proposed
    pub action: EnvelopeAction,
    /// The set of ECDSA signatures authorizing this action
    pub signatures: SignatureSet,
}

impl From<SignedPayload> for EnvelopePayload {
    fn from(payload: SignedPayload) -> Self {
        Self {
            seqno: payload.seqno,
            action: payload.action.into(),
            signatures: payload.signatures,
        }
    }
}

impl EnvelopePayload {
    /// Rebuilds the full [`SignedPayload`], taking a cancel's target update from
    /// `find_queued`.
    ///
    /// Returns the target id as the error if nothing is queued under it.
    pub fn resolve(
        self,
        find_queued: impl FnOnce(UpdateId) -> Option<UpdateAction>,
    ) -> Result<SignedPayload, UpdateId> {
        let action = match self.action {
            EnvelopeAction::Cancel(target_id) => {
                let update = find_queued(target_id).ok_or(target_id)?;
                MultisigAction::Cancel(CancelAction::new(target_id, update))
            }
            EnvelopeAction::Update(update) => MultisigAction::Update(update),
        };
        Ok(SignedPayload::new(self.seqno, action, self.signatures))
    }

    /// Encodes this payload into the envelope wire format.
    ///
    /// The action is encoded without its enum discriminants; the receiver re-derives the
    /// concrete type from the SPS-50 tag's tx type, so the tag (see
    /// [`MultisigAction::tag`]) must be built from the same action.
    pub fn into_envelope_bytes(self) -> Vec<u8> {
        let Self {
            seqno,
            action,
            signatures,
        } = self;
        match action {
            EnvelopeAction::Cancel(target_id) => encode_wire(seqno, target_id, signatures),
            EnvelopeAction::Update(update) => match update {
                UpdateAction::StrataAdminMultisig(u) => encode_wire(seqno, u, signatures),
                UpdateAction::StrataSeqManagerMultisig(u) => encode_wire(seqno, u, signatures),
                UpdateAction::AlpenAdminMultisig(u) => encode_wire(seqno, u, signatures),
                UpdateAction::StrataSecurityCouncilMultisig(u) => encode_wire(seqno, u, signatures),
                UpdateAction::OperatorSet(u) => encode_wire(seqno, u, signatures),
                UpdateAction::Sequencer(u) => encode_wire(seqno, u, signatures),
                UpdateAction::OlStfVk(u) => encode_wire(seqno, u, signatures),
                UpdateAction::AsmStfVk(u) => encode_wire(seqno, u, signatures),
                UpdateAction::EeStfVk(u) => encode_wire(seqno, u, signatures),
                UpdateAction::Defcon1(u) => encode_wire(seqno, u, signatures),
                UpdateAction::Defcon3(u) => encode_wire(seqno, u, signatures),
                UpdateAction::SafeHarborAddress(u) => encode_wire(seqno, u, signatures),
            },
        }
    }
}

/// Wire-format container embedded in the envelope: the signed payload for one concrete
/// action type `A`.
///
/// The SPS-50 tag's tx type byte — not an encoded enum discriminant — determines `A`, so
/// the envelope carries no redundant selector bytes and each tx type has a flat,
/// self-describing SSZ schema that's easy to construct outside this codebase.
#[derive(DeriveEncode, DeriveDecode)]
struct SignedActionPayload<A: Encode + Decode> {
    seqno: u64,
    action: A,
    signatures: SignatureSet,
}

fn encode_wire<A: Encode + Decode>(seqno: u64, action: A, signatures: SignatureSet) -> Vec<u8> {
    SignedActionPayload {
        seqno,
        action,
        signatures,
    }
    .as_ssz_bytes()
}

/// Parses a transaction into an [`EnvelopePayload`] based on its SPS-50 tx type.
///
/// The tag's tx type selects the concrete action type to decode from the taproot leaf
/// script envelope in the transaction's witness; the payload itself carries no enum
/// discriminants.
///
/// # Returns
///
/// Returns `Some(EnvelopePayload)` when the tx type is known and the envelope payload is
/// well-formed, returns None (with a warning logged) otherwise.
pub fn parse_tx(tx: &TxInputRef<'_>) -> Option<EnvelopePayload> {
    // Decode the SPS-50 tag's tx type byte into a known `AdminTxType`. An unknown
    // discriminant means the tx was tagged for the administration subprotocol but with a
    // type this build doesn't recognize — likely a protocol/version mismatch.
    let raw_tx_type = tx.tag().tx_type();
    let admin_tx_type: AdminTxType = match raw_tx_type.try_into() {
        Ok(t) => t,
        Err(_) => {
            // `txid` is computed inside the macro, because logging is compiled to noop in ZkVM.
            warn!(
                txid = %tx.tx().compute_txid(),
                raw_tx_type,
                "Skipping tx with unsupported admin tx type",
            );
            return None;
        }
    };

    // Funnel structural failures through one shared log site. Admin txs are rare and
    // security-sensitive, so a malformed one is worth surfacing.
    match extract_signed_payload(tx, admin_tx_type) {
        Ok(payload) => Some(payload),
        Err(e) => {
            warn!(
                txid = %tx.tx().compute_txid(),
                error = %e,
                "Failed to parse admin tx; skipping",
            );
            None
        }
    }
}

/// Extracts the envelope payload from the witness and decodes it as the concrete action
/// type implied by `admin_tx_type`.
fn extract_signed_payload(
    tx: &TxInputRef<'_>,
    admin_tx_type: AdminTxType,
) -> Result<EnvelopePayload, AdministrationTxParseError> {
    let tx_type = tx.tag().tx_type();

    // Extract the taproot leaf script from the first input's witness. Index through
    // `first()`: the tx is routed here on its output tag alone, so nothing upstream has
    // checked that it even has an input.
    let payload_script = tx
        .tx()
        .input
        .first()
        .and_then(|input| input.witness.taproot_leaf_script())
        .ok_or(AdministrationTxParseError::MissingPayloadScript(tx_type))?
        .script;

    // Parse the envelope payload from the script
    let envelope_payload = parse_envelope_payload(payload_script)?;

    decode_signed_payload(admin_tx_type, &envelope_payload, tx_type)
}

/// Decodes the envelope payload as the concrete action type implied by the tx type.
///
/// The tag byte itself is not signed, but the action reconstructed from it is: a tag that
/// misrepresents its payload's type either fails to decode here or yields an action whose
/// signing message the signatures don't cover, failing verification in the handler.
fn decode_signed_payload(
    admin_tx_type: AdminTxType,
    bytes: &[u8],
    tx_type: TxType,
) -> Result<EnvelopePayload, AdministrationTxParseError> {
    match admin_tx_type {
        AdminTxType::Cancel => {
            let wire = decode_wire::<UpdateId>(bytes, tx_type)?;
            Ok(EnvelopePayload {
                seqno: wire.seqno,
                action: EnvelopeAction::Cancel(wire.action),
                signatures: wire.signatures,
            })
        }
        AdminTxType::Update(update_type) => match update_type {
            UpdateTxType::StrataAdminMultisigUpdate => {
                decode_update::<StrataAdminMultisigUpdate>(bytes, tx_type)
            }
            UpdateTxType::StrataSeqManagerMultisigUpdate => {
                decode_update::<StrataSeqManagerMultisigUpdate>(bytes, tx_type)
            }
            UpdateTxType::AlpenAdminMultisigUpdate => {
                decode_update::<AlpenAdminMultisigUpdate>(bytes, tx_type)
            }
            UpdateTxType::StrataSecurityCouncilMultisigUpdate => {
                decode_update::<StrataSecurityCouncilMultisigUpdate>(bytes, tx_type)
            }
            UpdateTxType::OperatorUpdate => decode_update::<OperatorSetUpdate>(bytes, tx_type),
            UpdateTxType::SequencerUpdate => decode_update::<SequencerUpdate>(bytes, tx_type),
            UpdateTxType::OlStfVkUpdate => decode_update::<OlStfVkUpdate>(bytes, tx_type),
            UpdateTxType::AsmStfVkUpdate => decode_update::<AsmStfVkUpdate>(bytes, tx_type),
            UpdateTxType::EeStfVkUpdate => decode_update::<EeStfVkUpdate>(bytes, tx_type),
            UpdateTxType::Defcon1 => decode_update::<Defcon1Update>(bytes, tx_type),
            UpdateTxType::Defcon3 => decode_update::<Defcon3Update>(bytes, tx_type),
            UpdateTxType::SafeHarborAddressUpdate => {
                decode_update::<SafeHarborAddressUpdate>(bytes, tx_type)
            }
        },
    }
}

fn decode_update<A>(
    bytes: &[u8],
    tx_type: TxType,
) -> Result<EnvelopePayload, AdministrationTxParseError>
where
    A: Encode + Decode + Into<UpdateAction>,
{
    let wire = decode_wire::<A>(bytes, tx_type)?;
    let update: UpdateAction = wire.action.into();

    // Drop an update that could never take effect before it is authorized or queued.
    update
        .validate()
        .map_err(|source| AdministrationTxParseError::InvalidUpdate { tx_type, source })?;

    Ok(EnvelopePayload {
        seqno: wire.seqno,
        action: EnvelopeAction::Update(update),
        signatures: wire.signatures,
    })
}

fn decode_wire<A: Encode + Decode>(
    bytes: &[u8],
    tx_type: TxType,
) -> Result<SignedActionPayload<A>, AdministrationTxParseError> {
    // Preserve the underlying decode error so a malformed governance tx is diagnosable
    // from the logs.
    SignedActionPayload::from_ssz_bytes(bytes).map_err(|e| {
        AdministrationTxParseError::MalformedPayload {
            tx_type,
            reason: format!("{e:?}"),
        }
    })
}

#[cfg(test)]
mod tests {
    use strata_asm_admin_threshold_sig::IndexedSignature;
    use strata_asm_proto_txs_test_utils::{
        create_dummy_tx, create_reveal_transaction_stub, overwrite_aux_data, parse_sps50_tx,
    };
    use strata_crypto::EvenPublicKey;
    use strata_identifiers::Buf32;
    use strata_predicate::{PredicateKey, PredicateTypeId};
    use strata_test_utils_arb::ArbitraryGenerator;

    use super::*;
    use crate::{
        actions::RenderSigningMessage, constants::ADMINISTRATION_SUBPROTOCOL_ID,
        errors::UpdateValidationError,
    };

    fn dummy_signatures() -> SignatureSet {
        let sigs = vec![
            IndexedSignature::new(0, [1u8; 65]),
            IndexedSignature::new(2, [2u8; 65]),
        ];
        SignatureSet::new(sigs).expect("valid signature set")
    }

    /// Round-trips arbitrary actions through the discriminant-free wire format, keyed by
    /// the same tx type the SPS-50 tag would carry. An update that fails validation must be
    /// dropped instead.
    #[test]
    fn envelope_bytes_roundtrip() {
        let mut arb = ArbitraryGenerator::new();
        for _ in 0..64 {
            let action: MultisigAction = arb.generate();
            let admin_tx_type = action.tx_type();
            let is_valid = match &action {
                MultisigAction::Update(update) => update.validate().is_ok(),
                MultisigAction::Cancel(_) => true,
            };

            let original = SignedPayload::new(7, action, dummy_signatures());
            let bytes = original.clone().into_envelope_bytes();

            let res = decode_signed_payload(admin_tx_type, &bytes, admin_tx_type.into());
            if is_valid {
                let decoded = res.expect("wire payload must decode under its own tx type");
                assert_eq!(decoded, original.into());
            } else {
                assert!(matches!(
                    res,
                    Err(AdministrationTxParseError::InvalidUpdate { .. })
                ));
            }
        }
    }

    #[test]
    fn malformed_payload_is_rejected() {
        let garbage = [0xffu8; 7];
        for admin_tx_type in [
            AdminTxType::Cancel,
            AdminTxType::Update(UpdateTxType::SequencerUpdate),
        ] {
            let res = decode_signed_payload(admin_tx_type, &garbage, admin_tx_type.into());
            assert!(matches!(
                res,
                Err(AdministrationTxParseError::MalformedPayload { .. })
            ));
        }
    }

    #[test]
    fn sequencer_update_with_invalid_key_is_rejected() {
        let admin_tx_type = AdminTxType::Update(UpdateTxType::SequencerUpdate);
        let key = EvenPublicKey::try_from(Buf32::from([7u8; 32])).expect("valid x-only key");
        let action = MultisigAction::Update(UpdateAction::Sequencer(SequencerUpdate::new(key)));
        let valid = SignedPayload::new(7, action, dummy_signatures());
        let valid_bytes = valid.clone().into_envelope_bytes();

        // Preserve the old flat layout: seqno, raw 32-byte key, signatures offset/list.
        assert_eq!(
            valid_bytes,
            encode_wire(7, Buf32::from(key), dummy_signatures())
        );
        assert_eq!(&valid_bytes[8..40], &[7u8; 32]);

        // `[3; 32]` has no point on the curve; `[0xff; 32]` exceeds the field prime.
        for invalid_key in [[3u8; 32], [0xffu8; 32]] {
            let mut bytes = valid_bytes.clone();
            bytes[8..40].copy_from_slice(&invalid_key);
            let res = decode_signed_payload(admin_tx_type, &bytes, admin_tx_type.into());
            assert!(matches!(
                res,
                Err(AdministrationTxParseError::MalformedPayload { .. })
            ));
        }

        let decoded = decode_signed_payload(admin_tx_type, &valid_bytes, admin_tx_type.into())
            .expect("valid x-only key decodes with the same sequence number");
        assert_eq!(decoded, valid.into());
    }

    /// A verifying-key update decodes only if its condition parses for its predicate type.
    #[test]
    fn vk_update_with_malformed_condition_is_rejected() {
        // `[7; 32]` is a valid x-only key; `[3; 32]` has no point on the curve.
        let valid = PredicateKey::try_new(PredicateTypeId::Bip340Schnorr, vec![7u8; 32])
            .expect("condition is within the length limit");
        let malformed = [
            PredicateKey::try_new(PredicateTypeId::Bip340Schnorr, vec![3u8; 32]),
            PredicateKey::try_new(PredicateTypeId::Sp1Groth16, vec![0xde, 0xad, 0xbe, 0xef]),
        ]
        .map(|key| key.expect("condition is within the length limit"));

        let updates: [fn(PredicateKey) -> UpdateAction; 3] = [
            |key| OlStfVkUpdate::new(key).into(),
            |key| AsmStfVkUpdate::new(key).into(),
            |key| EeStfVkUpdate::new(key).into(),
        ];
        for make_update in updates {
            let payload = |key: &PredicateKey| {
                let action = MultisigAction::Update(make_update(key.clone()));
                SignedPayload::new(7, action, dummy_signatures())
            };
            let admin_tx_type = payload(&valid).action.tx_type();

            let valid_payload = payload(&valid);
            let bytes = valid_payload.clone().into_envelope_bytes();
            let decoded = decode_signed_payload(admin_tx_type, &bytes, admin_tx_type.into())
                .expect("well-formed condition decodes");
            assert_eq!(decoded, valid_payload.into());

            for key in &malformed {
                let bytes = payload(key).into_envelope_bytes();
                let res = decode_signed_payload(admin_tx_type, &bytes, admin_tx_type.into());
                assert!(
                    matches!(
                        res,
                        Err(AdministrationTxParseError::InvalidUpdate {
                            source: UpdateValidationError::MalformedPredicateCondition(_),
                            ..
                        })
                    ),
                    "{admin_tx_type}"
                );
            }
        }
    }

    /// A cancel goes on chain as seqno, target id and signatures. The update it cancels stays
    /// off the wire, and the decoded cancel names only the id.
    #[test]
    fn cancel_envelope_carries_only_the_target_id() {
        let key = EvenPublicKey::try_from(Buf32::from([7u8; 32])).expect("valid x-only key");
        let update = UpdateAction::Sequencer(SequencerUpdate::new(key));
        let action = MultisigAction::Cancel(CancelAction::new(3, update));
        let bytes = SignedPayload::new(7, action, dummy_signatures()).into_envelope_bytes();

        assert_eq!(bytes, encode_wire(7, 3u32, dummy_signatures()));
        assert_eq!(&bytes[8..12], &3u32.to_le_bytes());

        let decoded =
            decode_signed_payload(AdminTxType::Cancel, &bytes, AdminTxType::Cancel.into())
                .expect("cancel payload decodes");
        assert_eq!(decoded.action, EnvelopeAction::Cancel(3));
    }

    /// Transactions are routed to this subprotocol on their output tag alone, so one with
    /// no inputs at all can reach the parser. It must be skipped rather than indexed into.
    #[test]
    fn zero_input_tx_is_skipped() {
        let mut tx = create_dummy_tx(0, 1);
        overwrite_aux_data(
            &mut tx,
            ADMINISTRATION_SUBPROTOCOL_ID,
            AdminTxType::Cancel.into(),
            vec![],
        );

        assert!(tx.input.is_empty());
        assert!(parse_tx(&parse_sps50_tx(&tx)).is_none());
    }

    /// Anyone can post a transaction with any type byte, so an unknown one must be skipped. A panic
    /// here would let a single transaction halt the chain.
    #[test]
    fn unsupported_tx_types_are_skipped() {
        let action = MultisigAction::Cancel(ArbitraryGenerator::new().generate());
        let tag = action.tag();
        let bytes = SignedPayload::new(7, action, dummy_signatures()).into_envelope_bytes();
        let mut tx = create_reveal_transaction_stub(bytes, &tag);
        assert!(
            parse_tx(&parse_sps50_tx(&tx)).is_some(),
            "the original type parses"
        );

        let unsupported = (0..=u8::MAX).filter(|ty| AdminTxType::try_from(*ty).is_err());
        for tx_type in unsupported {
            overwrite_aux_data(&mut tx, ADMINISTRATION_SUBPROTOCOL_ID, tx_type, vec![]);
            assert!(parse_tx(&parse_sps50_tx(&tx)).is_none(), "type {tx_type}");
        }
    }
}
