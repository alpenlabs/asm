//! SSZ encoding for [`HeaderVerificationState`] via the delegate pattern.
//!
//! The wire layout is defined entirely by the generated
//! [`HeaderVerificationStateSsz`] container (see `ssz/header_verification.ssz`).
//! This module supplies value-level conversions. Owned decoding and view
//! materialization validate the network id and ring-buffer head.

use bitcoin::{Network, params::Params};
use ssz::DecodeError;
use ssz_primitives::U256;
use strata_btc_types::BtcParams;
use strata_identifiers::{SszDelegate, SszDelegateRef, impl_ssz_via_delegate};

use crate::{
    BtcWork, HeaderVerificationState, TIMESTAMPS_FOR_MEDIAN, TimestampStore,
    ssz_generated::ssz::header_verification::{
        HeaderVerificationStateSsz, TIMESTAMPS_FOR_MEDIAN as SSZ_TIMESTAMPS_FOR_MEDIAN,
        TimestampStoreSsz,
    },
};

// The schema redeclares the ring-buffer length; keep the two in sync.
const _: () = assert!(
    SSZ_TIMESTAMPS_FOR_MEDIAN as usize == TIMESTAMPS_FOR_MEDIAN,
    "ssz/header_verification.ssz TIMESTAMPS_FOR_MEDIAN must match the native constant"
);

/// Maps a Bitcoin network to its serialized identifier.
fn network_to_id(network: Network) -> u8 {
    match network {
        Network::Bitcoin => 0,
        Network::Testnet => 1,
        Network::Signet => 2,
        Network::Regtest => 3,
        unsupported => panic!("asm: unsupported Bitcoin network {unsupported:?}"),
    }
}

/// Maps a serialized network identifier back to the Bitcoin network.
fn network_from_id(id: u8) -> Result<Network, DecodeError> {
    match id {
        0 => Ok(Network::Bitcoin),
        1 => Ok(Network::Testnet),
        2 => Ok(Network::Signet),
        3 => Ok(Network::Regtest),
        unsupported => Err(DecodeError::BytesInvalid(format!(
            "unsupported Bitcoin network id {unsupported}"
        ))),
    }
}

impl SszDelegate for HeaderVerificationState {
    type Delegate = HeaderVerificationStateSsz;

    fn into_delegate(self) -> Self::Delegate {
        let (
            params,
            last_verified_block,
            next_block_target,
            epoch_start_timestamp,
            block_timestamp_history,
            total_accumulated_pow,
        ) = self.into_parts();
        let (buffer, head) = block_timestamp_history.into_parts();

        HeaderVerificationStateSsz {
            network: network_to_id(params.inner().network),
            last_verified_block,
            next_block_target,
            epoch_start_timestamp,
            block_timestamp_history: TimestampStoreSsz {
                buffer: buffer.into(),
                head: head
                    .try_into()
                    .expect("asm: timestamp store head always fits into u8"),
            },
            total_accumulated_pow: U256::from_le_bytes(total_accumulated_pow.to_le_bytes()),
        }
    }

    fn from_delegate(delegate: Self::Delegate) -> Result<Self, DecodeError> {
        let network = network_from_id(delegate.network)?;

        let head = usize::from(delegate.block_timestamp_history.head);
        if head >= TIMESTAMPS_FOR_MEDIAN {
            return Err(DecodeError::BytesInvalid(format!(
                "timestamp store head {head} out of bounds (must be < {TIMESTAMPS_FOR_MEDIAN})"
            )));
        }
        let buffer: [u32; TIMESTAMPS_FOR_MEDIAN] =
            Vec::from(delegate.block_timestamp_history.buffer)
                .try_into()
                .expect("asm: fixed vector always has the exact buffer length");

        Ok(Self::from_parts(
            BtcParams::from(Params::from(network)),
            delegate.last_verified_block,
            delegate.next_block_target,
            delegate.epoch_start_timestamp,
            TimestampStore::from_parts(buffer, head),
            BtcWork::from_le_bytes(delegate.total_accumulated_pow.to_le_bytes::<32>()),
        ))
    }
}

impl_ssz_via_delegate!(HeaderVerificationState);

/// Borrowed SSZ view of [`HeaderVerificationState`] for `external_kind: container` fields.
///
/// Network and ring-buffer head invariants are validated on materialization,
/// not view construction.
pub type HeaderVerificationStateRef<'a> = SszDelegateRef<'a, HeaderVerificationState>;

#[cfg(test)]
mod tests {
    use proptest::{prelude::*, sample::select};
    use ssz::{
        Encode,
        view::{DecodeView, SszTypeInfo},
    };
    use ssz_types::view::ToOwnedSsz;
    use strata_identifiers::{Buf32, L1BlockCommitment, L1BlockId};
    use tree_hash::TreeHash;

    use super::*;
    use crate::L1Anchor;

    fn sample_state() -> HeaderVerificationState {
        HeaderVerificationState::init(L1Anchor {
            block: L1BlockCommitment::default(),
            next_target: 0x1d00ffff,
            epoch_start_timestamp: 1_231_006_505,
            network: Network::Bitcoin,
        })
    }

    prop_compose! {
        fn arb_state()(
            network in select(vec![
                Network::Bitcoin,
                Network::Testnet,
                Network::Signet,
                Network::Regtest,
            ]),
            height in any::<u32>(),
            blkid in any::<[u8; 32]>(),
            next_block_target in any::<u32>(),
            epoch_start_timestamp in any::<u32>(),
            buffer in any::<[u32; TIMESTAMPS_FOR_MEDIAN]>(),
            head in 0..TIMESTAMPS_FOR_MEDIAN,
            work in any::<[u8; 32]>(),
        ) -> HeaderVerificationState {
            HeaderVerificationState::from_parts(
                BtcParams::from(Params::from(network)),
                L1BlockCommitment::new(height, L1BlockId::from(Buf32::from(blkid))),
                next_block_target,
                epoch_start_timestamp,
                TimestampStore::from_parts(buffer, head),
                BtcWork::from_le_bytes(work),
            )
        }
    }

    /// Both ways of decoding must reject `bytes` with the same error.
    fn assert_both_decoders_reject(bytes: &[u8]) {
        let error = <HeaderVerificationState as ssz::Decode>::from_ssz_bytes(bytes)
            .expect_err("invalid state must be rejected");
        let view =
            HeaderVerificationStateRef::from_ssz_bytes(bytes).expect("delegate encoding is valid");
        assert_eq!(
            ToOwnedSsz::<HeaderVerificationState>::try_to_owned(&view),
            Err(error)
        );
    }

    proptest! {
        #[test]
        fn state_and_view_roundtrip(state in arb_state()) {
            let bytes = state.as_ssz_bytes();
            let decoded = <HeaderVerificationState as ssz::Decode>::from_ssz_bytes(&bytes)
                .expect("decode");
            prop_assert_eq!(&decoded, &state);

            let view = HeaderVerificationStateRef::from_ssz_bytes(&bytes).expect("view decode");
            prop_assert_eq!(
                view.tree_hash_root::<tree_hash::Sha256Hasher>(),
                state.tree_hash_root::<tree_hash::Sha256Hasher>()
            );
            prop_assert_eq!(ToOwnedSsz::try_to_owned(&view).expect("materializes"), state);
        }

        #[test]
        fn decode_rejects_unknown_network(state in arb_state(), network_id in 4..=u8::MAX) {
            let mut bytes = state.as_ssz_bytes();
            // The network id is the first byte of the fixed-size container.
            bytes[0] = network_id;
            assert_both_decoders_reject(&bytes);
        }

        #[test]
        fn decode_rejects_out_of_bounds_head(
            state in arb_state(),
            head in TIMESTAMPS_FOR_MEDIAN as u8..=u8::MAX,
        ) {
            let mut delegate = state.into_delegate();
            delegate.block_timestamp_history.head = head;
            assert_both_decoders_reject(&delegate.as_ssz_bytes());
        }
    }

    #[test]
    fn ssz_type_info_matches_delegate() {
        let bytes = sample_state().as_ssz_bytes();
        for (fixed, len) in [
            (
                <HeaderVerificationState as Encode>::is_ssz_fixed_len(),
                <HeaderVerificationState as Encode>::ssz_fixed_len(),
            ),
            (
                <HeaderVerificationStateRef<'_> as SszTypeInfo>::is_ssz_fixed_len(),
                <HeaderVerificationStateRef<'_> as SszTypeInfo>::ssz_fixed_len(),
            ),
        ] {
            assert!(fixed, "delegate encoding is fixed-size");
            assert_eq!(len, bytes.len());
        }
        assert_eq!(
            <HeaderVerificationStateRef<'_> as tree_hash::TreeHash>::tree_hash_type(),
            <HeaderVerificationState as tree_hash::TreeHash>::tree_hash_type(),
        );
    }
}
