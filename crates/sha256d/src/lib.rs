//! Bitcoin's double SHA-256, for hashing many transactions and Merkle nodes in a row.
//!
//! Hashing is most of the cost of checking a block in the guest, and most of that is the code
//! around SP1's SHA-256 precompile, not the precompile itself. The general [`sha2`] API pays it on
//! every call: it buffers the input, builds the padding, and turns each hash into bytes and back.
//! [`Sha256d`] skips that work, since it only hashes whole messages and pairs of hashes.
//!
//! There are two backends with the same API. Native builds use [`sha2`]. The SP1 guest calls the
//! precompile directly. Tests run the SP1 backend natively too, with the precompile replaced by a
//! software version, and check both backends against [`bitcoin`].
//!
//! [`bitcoin`]: https://docs.rs/bitcoin

#[cfg(any(test, not(target_os = "zkvm")))]
mod native;
#[cfg(any(test, target_os = "zkvm"))]
#[cfg_attr(
    test,
    expect(unreachable_pub, reason = "only the guest exports this backend")
)]
mod sp1;

#[cfg(not(target_os = "zkvm"))]
pub use native::{Digest, Sha256d};
#[cfg(target_os = "zkvm")]
pub use sp1::{Digest, Sha256d};

#[cfg(test)]
mod tests {
    use bitcoin::hashes::{Hash, sha256d};
    use proptest::{array::uniform32, collection::vec, prelude::*};

    use crate::{native, sp1};

    fn expected(message: &[u8]) -> [u8; 32] {
        sha256d::Hash::hash(message).to_byte_array()
    }

    fn assert_hash(message: &[u8]) {
        let expected = expected(message);
        let len = message.len();
        let offset = message.as_ptr().addr() % 8;
        assert_eq!(
            native::Sha256d::new().hash(message).to_bytes(),
            expected,
            "native, len={len}"
        );

        // The hasher keeps words of earlier messages, so hash one first to leave some behind. The
        // longest tail, 7 bytes on each side of 7 words, reaches every word that can hold message
        // bytes.
        let filler = [0xff; 78];
        let start = filler.as_ptr().align_offset(8) + 1;
        let mut hasher = sp1::Sha256d::new();
        hasher.hash(&filler[start..start + 70]);
        assert_eq!(
            hasher.hash(message).to_bytes(),
            expected,
            "sp1, len={len} offset={offset}"
        );
    }

    /// The SP1 backend reads whole words, so its path depends on the length and on where the
    /// message starts in a word. This covers every pair of the two, over all the padding cases.
    #[test]
    fn every_length_and_alignment_matches_bitcoin() {
        let bytes: Vec<u8> = (0..210u8).map(|i| i.wrapping_mul(151) ^ 0x5a).collect();
        for offset in 0..8 {
            for len in 0..=200 {
                assert_hash(&bytes[offset..offset + len]);
            }
        }
    }

    #[test]
    fn matches_fixed_vectors() {
        // `SHA256(SHA256(""))`.
        const EMPTY: [u8; 32] = [
            0x5d, 0xf6, 0xe0, 0xe2, 0x76, 0x13, 0x59, 0xd3, 0x0a, 0x82, 0x75, 0x05, 0x8e, 0x29,
            0x9f, 0xcc, 0x03, 0x81, 0x53, 0x45, 0x45, 0xf5, 0x5c, 0xf4, 0x3e, 0x41, 0x98, 0x3f,
            0x5d, 0x4c, 0x94, 0x56,
        ];
        assert_eq!(native::Sha256d::new().hash(&[]).to_bytes(), EMPTY);
        assert_eq!(sp1::Sha256d::new().hash(&[]).to_bytes(), EMPTY);
    }

    proptest! {
        #[test]
        fn messages_match_bitcoin(bytes in vec(any::<u8>(), 8..5_000), offset in 0usize..8) {
            assert_hash(&bytes[offset..]);
        }

        #[test]
        fn pairs_match_bitcoin(left in uniform32(any::<u8>()), right in uniform32(any::<u8>())) {
            let expected = expected(&[left, right].concat());

            let hash = native::Sha256d::new().hash_pair(&left.into(), &right.into());
            prop_assert_eq!(hash.to_bytes(), expected);
            let hash = sp1::Sha256d::new().hash_pair(&left.into(), &right.into());
            prop_assert_eq!(hash.to_bytes(), expected);
        }

        /// One hasher is used for a whole block, so nothing may carry over from one call to the
        /// next.
        #[test]
        fn a_reused_hasher_starts_fresh(messages in vec(vec(any::<u8>(), 0..200), 1..8)) {
            let mut hasher = sp1::Sha256d::new();
            for message in &messages {
                let hash = hasher.hash(message);
                prop_assert_eq!(hash.to_bytes(), expected(message));

                let pair = hasher.hash_pair(&hash, &hash);
                prop_assert_eq!(pair.to_bytes(), expected(&[hash.to_bytes(); 2].concat()));
            }
        }

        #[test]
        fn digests_keep_their_bytes(bytes in uniform32(any::<u8>())) {
            prop_assert_eq!(native::Digest::from(bytes).to_bytes(), bytes);
            prop_assert_eq!(sp1::Digest::from(bytes).to_bytes(), bytes);
        }
    }
}
