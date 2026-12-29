//! The native backend, on top of [`sha2`].

use sha2::{Digest as _, Sha256};

/// A double SHA-256 hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Digest([u8; 32]);

impl Digest {
    /// Returns the hash as bytes, in the order SHA-256 outputs them.
    pub fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

impl From<[u8; 32]> for Digest {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

/// Computes double SHA-256 hashes. Reuse one for many hashes.
#[derive(Debug)]
pub struct Sha256d(());

impl Sha256d {
    /// Creates a hasher.
    #[expect(
        clippy::new_without_default,
        reason = "creating one has a cost in the SP1 backend, so it should be visible"
    )]
    pub fn new() -> Self {
        Self(())
    }

    /// Returns `SHA256(SHA256(message))`.
    pub fn hash(&mut self, message: &[u8]) -> Digest {
        Digest(Sha256::digest(Sha256::digest(message)).into())
    }

    /// Returns `SHA256(SHA256(left || right))`, which is how Bitcoin builds a Merkle node.
    pub fn hash_pair(&mut self, left: &Digest, right: &Digest) -> Digest {
        let mut message = [0; 64];
        message[..32].copy_from_slice(&left.0);
        message[32..].copy_from_slice(&right.0);
        self.hash(&message)
    }
}
