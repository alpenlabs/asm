//! [Sled](https://docs.rs/sled)-backed implementation of [`super::ProofDb`],
//! [`super::RemoteProofMappingDb`], [`super::RemoteProofStatusDb`], and
//! [`super::AsmBatchDb`].
//!
//! All data is stored in a single sled database with separate trees for each
//! concern. Keys use big-endian height encoding so that sled's lexicographic
//! ordering matches block-height ordering.

use serde::{Serialize, de::DeserializeOwned};
use strata_asm_prover_types::L1Range;
use strata_identifiers::{Buf32, L1BlockCommitment, L1BlockId};

mod asm_batch;
mod proof_db;
mod remote_mapping;
mod remote_status;

pub use self::{
    asm_batch::AsmBatchError, remote_mapping::RemoteProofMappingError,
    remote_status::RemoteProofStatusError,
};

/// Sled-backed proof database.
///
/// Implements [`super::ProofDb`], [`super::RemoteProofMappingDb`],
/// [`super::RemoteProofStatusDb`], and [`super::AsmBatchDb`] using six sled trees
/// within a single database.
/// Proof keys are encoded with big-endian heights so that sled's lexicographic
/// ordering matches block-height ordering.
/// Remote proof IDs use their inner byte vector verbatim, without a serialization wrapper.
#[derive(Debug, Clone)]
pub struct SledProofDb {
    /// ASM step proofs, keyed by `[start_height‖start_blkid‖end_height‖end_blkid]` (72 bytes).
    pub(crate) asm_proofs: sled::Tree,
    /// Moho recursive proofs, keyed by `[height‖blkid]` (36 bytes).
    pub(crate) moho_proofs: sled::Tree,
    /// A proof's latest remote job: `ProofId` (CBOR-encoded) → `RemoteProofId` (raw bytes).
    pub(crate) proof_to_remote: sled::Tree,
    /// Each remote job's proof: `RemoteProofId` (raw bytes) → `ProofId` (CBOR-encoded).
    pub(crate) remote_to_proof: sled::Tree,
    /// Status tracking: `RemoteProofId` (raw bytes) → `RemoteProofStatus` (CBOR-encoded).
    pub(crate) remote_proof_status: sled::Tree,
    /// Sealed ASM batches: end `[height‖blkid]` (36 bytes) → start block (CBOR-encoded record).
    pub(crate) asm_batches: sled::Tree,
}

impl SledProofDb {
    /// Tree names the store occupies within its sled database.
    ///
    /// Trees added after the first release go at the end, after the first
    /// [`Self::REQUIRED_TREES`] names.
    const TREE_NAMES: [&'static str; 6] = [
        "asm_proofs",
        "moho_proofs",
        "proof_to_remote",
        "remote_to_proof",
        "remote_proof_status",
        "asm_batches",
    ];

    /// How many of [`Self::TREE_NAMES`], from the front, every proof database
    /// has.
    ///
    /// A database written before a later tree existed lacks that tree. It is
    /// still a proof database, and [`Self::open`] adds the tree.
    const REQUIRED_TREES: usize = 5;

    /// Opens the proof trees on an already-open sled database.
    ///
    /// Callers open the [`sled::Db`] themselves so multiple handles — e.g. the
    /// `strata-asm-moho-storage` state store — can share the same on-disk
    /// directory; sled does not allow opening the same path twice in a process.
    pub fn open(db: &sled::Db) -> Result<Self, sled::Error> {
        let [
            asm_proofs,
            moho_proofs,
            proof_to_remote,
            remote_to_proof,
            remote_proof_status,
            asm_batches,
        ] = Self::TREE_NAMES;
        Ok(Self {
            asm_proofs: db.open_tree(asm_proofs)?,
            moho_proofs: db.open_tree(moho_proofs)?,
            proof_to_remote: db.open_tree(proof_to_remote)?,
            remote_to_proof: db.open_tree(remote_to_proof)?,
            remote_proof_status: db.open_tree(remote_proof_status)?,
            asm_batches: db.open_tree(asm_batches)?,
        })
    }

    /// Whether `db` already contains the proof trees.
    ///
    /// [`Self::open`] creates missing trees as a side effect. Callers that must
    /// not mutate a database they did not create — offline tooling probing an
    /// operator-supplied path — check this before opening. Only the trees of
    /// the first release are checked, so opening a proof database written
    /// before a later tree existed still adds that tree, empty.
    pub fn exists_in(db: &sled::Db) -> bool {
        let names = db.tree_names();
        Self::TREE_NAMES[..Self::REQUIRED_TREES]
            .iter()
            .all(|tree| names.iter().any(|name| name.as_ref() == tree.as_bytes()))
    }
}

// ── Key encoding ──────────────────────────────────────────────────────
//
// We use a custom big-endian encoding for block commitment keys instead of a
// general-purpose codec because those commonly serialize integers as little-endian.
// Big-endian encoding ensures that sled's lexicographic key ordering matches
// block-height ordering, which is required for range scans and `last()` queries.

/// Size of an encoded [`L1BlockCommitment`]: 4-byte BE height + 32-byte block id.
const ENCODED_L1_COMMITMENT_SIZE: usize = 4 + 32;

/// Size of an encoded [`L1Range`]: two consecutive encoded commitments.
const ENCODED_L1_RANGE_SIZE: usize = ENCODED_L1_COMMITMENT_SIZE * 2;

/// Encodes an [`L1BlockCommitment`] as 36 bytes: `[height_be(4)][blkid(32)]`.
pub(crate) fn encode_block_commitment(
    commitment: &L1BlockCommitment,
) -> [u8; ENCODED_L1_COMMITMENT_SIZE] {
    let mut buf = [0u8; ENCODED_L1_COMMITMENT_SIZE];
    buf[0..4].copy_from_slice(&commitment.height().to_be_bytes());
    buf[4..36].copy_from_slice(commitment.blkid().as_ref());
    buf
}

/// Decodes a 36-byte buffer back into an [`L1BlockCommitment`].
pub(crate) fn decode_block_commitment(buf: &[u8]) -> L1BlockCommitment {
    let height = u32::from_be_bytes(buf[0..4].try_into().expect("key is at least 4 bytes"));
    let blkid: [u8; 32] = buf[4..36].try_into().expect("key is at least 36 bytes");
    L1BlockCommitment::new(height, L1BlockId::from(Buf32::from(blkid)))
}

/// Encodes an ASM proof key as 72 bytes:
/// `[start_commitment(36)][end_commitment(36)]`
pub(crate) fn encode_asm_key(range: &L1Range) -> [u8; ENCODED_L1_RANGE_SIZE] {
    let mut key = [0u8; ENCODED_L1_RANGE_SIZE];
    key[..ENCODED_L1_COMMITMENT_SIZE].copy_from_slice(&encode_block_commitment(&range.start()));
    key[ENCODED_L1_COMMITMENT_SIZE..].copy_from_slice(&encode_block_commitment(&range.end()));
    key
}

/// Decodes a 72-byte ASM proof key back into an [`L1Range`].
pub(crate) fn decode_asm_key(key: &[u8; ENCODED_L1_RANGE_SIZE]) -> L1Range {
    let start = decode_block_commitment(&key[..ENCODED_L1_COMMITMENT_SIZE]);
    let end = decode_block_commitment(&key[ENCODED_L1_COMMITMENT_SIZE..]);
    L1Range::new(start, end).expect("decoded range must be valid")
}

/// Alias: encodes a Moho proof key (same as a single block commitment).
pub(crate) fn encode_moho_key(l1ref: &L1BlockCommitment) -> [u8; ENCODED_L1_COMMITMENT_SIZE] {
    encode_block_commitment(l1ref)
}

/// Alias: decodes a Moho proof key (same as a single block commitment).
pub(crate) fn decode_moho_key(key: &[u8]) -> L1BlockCommitment {
    decode_block_commitment(key)
}

/// Removes every entry in `tree` below `before_height`.
///
/// The tree must key on a big-endian height prefix, so a byte-range scan
/// selects by height.
pub(crate) fn prune_tree_before(tree: &sled::Tree, before_height: u32) -> Result<(), sled::Error> {
    let upper: &[u8] = &before_height.to_be_bytes();
    for key in tree.range(..upper).keys() {
        tree.remove(key?)?;
    }
    Ok(())
}

/// Serializes database bookkeeping as CBOR.
pub(crate) fn encode_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, sled::Error> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes)
        .map_err(|e| sled::Error::Unsupported(format!("failed to encode CBOR value: {e}")))?;
    Ok(bytes)
}

/// Deserializes database bookkeeping from CBOR.
pub(crate) fn decode_cbor<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, sled::Error> {
    ciborium::from_reader(bytes)
        .map_err(|e| sled::Error::Unsupported(format!("failed to decode CBOR value: {e}")))
}

#[cfg(test)]
pub(crate) mod test_util {
    use proptest::{collection::vec, prelude::*};
    use strata_asm_prover_types::{AsmProof, L1Range, MohoProof};
    use strata_identifiers::{Buf32, L1BlockCommitment, L1BlockId};
    use zkaleido::{
        ProgramId, Proof, ProofMetadata, ProofReceipt, ProofReceiptWithMetadata, ProofType,
        PublicValues, ZkVm,
    };

    use super::SledProofDb;

    /// Creates an isolated [`SledProofDb`] backed by a temporary directory.
    pub(crate) fn temp_db() -> (SledProofDb, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("failed to create temp dir");
        let sled_db = sled::open(dir.path()).expect("failed to open sled db");
        let db = SledProofDb::open(&sled_db).expect("failed to open proof trees");
        (db, dir)
    }

    /// Returns the block at `height` on the branch tagged `branch`. Each pair
    /// gets its own block id.
    pub(crate) fn block(height: u32, branch: u8) -> L1BlockCommitment {
        let mut id = [branch; 32];
        id[..4].copy_from_slice(&height.to_be_bytes());
        L1BlockCommitment::new(height, L1BlockId::from(Buf32::from(id)))
    }

    /// Generates an arbitrary L1BlockCommitment.
    /// Heights must be < 500_000_000 (bitcoin LOCK_TIME_THRESHOLD).
    pub(crate) fn arb_l1_block_commitment() -> impl Strategy<Value = L1BlockCommitment> {
        (0u32..500_000_000u32, any::<[u8; 32]>())
            .prop_map(|(h, blkid)| L1BlockCommitment::new(h, L1BlockId::from(Buf32::from(blkid))))
    }

    /// Generates an arbitrary L1Range (end height >= start height).
    pub(crate) fn arb_l1_range() -> impl Strategy<Value = L1Range> {
        (arb_l1_block_commitment(), arb_l1_block_commitment())
            .prop_filter_map("end height must be >= start height", |(a, b)| {
                L1Range::new(a, b)
            })
    }

    pub(crate) fn arb_proof_receipt_with_metadata()
    -> impl Strategy<Value = ProofReceiptWithMetadata> {
        (vec(any::<u8>(), 0..512), vec(any::<u8>(), 0..512)).prop_map(|(proof_bytes, pv_bytes)| {
            let receipt = ProofReceipt::new(Proof::new(proof_bytes), PublicValues::new(pv_bytes));
            let metadata = ProofMetadata::new(
                ZkVm::Native,
                ProgramId::default(),
                "test",
                ProofType::Groth16,
            );
            ProofReceiptWithMetadata::new(receipt, metadata)
        })
    }

    pub(crate) fn arb_asm_proof() -> impl Strategy<Value = AsmProof> {
        arb_proof_receipt_with_metadata().prop_map(AsmProof)
    }

    pub(crate) fn arb_moho_proof() -> impl Strategy<Value = MohoProof> {
        arb_proof_receipt_with_metadata().prop_map(MohoProof)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        SledProofDb,
        test_util::{arb_l1_block_commitment, arb_l1_range},
    };

    // `exists_in` must not itself create the trees — it is the guard callers
    // use to avoid `open`'s create-on-miss side effect.
    #[test]
    fn exists_in_reports_tree_presence_without_creating_them() {
        let dir = tempfile::tempdir().expect("failed to create temp dir");
        let db = sled::open(dir.path()).expect("failed to open sled db");

        assert!(!SledProofDb::exists_in(&db));
        assert!(!SledProofDb::exists_in(&db)); // probing twice creates nothing

        SledProofDb::open(&db).expect("failed to open proof trees");
        assert!(SledProofDb::exists_in(&db));
    }

    // A proof DB written before the batch tree existed is still a proof DB, and
    // probing it does not add the tree.
    #[test]
    fn exists_in_accepts_a_db_without_the_batch_tree() {
        let dir = tempfile::tempdir().expect("failed to create temp dir");
        let db = sled::open(dir.path()).expect("failed to open sled db");
        SledProofDb::open(&db).expect("failed to open proof trees");
        db.drop_tree("asm_batches")
            .expect("failed to drop the batch tree");

        assert!(SledProofDb::exists_in(&db));
        let names = db.tree_names();
        assert!(!names.iter().any(|name| name.as_ref() == b"asm_batches"));
    }

    proptest! {
        #[test]
        fn block_commitment_key_roundtrip(commitment in arb_l1_block_commitment()) {
            let encoded = super::encode_block_commitment(&commitment);
            let decoded = super::decode_block_commitment(&encoded);
            prop_assert_eq!(commitment, decoded);
        }

        #[test]
        fn asm_key_roundtrip(range in arb_l1_range()) {
            let encoded = super::encode_asm_key(&range);
            let decoded = super::decode_asm_key(&encoded);
            prop_assert_eq!(range, decoded);
        }

        #[test]
        fn moho_key_roundtrip(commitment in arb_l1_block_commitment()) {
            let encoded = super::encode_moho_key(&commitment);
            let decoded = super::decode_moho_key(&encoded);
            prop_assert_eq!(commitment, decoded);
        }
    }
}
