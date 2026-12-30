use bitcoin::{BlockHash, consensus::encode::Error as EncodeError};
use strata_identifiers::L1BlockId;
use thiserror::Error;

/// Errors that can occur during Bitcoin header verification.
#[derive(Debug, Error)]
pub enum L1VerificationError {
    /// The previous block hash in the header does not match the expected hash.
    #[error("mismatched parent blockid (expected {expected:?}, found {found:?})")]
    ContinuityError {
        expected: L1BlockId,
        found: L1BlockId,
    },

    /// The header's encoded target does not match the expected target.
    #[error("header has incorrect difficulty target (expected {expected:?}, found {found:?})")]
    PowMismatch { expected: u32, found: u32 },

    /// The computed block hash does not meet the target difficulty.
    #[error("block {block_hash:?} does not meet target difficulty {target}")]
    PowNotMet { block_hash: BlockHash, target: u32 },

    /// The header's timestamp is not greater than the median of the previous 11 timestamps.
    #[error("header timestamp {time} not greater than median {median}")]
    TimestampError { time: u32, median: u32 },
}

/// Errors that can occur during block body verification.
#[derive(Debug, Error)]
pub enum L1BodyError {
    /// The bytes are not the encoding of a block with at least one transaction, or of its witness
    /// data.
    #[error("malformed block: {0}")]
    Malformed(#[from] EncodeError),

    /// The witness data is not for as many transactions as the scan selected.
    #[error("block has witness data for {found} selected transactions, expected {expected}")]
    WitnessCountMismatch { expected: usize, found: usize },

    /// The first transaction is not a coinbase transaction.
    #[error("first transaction is not a coinbase")]
    NotCoinbase,

    /// The transactions have no usable merkle root. For a non-empty block, this means it repeats
    /// transactions in a way that could leave the root unchanged (CVE-2012-2459).
    #[error("invalid transaction merkle tree: {0}")]
    MerkleRoot(#[from] MerkleRootError),

    /// The coinbase has a witness commitment, but the block came without witness data.
    #[error("coinbase has a witness commitment but the block has no witness data")]
    MissingWitnessData,

    /// A witness commitment exists but no coinbase inclusion proof was provided.
    #[error("missing coinbase inclusion proof for segwit block")]
    MissingInclusionProof,

    /// The coinbase witness data is malformed (expected exactly one 32-byte element).
    #[error("invalid coinbase witness data")]
    InvalidCoinbaseWitness,

    /// The coinbase's witness commitment is not for this witness root and reserved value.
    #[error("witness commitment mismatch")]
    WitnessCommitmentMismatch,

    /// The witness root does not commit to the witness data of the selected transactions.
    #[error("witness data does not match the witness root")]
    InvalidWitnessProof,

    /// The coinbase inclusion proof is not for leaf 0 or does not verify against the header's
    /// merkle root.
    #[error("invalid coinbase inclusion proof")]
    InvalidInclusionProof,

    /// The merkle root in the header does not match the computed merkle root.
    #[error("merkle root mismatch")]
    MerkleRootMismatch,

    /// The coinbase omits a witness commitment, yet the block carries witness data. Bitcoin
    /// consensus (BIP141) only permits omitting the commitment when no transaction has witness
    /// data.
    #[error("block carries witness data but the coinbase has no witness commitment")]
    UncommittedWitnessData,
}

/// Errors that can occur when computing a Merkle root.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum MerkleRootError {
    /// There are no leaves, so there is no root.
    #[error("merkle tree has no leaves")]
    NoLeaves,

    /// Two sibling nodes are equal, so another leaf list could have the same root (CVE-2012-2459).
    #[error("merkle tree has two equal sibling nodes")]
    EqualSiblings,
}
