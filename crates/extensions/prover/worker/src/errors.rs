//! Error types for the prover worker.
//!
//! The crate is typed end to end: every crate-owned helper returns
//! [`ProverResult`]. `anyhow` survives only at the `strata-service` boundary
//! (its `Service`/`ServiceInput` signatures are external and fixed), where the
//! service adapter converts a [`ProverError`] into `anyhow::Error` via `?`.
//!
//! Every variant that wraps an underlying failure keeps it as an
//! [`Error::source`](std::error::Error::source), so the full cause chain is
//! preserved rather than flattened into a string. Concrete, always-available
//! error types (SSZ decode, the ZkVM remote client) are carried by their real
//! type; the heterogeneous storage/chain-source backends — whose error type
//! varies per implementor — are carried as a boxed `dyn Error`, which still
//! chains through `source()`.

use std::error::Error as StdError;

use strata_asm_common::SpecId;
use strata_identifiers::{L1BlockCommitment, L1BlockId};
use strata_predicate::PredicateKey;
use thiserror::Error;

/// Boxed backend error. Used where the underlying error type varies per
/// implementor (the storage and chain-source traits) or is only present under a
/// build feature, so it cannot be named as a concrete variant field. It is still
/// carried as a `#[source]`, preserving the full cause chain.
pub(crate) type BoxedError = Box<dyn StdError + Send + Sync + 'static>;

/// Result alias for prover-worker operations.
pub type ProverResult<T> = Result<T, ProverError>;

/// Errors surfaced while building, launching, or running the prover worker.
#[derive(Debug, Error)]
pub enum ProverError {
    /// The orchestrator config lists no ASM artifact, so no ASM step could be proven.
    #[error("no ASM artifacts configured")]
    NoAsmArtifacts,

    /// A configured artifact repeats an existing spec or predicate.
    #[error("duplicate ASM artifact spec or predicate")]
    DuplicateArtifact,

    /// The parent requires a program absent from this node's artifact registry.
    #[error("ASM artifact is not configured: {0:?}")]
    UnknownArtifact(PredicateKey),

    /// Only single-block ASM inputs are currently supported.
    #[error("ASM proofs require a single-block range")]
    UnsupportedAsmRange,

    /// The loaded ASM host does not match the expected artifact record.
    #[error("loaded ASM artifact does not match the expected predicate for spec {spec_id}")]
    AsmArtifactMismatch { spec_id: SpecId },

    /// The selected ASM host does not match the parent state's predicate.
    #[error("parent predicate does not match the loaded ASM artifact for spec {spec_id}")]
    UnsupportedAsmPredicate { spec_id: SpecId },

    /// The configured proving genesis is neither the ASM genesis nor a block
    /// above it.
    #[error("proving genesis {proving} is neither the ASM genesis {asm} nor above it")]
    InvalidProvingGenesis {
        /// The configured proving genesis.
        proving: L1BlockCommitment,
        /// The ASM genesis from the params file.
        asm: L1BlockCommitment,
    },

    /// A Moho proof was requested at or below the genesis height. The block
    /// that needs it does not descend from the proving genesis.
    #[error("{0} is not above the proving genesis, so it has no Moho proof")]
    NotAboveGenesis(L1BlockCommitment),

    /// The proof store holds Moho proofs that start from another block than
    /// the proving genesis. A proof that extends them would start there too.
    #[error("stored Moho proofs start from {stored}, not the proving genesis {configured}")]
    GenesisMismatch {
        /// The block the stored proofs start from.
        stored: L1BlockId,
        /// The proving genesis this worker runs under.
        configured: L1BlockCommitment,
    },

    /// The proof store holds Moho proofs made under another Moho predicate
    /// than the configured Moho program's. The Moho guest checks the previous
    /// proof under the predicate it proves with, so it cannot extend them.
    #[error(
        "stored Moho proofs were made under {stored}, not the configured Moho predicate {configured}"
    )]
    MohoPredicateMismatch {
        /// The predicate the stored proofs were made under.
        stored: PredicateKey,
        /// The predicate of the configured Moho program.
        configured: PredicateKey,
    },

    /// A required dependency was not supplied to the builder.
    #[error("missing required dependency: {0}")]
    MissingDependency(&'static str),

    /// A storage or chain-source read/write failed. The underlying backend
    /// error type varies per `ProverContext` implementor, so it is carried as a
    /// boxed source; `context` names the operation.
    #[error("{context}: {source}")]
    Storage {
        /// What the worker was doing when the backend failed.
        context: &'static str,
        /// The underlying backend error, preserved as the cause.
        #[source]
        source: BoxedError,
    },

    /// A value expected to be present in storage was missing.
    #[error("{0}")]
    NotFound(&'static str),

    /// Decoding an SSZ-encoded value out of a stored proof failed.
    #[error("failed to decode {what} from stored proof: {source}")]
    Decode {
        /// The value that failed to decode (e.g. an ASM attestation).
        what: &'static str,
        /// The underlying SSZ decode error, preserved as the cause.
        #[source]
        source: ssz::DecodeError,
    },

    /// Querying a remote proof's status failed.
    #[error("failed to query remote proof status: {0}")]
    RemoteStatus(#[source] zkaleido::ZkVmError),

    /// Retrieving a completed proof from the remote prover failed.
    #[error("failed to retrieve completed proof: {0}")]
    RemoteRetrieve(#[source] zkaleido::ZkVmError),

    /// Submitting a proof to the remote prover failed.
    #[error("failed to submit proof to remote prover: {0}")]
    RemoteSubmit(#[source] zkaleido::ZkVmError),

    /// A call to the peer asm-runner's proof RPC failed (follower mode). The
    /// underlying transport error type is supplied by the binary's client, so
    /// it is carried as a boxed source; `context` names the operation.
    #[error("{context}: {source}")]
    Peer {
        /// What the worker was asking the peer for when the call failed.
        context: &'static str,
        /// The underlying client error, preserved as the cause.
        #[source]
        source: BoxedError,
    },

    /// A proof ID cannot be addressed over the peer's proof RPC (follower
    /// mode), e.g. a multi-block ASM range, which `getAsmProof` can only key
    /// by a single block hash.
    #[error("proof not addressable over peer RPC: {0}")]
    PeerUnaddressable(&'static str),

    /// A persisted remote proof ID could not be decoded into the host's typed
    /// proof ID.
    ///
    /// The host's `TryFrom` error is an unconstrained associated type (no
    /// `std::error::Error` bound), so there is no source to carry.
    #[error("failed to decode remote proof ID")]
    RemoteIdDecode,

    /// Constructing the ZK proof backend or resolving a predicate key failed.
    /// The underlying error is feature-gated (SP1/native), so it is carried as a
    /// boxed source rather than a concrete field.
    #[error("{context}: {source}")]
    Backend {
        /// What the worker was doing when backend construction failed.
        context: &'static str,
        /// The underlying error, preserved as the cause.
        #[source]
        source: BoxedError,
    },

    /// A requested backend does not match the binary's build features (e.g.
    /// `Sp1` requested without the `sp1` feature), or a backend that is not yet
    /// wired up was requested. There is no underlying error.
    #[error("{0}")]
    BackendUnavailable(&'static str),

    /// Launching the service on the `strata-service` framework failed. The
    /// framework's builder returns `anyhow::Error`, carried here as the cause.
    #[error("failed to launch prover service: {0}")]
    Launch(#[source] anyhow::Error),
}

impl ProverError {
    /// Builds a [`ProverError::Storage`] from a static context and a backend
    /// error, preserving the error as the cause chain.
    pub fn storage<E>(context: &'static str, source: E) -> Self
    where
        E: StdError + Send + Sync + 'static,
    {
        Self::Storage {
            context,
            source: Box::new(source),
        }
    }

    /// Builds a [`ProverError::Backend`] from a static context and a backend
    /// error, preserving the error as the cause chain.
    pub fn backend<E>(context: &'static str, source: E) -> Self
    where
        E: StdError + Send + Sync + 'static,
    {
        Self::Backend {
            context,
            source: Box::new(source),
        }
    }

    /// Builds a [`ProverError::Peer`] from a static context and a client
    /// error, preserving the error as the cause chain.
    pub fn peer<E>(context: &'static str, source: E) -> Self
    where
        E: StdError + Send + Sync + 'static,
    {
        Self::Peer {
            context,
            source: Box::new(source),
        }
    }

    /// Whether this error means the node lacks the program the chain authorizes.
    ///
    /// Retrying cannot help, so the service stops instead of looping on it.
    pub(crate) fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::UnsupportedAsmPredicate { .. }
                | Self::UnsupportedAsmRange
                | Self::UnknownArtifact(_)
        )
    }
}
