//! # strata-asm-prover-worker
//!
//! Orchestrates remote ASM step proofs and Moho recursive proofs.
//!
//! Built on the `strata-service` framework, mirroring the ASM worker
//! (`strata-asm-worker`): a logic-only [`ProverService`] implements the
//! framework traits while all mutable data lives in [`ProverServiceState`], and
//! a [`ProverWorkerBuilder`] launches the service and returns a
//! [`ProverWorkerHandle`]. The worker defines a [`ProverContext`] umbrella trait
//! abstracting its storage and chain-data dependencies. The service is fed by
//! the Moho worker's commit subscription (overlaid with a periodic tick): each
//! committed block — already carrying a persisted MohoState — joins a batch, and
//! each sealed batch is recorded in the plan table and expands into the ASM step
//! proof and Moho recursive proof it requires. Concrete sled-backed
//! storage lives in the sibling
//! `strata-asm-prover-storage` crate; the binary supplies the `ProverContext`
//! impl that wires storage and the Bitcoin client together.

mod backend;
mod builder;
mod config;
mod constants;
mod errors;
mod follow;
mod handle;
mod input;
mod message;
mod plan;
mod proof_store;
mod queue;
mod reconcile;
mod schedule;
mod service;
mod state;
mod traits;
mod upgrade_watch;
mod verify;

pub use backend::{
    AsmHostRegistry, AsmProgramDescriptor, AsmProofHost, ProofBackend, ProofHost, load_spec_host,
};
pub use builder::ProverWorkerBuilder;
pub use config::{
    ArtifactSource, AsmArtifactConfig, BatchConfig, FollowerConfig, OrchestratorConfig, ProverMode,
};
pub use errors::{ProverError, ProverResult};
pub use handle::ProverWorkerHandle;
pub use input::{InputBuilder, MohoInput, UnboundAsmProofInput};
pub use message::ProverMessage;
pub use service::ProverService;
pub use state::ProverServiceState;
pub use strata_asm_proof_impl::program::AsmStepFormat;
pub use traits::{AnchorStateReader, AsmLogReader, AuxDataReader, L1BlockProvider, ProverContext};
pub use verify::{EndpointMismatch, ExpectedAttestation, ProofVerifier, VerifyError};
// In `sp1` builds the native host path is compiled out, leaving the
// `zkaleido-native-adapter` dependency otherwise unused; this keeps the
// `unused_crate_dependencies` lint satisfied.
#[cfg(feature = "sp1")]
use zkaleido_native_adapter as _;
