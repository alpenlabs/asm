//! Configuration for the proof orchestrator.

use std::{fmt, num::NonZeroU32, path::PathBuf, time::Duration};

use k256::schnorr::SigningKey;
use serde::{Deserialize, Serialize};
use strata_identifiers::L1BlockCommitment;
use strata_predicate::PredicateKey;

use crate::errors::{ProverError, ProverResult};

/// Configuration for the proof orchestrator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrchestratorConfig {
    /// Interval between orchestrator ticks.
    pub tick_interval: Duration,

    /// Maximum number of concurrent proof jobs in flight.
    pub max_concurrent_proofs: usize,

    /// Path to the proof database (SledProofDb).
    pub proof_db_path: PathBuf,

    /// Source of the Moho recursive proof program.
    ///
    /// Required in both modes: a follower still proves locally when its peer
    /// is unavailable or lagging.
    ///
    /// The worker refuses to start if the proof DB holds Moho proofs made by
    /// another program. To change the program on such a node, first remove
    /// every Moho proof, as [`proving_genesis`](Self::proving_genesis)
    /// describes.
    pub moho: ArtifactSource,

    /// Every ASM program this prover can prove with.
    ///
    /// Each entry is loaded at startup and checked against its predicate, so a
    /// wrong ELF or key fails before the worker runs.
    pub asm_artifacts: Vec<AsmArtifactConfig>,

    /// How the worker obtains proofs. Omit for [`ProverMode::Generator`].
    #[serde(default)]
    pub mode: ProverMode,

    /// How committed blocks are grouped into ASM step proofs. Omit to prove
    /// one block per step.
    #[serde(default)]
    pub batch: BatchConfig,

    /// Block the Moho proof chain starts from. Omit to start from the ASM
    /// genesis in the params file.
    ///
    /// It must be the ASM genesis or a block above it, buried deep enough that
    /// it never reorgs. It must also match the genesis the proof's consumers
    /// pin. The Moho worker still folds every block from the ASM genesis, so
    /// the state the chain starts from carries every export and the predicate
    /// in force at this block. Proofs exist only for the blocks above it.
    ///
    /// The worker refuses to start if the proof DB holds Moho proofs that start
    /// from another block. To change this on such a node, first remove every
    /// Moho proof with `dbtool --write proof moho prune --before <height>`,
    /// where the height is above the one `dbtool proof moho latest` reports.
    /// ASM step proofs do not depend on the genesis and can stay.
    #[serde(default)]
    pub proving_genesis: Option<L1BlockCommitment>,
}

impl OrchestratorConfig {
    /// Returns the block the Moho proof chain starts from: the configured
    /// [`proving_genesis`](Self::proving_genesis), or `asm_genesis` if none is
    /// set.
    ///
    /// # Errors
    ///
    /// [`ProverError::InvalidProvingGenesis`] if the configured block is
    /// neither `asm_genesis` nor above it. The Moho worker stores no state
    /// for such a block, so no proof could start from it.
    pub fn resolve_proving_genesis(
        &self,
        asm_genesis: L1BlockCommitment,
    ) -> ProverResult<L1BlockCommitment> {
        let Some(proving) = self.proving_genesis else {
            return Ok(asm_genesis);
        };
        if proving != asm_genesis && proving.height() <= asm_genesis.height() {
            return Err(ProverError::InvalidProvingGenesis {
                proving,
                asm: asm_genesis,
            });
        }
        Ok(proving)
    }
}

/// How committed blocks are grouped into batches, each proven by one ASM step
/// proof and consumed by one Moho recursion.
///
/// A restart with a new value cuts the blocks above the last proven one again,
/// but keeps every range that already has an ASM proof or a job in flight.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchConfig {
    /// Most blocks one ASM step proof covers.
    ///
    /// A batch can end earlier: at a block that updates the ASM predicate, and
    /// after one block while the authorized program reads one block per step,
    /// as the guests for specs 0 to 2 do.
    #[serde(default = "default_max_blocks")]
    pub max_blocks: NonZeroU32,
}

impl Default for BatchConfig {
    fn default() -> Self {
        Self {
            max_blocks: default_max_blocks(),
        }
    }
}

fn default_max_blocks() -> NonZeroU32 {
    NonZeroU32::MIN
}

/// How the prover worker obtains proofs.
///
/// Tagged with `kind`, mirroring [`ArtifactSource`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProverMode {
    /// Generate every proof locally by submitting jobs to the configured
    /// proving backend. This is the default.
    #[default]
    Generator,

    /// Take the newest Moho proof from a peer asm-runner's proof RPC instead
    /// of generating proofs, falling back to local generation when the peer is
    /// unreachable or falls too far behind.
    Follower(FollowerConfig),
}

/// Tuning for [`ProverMode::Follower`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FollowerConfig {
    /// URL of the peer asm-runner's RPC server to fetch proofs from.
    pub peer_url: String,

    /// Maximum number of L1 blocks the peer may trail this node's committed
    /// tip before the worker falls back to generating proofs locally.
    ///
    /// The peer's progress is its newest proof this node could check. A proof
    /// above the tip counts as keeping pace.
    #[serde(default = "default_max_lag")]
    pub max_lag: u32,

    /// Consecutive failed fetches from the peer (one per tick) tolerated
    /// before falling back to generating proofs locally.
    #[serde(default = "default_max_peer_failures")]
    pub max_peer_failures: u32,
}

fn default_max_lag() -> u32 {
    12
}

fn default_max_peer_failures() -> u32 {
    3
}

/// An ASM program this prover can prove with and where to load it from.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AsmArtifactConfig {
    /// Predicate the loaded program must resolve to. The execution registry
    /// gives the spec it implements.
    pub predicate: PredicateKey,

    /// Where the program's host is constructed from.
    pub source: ArtifactSource,
}

/// Location or native signing identity used to construct a proof host.
///
/// Tagged with `kind` so the same config schema is valid regardless of which
/// features the binary was built with. A source that does not match the build
/// (e.g. `sp1` in a binary built without the `sp1` feature) fails at startup
/// when its host is loaded.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ArtifactSource {
    /// SP1 guest ELF loaded from an explicit path.
    Sp1 { elf_path: PathBuf },

    /// Native (in-process) execution. The verifying key derived from this
    /// signing key is what `resolve_predicate` packs into the host's
    /// [`PredicateKey`](strata_predicate::PredicateKey). Keys are parsed and
    /// validated as BIP-340 Schnorr signing keys at config load, so an invalid
    /// key fails startup rather than later in the proving path.
    Native {
        #[serde(with = "hex_signing_key")]
        signing_key: SigningKey,
    },
}

// Rust's Debug derive cannot redact fields; format manually to keep signing keys out of logs.
impl fmt::Debug for ArtifactSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sp1 { elf_path } => f.debug_struct("Sp1").field("elf_path", elf_path).finish(),
            Self::Native { .. } => f
                .debug_struct("Native")
                .field("signing_key", &"<redacted>")
                .finish(),
        }
    }
}

mod hex_signing_key {
    use k256::schnorr::SigningKey;
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

    pub(super) fn serialize<S: Serializer>(key: &SigningKey, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(key.to_bytes()))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<SigningKey, D::Error> {
        let s = String::deserialize(d)?;
        let bytes = hex::decode(&s).map_err(D::Error::custom)?;
        SigningKey::from_slice(&bytes).map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use strata_identifiers::{L1BlockId, RBuf32};
    #[cfg(not(feature = "sp1"))]
    use {
        crate::{ProofBackend, ProverError, load_spec_host},
        strata_asm_proof_impl::program::AsmStepFormat,
        strata_asm_spec::StrataAsmSpec,
    };

    use super::*;

    const BASE: &str = r#"
        tick_interval = { secs = 1, nanos = 0 }
        max_concurrent_proofs = 4
        proof_db_path = "/tmp/proof-db"

        [moho]
        kind = "native"
        signing_key = "0202020202020202020202020202020202020202020202020202020202020202"

        [[asm_artifacts]]
        predicate = "Bip340Schnorr:1b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f"

        [asm_artifacts.source]
        kind = "native"
        signing_key = "0101010101010101010101010101010101010101010101010101010101010101"
    "#;

    #[cfg(not(feature = "sp1"))]
    #[tokio::test]
    async fn native_artifact_must_match_the_expected_predicate() {
        let config: OrchestratorConfig = toml::from_str(BASE).unwrap();
        let AsmArtifactConfig {
            predicate: expected,
            source,
        } = &config.asm_artifacts[0];
        let host = load_spec_host(source, expected, StrataAsmSpec, AsmStepFormat::Single)
            .await
            .unwrap();
        assert_eq!(host.descriptor().predicate(), expected);
        let backend = ProofBackend::new(&config.moho, vec![host]).await.unwrap();
        backend.asm_hosts.get(expected).unwrap();

        // Loading must check the derived key, not just trust the expected one.
        assert!(matches!(
            load_spec_host(
                source,
                &PredicateKey::always_accept(),
                StrataAsmSpec,
                AsmStepFormat::Single,
            )
            .await,
            Err(ProverError::AsmArtifactMismatch { .. })
        ));
    }

    #[test]
    fn artifact_list_is_required() {
        let src = BASE
            .split("[[asm_artifacts]]")
            .next()
            .expect("split yields at least one piece");
        let err = toml::from_str::<OrchestratorConfig>(src).unwrap_err();
        assert!(err.message().contains("asm_artifacts"), "{err}");
    }

    #[test]
    fn artifact_sources_parse() {
        let config: OrchestratorConfig = toml::from_str(BASE).expect("should parse");
        assert!(matches!(config.moho, ArtifactSource::Native { .. }));
        assert_eq!(config.asm_artifacts.len(), 1);
        assert!(matches!(
            config.asm_artifacts[0].source,
            ArtifactSource::Native { .. }
        ));
    }

    // Configs may omit the `[mode]` table and must keep parsing as
    // generator mode.
    #[test]
    fn mode_defaults_to_generator() {
        let config: OrchestratorConfig = toml::from_str(BASE).expect("should parse");
        assert!(matches!(config.mode, ProverMode::Generator));
    }

    fn block(height: u32, seed: u8) -> L1BlockCommitment {
        L1BlockCommitment::new(height, L1BlockId::from(RBuf32::from([seed; 32])))
    }

    #[test]
    fn proving_genesis_defaults_to_the_asm_genesis() {
        let config: OrchestratorConfig = toml::from_str(BASE).expect("should parse");
        assert_eq!(config.proving_genesis, None);

        let asm = block(100, 1);
        assert_eq!(config.resolve_proving_genesis(asm).unwrap(), asm);
    }

    /// The block ID is written the way bitcoind prints a block hash, as the
    /// params file writes it.
    #[test]
    fn proving_genesis_parses_a_displayed_block_hash() {
        let blkid = format!("aa{}bb", "00".repeat(30));
        let src = format!("{BASE}\n[proving_genesis]\nheight = 105\nblkid = \"{blkid}\"\n");
        let config: OrchestratorConfig = toml::from_str(&src).expect("should parse");

        let mut bytes = [0u8; 32];
        bytes[0] = 0xbb;
        bytes[31] = 0xaa;
        assert_eq!(
            config.proving_genesis,
            Some(L1BlockCommitment::new(
                105,
                L1BlockId::from(RBuf32::from(bytes))
            ))
        );
    }

    #[test]
    fn proving_genesis_may_be_the_asm_genesis_or_above_it() {
        let asm = block(100, 1);
        for proving in [asm, block(101, 2), block(5_000, 3)] {
            let config = OrchestratorConfig {
                proving_genesis: Some(proving),
                ..toml::from_str(BASE).expect("should parse")
            };
            assert_eq!(config.resolve_proving_genesis(asm).unwrap(), proving);
        }
    }

    /// Below the ASM genesis, or beside it at the same height, the Moho worker
    /// stores no state to start from.
    #[test]
    fn proving_genesis_below_or_beside_the_asm_genesis_is_rejected() {
        let asm = block(100, 1);
        for proving in [block(99, 1), block(100, 2)] {
            let config = OrchestratorConfig {
                proving_genesis: Some(proving),
                ..toml::from_str(BASE).expect("should parse")
            };
            let Err(ProverError::InvalidProvingGenesis {
                proving: rejected,
                asm: against,
            }) = config.resolve_proving_genesis(asm)
            else {
                panic!("{proving} should be rejected");
            };
            assert_eq!((rejected, against), (proving, asm));
        }
    }

    #[test]
    fn batch_size_defaults_to_one_block() {
        let config: OrchestratorConfig = toml::from_str(BASE).expect("should parse");
        assert_eq!(config.batch.max_blocks.get(), 1);
    }

    #[test]
    fn batch_size_parses() {
        let src = format!("{BASE}\n[batch]\nmax_blocks = 8\n");
        let config: OrchestratorConfig = toml::from_str(&src).expect("should parse");
        assert_eq!(config.batch.max_blocks.get(), 8);

        let src = format!("{BASE}\n[batch]\nmax_blocks = 0\n");
        assert!(toml::from_str::<OrchestratorConfig>(&src).is_err());
    }

    #[test]
    fn follower_mode_parses_with_defaults() {
        let src =
            format!("{BASE}\n[mode]\nkind = \"follower\"\npeer_url = \"http://127.0.0.1:12400\"\n");
        let config: OrchestratorConfig = toml::from_str(&src).expect("should parse");
        let ProverMode::Follower(follower) = config.mode else {
            panic!("expected follower mode");
        };
        assert_eq!(follower.peer_url, "http://127.0.0.1:12400");
        assert_eq!(follower.max_lag, default_max_lag());
        assert_eq!(follower.max_peer_failures, default_max_peer_failures());
    }

    #[test]
    fn follower_mode_parses_explicit_thresholds() {
        let src = format!(
            "{BASE}\n[mode]\nkind = \"follower\"\npeer_url = \"http://127.0.0.1:12400\"\nmax_lag = 100\nmax_peer_failures = 5\n"
        );
        let config: OrchestratorConfig = toml::from_str(&src).expect("should parse");
        let ProverMode::Follower(follower) = config.mode else {
            panic!("expected follower mode");
        };
        assert_eq!(follower.max_lag, 100);
        assert_eq!(follower.max_peer_failures, 5);
    }
}
