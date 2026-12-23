//! Proof-related types used across the bridge.

use std::{cmp::Ordering, fmt};

use serde::{de::Error as DeError, Deserialize, Deserializer, Serialize};
use strata_identifiers::L1BlockCommitment;
use zkaleido::ProofReceiptWithMetadata;

/// Status snapshot of a prover worker.
///
/// Produced by the prover worker's service monitor and served over RPC, so
/// operators can judge how far a prover has progressed.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProverStatus {
    /// Number of proofs queued but not yet submitted, or, on a follower, not
    /// yet covered by a fetched proof.
    pub pending: usize,

    /// Blocks committed but not yet sealed into a batch, so not yet counted in
    /// `pending`. `None` when there are none. Also `None` after a failed
    /// planning step, until the next walk rebuilds the batch.
    #[serde(default)]
    pub open_batch: Option<L1Range>,

    /// Most recent block the Moho worker committed, if any — from the
    /// current session's commit subscription, or persisted state after a
    /// restart.
    pub last_committed: Option<L1BlockCommitment>,

    /// Highest block with a completed Moho recursive proof, if any. The gap
    /// between this and `last_committed` is the work still in flight or
    /// pending.
    pub last_proven: Option<L1BlockCommitment>,
}

/// ASM step proof for a range of L1 blocks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsmProof(pub ProofReceiptWithMetadata);

/// Moho recursive proof, valid up to some L1 block commitment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MohoProof(pub ProofReceiptWithMetadata);

/// An ASM step proof and the blocks it covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsmProofEntry {
    /// The blocks the proof covers.
    pub range: L1Range,

    /// The proof.
    pub proof: AsmProof,
}

/// A Moho recursive proof and the block it is anchored at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MohoProofEntry {
    /// The block whose Moho state the proof attests.
    pub anchor: L1BlockCommitment,

    /// The proof.
    pub proof: MohoProof,
}

/// Identifies a proof by its kind and block reference.
///
/// Ordered by ascending height (smallest height first). For ASM proofs the
/// start height of the range is used. When an ASM proof and a Moho proof share
/// the same height, the ASM proof comes first because the ASM proof is a
/// prerequisite for Moho construction at that height.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProofId {
    /// An ASM step proof covering an L1 range.
    Asm(L1Range),
    /// A Moho recursive proof anchored at an L1 block commitment.
    Moho(L1BlockCommitment),
}

impl fmt::Display for ProofId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProofId::Asm(range) => write!(f, "Asm({})", range),
            ProofId::Moho(commitment) => write!(f, "Moho({})", commitment),
        }
    }
}

impl ProofId {
    /// Returns the proof's L1 height.
    ///
    /// For ASM proofs this is the start height; for Moho proofs the anchor
    /// height. Also used for ordering.
    pub fn height(&self) -> u32 {
        match self {
            ProofId::Asm(range) => range.start().height(),
            ProofId::Moho(commitment) => commitment.height(),
        }
    }

    /// Returns a discriminant used to break ties at the same height.
    ///
    /// ASM = 0 (comes first), Moho = 1.
    const fn variant_rank(&self) -> u8 {
        match self {
            ProofId::Asm(_) => 0,
            ProofId::Moho(_) => 1,
        }
    }
}

impl Ord for ProofId {
    fn cmp(&self, other: &Self) -> Ordering {
        self.height()
            .cmp(&other.height())
            .then_with(|| self.variant_rank().cmp(&other.variant_rank()))
            .then_with(|| {
                // Within the same variant and height, break ties by full key.
                match (self, other) {
                    (ProofId::Asm(a), ProofId::Asm(b)) => a.cmp(b),
                    (ProofId::Moho(a), ProofId::Moho(b)) => a.cmp(b),
                    // Different variants at same height already handled by variant_rank.
                    _ => Ordering::Equal,
                }
            })
    }
}

impl PartialOrd for ProofId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Opaque identifier assigned by the remote prover service.
///
/// Wraps raw bytes since zkaleido's `ZkVmRemoteProver::ProofId` associated type
/// has `Into<Vec<u8>> + TryFrom<Vec<u8>>` bounds, allowing any backend's ID
/// to be stored generically.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RemoteProofId(pub Vec<u8>);

impl fmt::Display for RemoteProofId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in &self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// A range of L1 blocks defined by start and end commitments.
///
/// The end is never below the start. Ordered by start commitment first, then
/// end commitment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct L1Range {
    /// The start of the range (inclusive).
    start: L1BlockCommitment,
    /// The end of the range (inclusive).
    end: L1BlockCommitment,
}

impl L1Range {
    /// Creates a new `L1Range` from start and end commitments.
    ///
    /// Returns `None` if `end` height is strictly less than `start` height.
    pub fn new(start: L1BlockCommitment, end: L1BlockCommitment) -> Option<Self> {
        if end.height() < start.height() {
            return None;
        }
        Some(Self { start, end })
    }

    /// Creates a range that covers a single block (start == end).
    pub const fn single(block: L1BlockCommitment) -> Self {
        Self {
            start: block,
            end: block,
        }
    }

    /// Returns the start of the range.
    pub const fn start(&self) -> L1BlockCommitment {
        self.start
    }

    /// Returns the end of the range.
    pub const fn end(&self) -> L1BlockCommitment {
        self.end
    }
}

impl fmt::Display for L1Range {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.start == self.end {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}..={}", self.start, self.end)
        }
    }
}

/// [`Deserialize`] is implemented by hand so that decoded ranges go through
/// [`L1Range::new`] and keep its invariant. Ranges come from RPC responses as
/// well as from this node's own storage.
impl<'de> Deserialize<'de> for L1Range {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct UncheckedL1Range {
            start: L1BlockCommitment,
            end: L1BlockCommitment,
        }

        let UncheckedL1Range { start, end } = UncheckedL1Range::deserialize(deserializer)?;
        L1Range::new(start, end).ok_or_else(|| {
            DeError::custom(format_args!(
                "range ends at height {} below its start at height {}",
                end.height(),
                start.height()
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{from_value, json, to_value};
    use strata_identifiers::{Buf32, L1BlockId};

    use super::*;

    fn block(height: u32) -> L1BlockCommitment {
        let mut id = [0; 32];
        id[..4].copy_from_slice(&height.to_be_bytes());
        L1BlockCommitment::new(height, L1BlockId::from(Buf32::from(id)))
    }

    #[test]
    fn l1_range_json_roundtrip() {
        let range = L1Range::new(block(4), block(5)).unwrap();
        let decoded: L1Range = from_value(to_value(range).unwrap()).unwrap();
        assert_eq!(decoded, range);
    }

    #[test]
    fn l1_range_decoding_rejects_a_reversed_range() {
        let reversed = json!({ "start": block(5), "end": block(4) });
        let err = from_value::<L1Range>(reversed).unwrap_err();
        assert!(err.to_string().contains("below its start"), "{err}");
    }
}
