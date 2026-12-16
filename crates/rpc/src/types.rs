//! Request and response types for the ASM RPC service.

use bitcoin::BlockHash;
use serde::{Deserialize, Serialize};
use strata_asm_common::AnchorState;
use strata_identifiers::{Buf32, L1BlockCommitment};
use strata_merkle::MerkleProof;

/// Selects the ASM snapshot used for an admin sequence-number lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AdminSeqNoBlock {
    /// An explicit Bitcoin block hash, encoded as before.
    Hash(BlockHash),
    /// The runner's latest processed block.
    Tag(AdminSeqNoBlockTag),
}

/// The named snapshot supported by the admin sequence-number RPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AdminSeqNoBlockTag {
    /// The newest Bitcoin block processed by this ASM runner, not the bitcoind tip.
    Latest,
}

/// ASM worker status returned by `getStatus`.
///
/// This has the same fields and JSON shape as the worker's own status type. It is defined
/// here so that RPC clients do not depend on the worker crate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AsmStatus {
    /// Whether the worker has loaded its state.
    pub is_initialized: bool,
    /// Last block the worker processed.
    pub cur_block: Option<L1BlockCommitment>,
    /// Anchor state after `cur_block`.
    pub cur_state: Option<AnchorState>,
}

/// An export leaf hash and its inclusion proof against the requested block's MMR.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportEntryWithProof {
    /// Hash stored at the requested export MMR index, not the original export payload.
    pub leaf_hash: Buf32,
    /// Inclusion proof for `leaf_hash` at the requested index.
    pub proof: MerkleProof<[u8; 32]>,
}

#[cfg(test)]
mod tests {
    use serde_json::{from_value, json, to_value};
    use strata_asm_worker::AsmWorkerStatus;
    use strata_identifiers::L1BlockId;

    use super::*;

    #[test]
    fn admin_seqno_block_accepts_hash_and_latest_strings() {
        let hash_hex = "ab".repeat(32);
        let hash: BlockHash = hash_hex.parse().unwrap();
        for (value, selector) in [
            (json!(hash_hex), AdminSeqNoBlock::Hash(hash)),
            (
                json!("latest"),
                AdminSeqNoBlock::Tag(AdminSeqNoBlockTag::Latest),
            ),
        ] {
            assert_eq!(
                from_value::<AdminSeqNoBlock>(value.clone()).unwrap(),
                selector
            );
            assert_eq!(to_value(selector).unwrap(), value);
        }
    }

    #[test]
    fn admin_seqno_block_rejects_other_tags_and_missing_values() {
        for value in [
            json!("pending"),
            json!("LATEST"),
            json!("bad-hash"),
            json!(null),
            json!(1),
        ] {
            assert!(from_value::<AdminSeqNoBlock>(value).is_err());
        }
    }

    #[test]
    fn asm_status_json_matches_worker_status() {
        let cur_block = L1BlockCommitment::new(7, L1BlockId::from(Buf32::from([0x11; 32])));
        let status = AsmStatus {
            is_initialized: true,
            cur_block: Some(cur_block),
            cur_state: None,
        };
        let worker_status = AsmWorkerStatus {
            is_initialized: true,
            cur_block: Some(cur_block),
            cur_state: None,
        };
        assert_eq!(
            to_value(&status).unwrap(),
            to_value(&worker_status).unwrap()
        );
    }

    #[test]
    fn export_entry_with_proof_json_roundtrip() {
        let response = ExportEntryWithProof {
            leaf_hash: Buf32::from([0xab; 32]),
            proof: MerkleProof::from_cohashes(vec![[0xcd; 32]], 3),
        };
        let value = to_value(&response).unwrap();
        assert_eq!(value["leaf_hash"], json!("ab".repeat(32)));
        assert!(value.get("proof").is_some());

        let decoded: ExportEntryWithProof = from_value(value).unwrap();
        assert_eq!(decoded.leaf_hash, response.leaf_hash);
        assert_eq!(decoded.proof.index(), response.proof.index());
        assert_eq!(decoded.proof.cohashes(), response.proof.cohashes());
    }
}
